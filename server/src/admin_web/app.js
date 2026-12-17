// QRDesk web console (read views plus confirmed writes; since 1.0
// b31 also MAC registration, update push and release upload; since b44 the
// DDNS page and the console whitelist; since b51 the sidebar layout, start
// page to-do and certificates, device grouping and the detail pages). No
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

  // The readable name of a console write (oplog): its dialog title if there is one.
  function actionName(a) {
    for (const k of ['op_' + a, 'act_' + a]) if (Object.prototype.hasOwnProperty.call(T, k)) return T[k];
    return a;
  }

  // Server times without a zone ("2026-12-14 08:11:01", SQLite) are UTC.
  function fmtTime(iso) {
    if (!iso) return '';
    if (typeof iso === 'string' && /^\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d(\.\d+)?)?$/.test(iso)) iso = iso.replace(' ', 'T') + 'Z';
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
  function channelText(c) {
    return c.kind + (c.host ? ' (' + c.host + ')' : '') + (c.signed ? ' · ' + t('signed') : '');
  }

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
    let body = null;
    try { body = await r.json(); } catch (e) { body = null; }
    if (r.status === 401 && body && body.error === 'elevate') {
      // The write needs the password (doc 34 §7): the dialog asks for it.
      const err = new Error(t('need_password'));
      err.elevate = body.level || 3;
      throw err;
    }
    if (r.status === 401 && page !== 'login') {
      location.href = '/admin/login';
      throw new Error('');
    }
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
    const top = el('div');
    if (main instanceof Node) top.appendChild(main); else if (main !== undefined && main !== null) top.textContent = String(main);
    d.appendChild(top);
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

  function smallBtn(label, onClick, danger) {
    const b = el('button', 'btn-plain btn-small' + (danger ? ' danger' : ''), label);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  // Write levels (doc 34 §7.1; the server decides, this only shapes the dialog).
  const L1 = ['alarm_handle', 'device_pin', 'device_unpin', 'device_note', 'device_group', 'device_bind', 'device_unbind',
    'device_channel', 'device_macs', 'device_update_push', 'user_enable', 'relay_test', 'ddns_test', 'cert_csr_discard',
    'update_offer_ignore', 'update_check_now'];
  const L2 = ['user_create', 'user_passwd', 'user_disable', 'token_revoke', 'release_upload', 'release_promote', 'release_reissue',
    'backup_now', 'audit_purge', 'config_set', 'cert_csr_create', 'cert_upload', 'update_offer_accept', 'update_source_set',
    'acme_renew_now'];
  function levelOf(act) {
    if (L1.indexOf(act) >= 0) return 1;
    if (L2.indexOf(act) >= 0 || /^(relay|idsrv|ddns)_/.test(act)) return 2;
    return 3;
  }
  function confirmExpected(act, extra) {
    const x = extra || {};
    if (act === 'user_delete' || act === 'user_admin') return String(x.name || '');
    if (act === 'device_delete') return String(x.id || '');
    if (act === 'allow_add' || act === 'allow_remove') return String(x.cidr || '');
    if (act === 'release_withdraw') return x.platform + ' ' + x.build;
    if (act === 'cert_publish') return String(x.name || '');
    const words = { cert_rollback: 'rollback', service_restart: 'restart', cert_pinned_rotate: 'rotate', acme_set: 'ACME', cluster_resync: 'resync' };
    return words[act] || act;
  }
  // Confirmation windows of this session: time (ms) until L1 / L2 writes need the password again.
  const WIN = { l1: 0, l2: 0 };
  let ME = '';
  function setWindows(w) {
    if (!w) return;
    const now = Date.now();
    WIN.l1 = now + (w.l1 || 0) * 1000;
    WIN.l2 = now + (w.l2 || 0) * 1000;
    showWindow();
  }
  function windowOpen(level) {
    const now = Date.now() + 5000;
    return level === 1 ? WIN.l1 > now : (level === 2 ? WIN.l2 > now : false);
  }
  function showWindow() {
    const e = document.getElementById('window');
    if (!e) return;
    const left = Math.max(0, Math.round((WIN.l2 - Date.now()) / 60000));
    const left1 = Math.max(0, Math.round((WIN.l1 - Date.now()) / 60000));
    if (WIN.l1 > Date.now()) {
      e.textContent = t('window_open').replace('{l1}', left1).replace('{l2}', left);
      e.hidden = false;
    } else e.hidden = true;
  }
  setInterval(showWindow, 30000);

  // A confirmation dialog for one write. fields: [{ name, label, type, value }].
  // The password is asked for when the write's level needs it (always for L3,
  // otherwise only outside an open window); L3 also asks for the target again.
  function actionDialog(action, titleKey, target, fields, extra, onDone) {
    const level = levelOf(action);
    const needPw = level >= 3 || !windowOpen(level);
    if (!needPw && !(fields && fields.length) && level === 1) {
      // L1 inside the window with nothing to fill in: no dialog at all.
      return send({}).then(done).catch(e => {
        if (e.elevate) openDialog(true);
        else showError(e.message);
      });
    }
    openDialog(needPw);

    async function send(values) {
      const body = Object.assign({ action: action }, extra || {}, values);
      const resp = await api('/admin/api/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-QRD-CSRF': CSRF },
        body: JSON.stringify(body),
      });
      if (resp && resp.windows) setWindows(resp.windows);
      return resp;
    }

    function done(resp) {
      if (onDone) onDone(resp); else location.reload();
    }

    function openDialog(withPw) {
      const dlg = el('dialog', 'action-dialog');
      const form = el('form');
      form.method = 'dialog';
      form.appendChild(el('h3', null, t(titleKey)));
      if (target) {
        const p = el('p', 'sub');
        p.textContent = t('confirm_target') + ': ' + target;
        form.appendChild(p);
      }
      if (level >= 3) form.appendChild(el('p', 'warn-note', t('l3_note')));
      const inputs = {};
      const addField = (name, label, type, value, labelText, options) => {
        const l = el('label', type === 'checkbox' ? 'check-label' : null, type === 'checkbox' ? '' : (labelText || t(label)));
        let i;
        if (type === 'select') {
          i = el('select');
          (options || []).forEach(o => {
            const op = el('option', null, o.text);
            op.value = o.value;
            i.appendChild(op);
          });
          if (value != null) i.value = value;
        } else {
          i = el('input');
          i.type = type || 'text';
          i.autocomplete = type === 'password' ? (name === 'password' ? 'current-password' : 'new-password') : 'off';
          if (type === 'checkbox') i.checked = !!value;
          else if (value != null) i.value = value;
        }
        i.name = name;
        l.appendChild(i);
        if (type === 'checkbox') l.appendChild(document.createTextNode(' ' + (labelText || t(label))));
        form.appendChild(l);
        inputs[name] = i;
      };
      (fields || []).forEach(f => addField(f.name, f.label, f.type, f.value, null, f.options));
      let pwShown = false;
      const showPw = () => {
        if (pwShown) return;
        pwShown = true;
        addField('password', 'field_admin_password', 'password');
        if (level < 3) form.insertBefore(el('p', 'sub', t('window_note')), inputs.password.parentNode.nextSibling);
      };
      if (withPw) showPw();
      if (level >= 3) {
        const want = confirmExpected(action, Object.assign({}, extra || {}));
        const fromField = (fields || []).some(f => f.name === 'cidr');
        addField('confirm', '', 'text', '', fromField ? t('field_confirm_same') : t('field_confirm').replace('{x}', want));
      }
      const err = el('p', 'error');
      err.hidden = true;
      form.appendChild(err);
      const btns = el('div', 'dialog-buttons');
      const cancel = el('button', 'btn-plain', t('cancel'));
      cancel.type = 'button';
      const ok = el('button', level >= 3 ? 'btn btn-danger' : 'btn', t('confirm'));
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
        const values = {};
        Object.keys(inputs).forEach(k => {
          const i = inputs[k];
          values[k] = i.type === 'checkbox' ? i.checked : (i.type === 'number' ? Number(i.value) : i.value);
        });
        let resp;
        try {
          resp = await send(values);
        } catch (e) {
          if (e.elevate) showPw();
          err.textContent = e.message;
          err.hidden = !e.message;
          ok.disabled = false;
          if (inputs.password) { inputs.password.value = ''; inputs.password.focus(); }
          return;
        }
        close();
        done(resp);
      });
      dlg.showModal();
      const first = (fields && fields.length) ? inputs[fields[0].name] : (inputs.password || inputs.confirm);
      if (first) first.focus();
    }
  }

  function applyI18n() {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.querySelectorAll('[data-i18n]').forEach(e => { e.textContent = t(e.dataset.i18n); });
    const title = document.getElementById('title');
    if (title) title.textContent = t('title_' + page);
    document.title = 'QRDesk · ' + (page === 'login' ? t('console') : t('title_' + page));
    document.querySelectorAll('nav a').forEach(a => {
      if ((a.dataset.nav || '').split(' ').indexOf(page) >= 0) {
        a.classList.add('active');
        const g = a.closest('details');
        if (g) g.open = true;
      }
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

  // ---------------------------------------------------------------- start page (doc 34 §3.2, §4)

  function certLabel(c) {
    return t('cert_' + c.cert);
  }

  function certPanel(certs, withLink) {
    const p = el('div', 'panel');
    const h = el('h2', null, t('cert_panel'));
    if (withLink) {
      const a = el('a', 'more-link', t('cert_manage'));
      a.href = '/admin/certs';
      h.appendChild(a);
    }
    p.appendChild(h);
    if (!certs || !certs.length) p.appendChild(el('div', 'empty', t('none')));
    (certs || []).forEach(c => {
      const row = el('div', 'cert-row cert-' + (c.level || 'none'));
      const days = el('div', 'cert-days', c.present ? String(c.days_left) : '—');
      row.appendChild(days);
      const info = el('div');
      info.appendChild(el('div', null, certLabel(c) + (c.present ? ' · ' + t('cert_days_unit') : '')));
      const sub = c.present
        ? (c.days_left < 0 ? t('cert_expired_on') : t('cert_until')) + ' ' + fmtTime(c.not_after) + (c.names && c.names.length ? ' · ' + c.names.slice(0, 3).join(', ') : '')
        : (c.error || t('cert_missing'));
      info.appendChild(el('div', 'sub', sub));
      row.appendChild(info);
      p.appendChild(row);
    });
    return p;
  }

  function todoText(x) {
    switch (x.kind) {
      case 'alarm': return t('todo_alarm').replace('{name}', alarmName({ typ: x.typ, name: String(x.typ) })).replace('{n}', x.count);
      case 'cert': return t(x.days_left < 0 ? 'todo_cert_expired' : 'todo_cert').replace('{cert}', t('cert_' + x.cert)).replace('{days}', x.days_left);
      case 'update_failed': return t('todo_update_failed').replace('{n}', x.count);
      case 'offer': return t('todo_offer').replace('{tag}', x.tag).replace('{build}', x.build);
      case 'renew': return t('todo_renew').replace('{platform}', x.platform).replace('{build}', x.build).replace('{days}', x.days_left);
      case 'backup_old': return t('todo_backup_old').replace('{days}', x.days);
      case 'pin_offline': return t('todo_pin_offline').replace('{name}', x.name || x.id);
      default: return x.kind;
    }
  }

  function bars(values, labels) {
    const box = el('div');
    const b = el('div', 'bars');
    const max = Math.max(1, ...values);
    values.forEach((v, i) => {
      const s = el('span');
      s.style.height = Math.round(v / max * 100) + '%';
      s.title = (labels ? labels[i] + ': ' : '') + v;
      b.appendChild(s);
    });
    box.appendChild(b);
    if (labels) {
      const x = el('div', 'bars-x');
      labels.forEach(l => x.appendChild(el('span', null, l)));
      box.appendChild(x);
    }
    return box;
  }

  function spark(daily) {
    const s = el('span', 'spark');
    const max = Math.max(1, ...(daily || [0]));
    (daily || []).slice(-14).forEach(v => {
      const b = el('span');
      b.style.height = Math.max(1, Math.round(v / max * 18)) + 'px';
      s.appendChild(b);
    });
    s.title = t('conn_30d') + ': ' + (daily || []).reduce((a, b) => a + b, 0);
    return s;
  }

  function devLabel(r) {
    return r.note || r.name || r.hostname || r.id;
  }

  async function viewOverview() {
    const d = await api('/admin/api/overview');
    const c = content();
    const cards = el('div', 'cards');
    cards.appendChild(card(t('devices_online'), d.devices_online + ' / ' + d.devices_total));
    cards.appendChild(card(t('connections_today'), d.connections_today));
    const un = card(t('alarms_unhandled'), d.alarms_unhandled);
    if (d.alarms_unhandled > 0) un.classList.add('card-warn');
    cards.appendChild(un);
    cards.appendChild(card(t('server_version'), d.server_version));
    const up = card(t('uptime'), fmtDuration(d.uptime_secs));
    up.title = t('started_at') + ' ' + fmtTime(d.started_at);
    cards.appendChild(up);
    c.appendChild(cards);

    const grid = el('div', 'home-grid');
    const left = el('div');
    const right = el('div');
    grid.appendChild(left);
    grid.appendChild(right);
    c.appendChild(grid);

    // To-do
    const tp = el('div', 'panel');
    tp.appendChild(el('h2', null, t('todo_title')));
    const todo = d.todo || [];
    if (!todo.length) tp.appendChild(tag(t('todo_none'), 'ok'));
    else {
      const ul = el('ul', 'todo');
      todo.forEach(x => {
        const li = el('li');
        li.appendChild(el('span', 'lvl lvl-' + x.level));
        li.appendChild(el('span', null, todoText(x)));
        if (x.link) {
          const a = el('a', 'go', t('todo_go'));
          a.href = x.link;
          li.appendChild(a);
        }
        ul.appendChild(li);
      });
      tp.appendChild(ul);
    }
    left.appendChild(tp);

    // Frequent devices
    const fp = el('div', 'panel');
    const fh = el('h2', null, t('frequent_title'));
    const fa = el('a', 'more-link', t('all_devices'));
    fa.href = '/admin/devices';
    fh.appendChild(fa);
    fp.appendChild(fh);
    const fr = el('div', 'freq');
    (d.frequent || []).forEach(r => {
      const a = el('a');
      a.href = '/admin/devices/' + encodeURIComponent(r.id);
      const top = el('div');
      if (r.pinned) top.appendChild(el('span', 'star on', '★'));
      top.appendChild(document.createTextNode(devLabel(r)));
      a.appendChild(top);
      const sub = el('div', 'sub');
      sub.appendChild(r.online ? tag(t('online'), 'ok') : tag(t('offline'), 'off'));
      sub.appendChild(document.createTextNode(' ' + r.id + ' · ' + t('conn_30d_n').replace('{n}', r.conn_30d)));
      a.appendChild(sub);
      fr.appendChild(a);
    });
    if (!(d.frequent || []).length) fr.appendChild(el('div', 'empty', t('none')));
    fp.appendChild(fr);
    left.appendChild(fp);

    // Recent connections
    const rp = el('div', 'panel');
    const rh = el('h2', null, t('recent_connections'));
    const ra = el('a', 'more-link', t('more'));
    ra.href = '/admin/audit';
    rh.appendChild(ra);
    rp.appendChild(rh);
    rp.appendChild(table(auditCols('conn'), d.recent_connections || []));
    left.appendChild(rp);

    // Right column: certificates, trend, checks, versions
    right.appendChild(certPanel(d.certs, true));
    const trend = d.trend7 || [];
    const tr = el('div', 'panel');
    tr.appendChild(el('h2', null, t('trend7')));
    tr.appendChild(bars(trend.map(x => x.n), trend.map(x => x.day.slice(5))));
    right.appendChild(tr);
    const ck = el('div', 'panel');
    const ckh = el('h2', null, t('checks'));
    const cka = el('a', 'more-link', t('more'));
    cka.href = '/admin/health';
    ckh.appendChild(cka);
    ck.appendChild(ckh);
    if (!d.checks_warn || d.checks_warn.length === 0) ck.appendChild(tag(t('checks_all_ok'), 'ok'));
    else {
      ck.appendChild(el('p', 'sub', d.checks_ok + ' ' + t('checks_ok_n')));
      ck.appendChild(checkTable(d.checks_warn));
    }
    right.appendChild(ck);
    const vp = el('div', 'panel');
    const vh = el('h2', null, t('version_dist'));
    const va = el('a', 'more-link', t('more'));
    va.href = '/admin/updates';
    vh.appendChild(va);
    vp.appendChild(vh);
    vp.appendChild(table([
      { k: 'col_platform', v: r => r.platform },
      { k: 'col_build', v: r => r.build, cls: 'num' },
      { k: 'col_devices', v: r => r.devices, cls: 'num' },
    ], d.versions));
    right.appendChild(vp);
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

  // ---------------------------------------------------------------- devices (doc 34 §3.3)

  function flagTags(r) {
    const box = el('span');
    (r.flags || []).forEach(f => {
      if (f === 'test_channel') return;
      const kind = (f === 'alarm' || f === 'update_failed') ? 'warn' : (f === 'old_ids' ? 'off' : 'info');
      const s = tag(t('flag_' + f), kind);
      s.classList.add('flagtag');
      box.appendChild(s);
    });
    return box;
  }

  function versionText(r) {
    return (r.version || '') + (r.build ? ' (' + r.build + ')' : '');
  }

  function starBtn(r, after) {
    const b = el('button', 'star' + (r.pinned ? ' on' : ''), r.pinned ? '★' : '☆');
    b.type = 'button';
    b.title = t(r.pinned ? 'act_device_unpin' : 'act_device_pin');
    b.addEventListener('click', ev => {
      ev.stopPropagation();
      const act = r.pinned ? 'device_unpin' : 'device_pin';
      actionDialog(act, 'act_' + act, devLabel(r) + ' · ' + r.id, [], { id: r.id }, after);
    });
    return b;
  }

  // The write actions of one device (row buttons, drawer, detail page).
  function deviceActions(r, after) {
    return rowButtons([
      smallBtn(t('act_device_note'), () => actionDialog('device_note', 'act_device_note', r.id,
        [{ name: 'note', label: 'field_note_name', value: r.note || '' }], { id: r.id }, after)),
      smallBtn(t('act_device_bind'), () => actionDialog('device_bind', 'act_device_bind', r.id,
        [{ name: 'user', label: 'field_user' }], { id: r.id }, after)),
      r.account ? smallBtn(t('act_device_unbind'), () => actionDialog('device_unbind', 'act_device_unbind',
        r.id + ' · ' + r.account, [], { id: r.id }, after)) : null,
      r.channel === 'test'
        ? smallBtn(t('act_device_channel_stable'), () => actionDialog('device_channel', 'act_device_channel_stable', r.id, [], { id: r.id, channel: 'stable' }, after))
        : smallBtn(t('act_device_channel_test'), () => actionDialog('device_channel', 'act_device_channel_test', r.id, [], { id: r.id, channel: 'test' }, after)),
      smallBtn(t('act_device_macs'), () => actionDialog('device_macs', 'act_device_macs', r.id,
        [{ name: 'macs', label: 'field_macs' }], { id: r.id }, after)),
      r.online && r.build ? smallBtn(t('act_device_update_push'), () => actionDialog('device_update_push', 'act_device_update_push',
        r.id + (r.version ? ' · ' + versionText(r) : ''), [], { id: r.id }, after)) : null,
    ]);
  }

  function groupActions(r, after) {
    const opts = [];
    if (r.verdict) opts.push(smallBtn(t('act_group_auto'), () => actionDialog('device_group', 'act_group_auto', r.id, [], { id: r.id, verdict: 'auto' }, after)));
    if (r.verdict !== 'distinct') opts.push(smallBtn(t('act_group_distinct'), () => actionDialog('device_group', 'act_group_distinct', r.id, [], { id: r.id, verdict: 'distinct' }, after)));
    if (r.verdict !== 'hidden') opts.push(smallBtn(t('act_group_hidden'), () => actionDialog('device_group', 'act_group_hidden', r.id, [], { id: r.id, verdict: 'hidden' }, after)));
    opts.push(smallBtn(t('act_group_merge'), () => actionDialog('device_group', 'act_group_merge', r.id,
      [{ name: 'with', label: 'field_merge_with' }], { id: r.id, verdict: 'merge' }, after)));
    return rowButtons(opts);
  }

  function kv(pairs) {
    const dl = el('dl', 'kv');
    pairs.forEach(p => {
      if (p[1] === undefined || p[1] === null || p[1] === '') return;
      dl.appendChild(el('dt', null, t(p[0])));
      const dd = el('dd');
      if (p[1] instanceof Node) dd.appendChild(p[1]); else dd.textContent = String(p[1]);
      dl.appendChild(dd);
    });
    return dl;
  }

  // Detail content for the drawer and the detail page.
  async function deviceDetail(id, box, after) {
    const d = await api('/admin/api/device/' + encodeURIComponent(id));
    const r = d.device;
    clear(box);
    const h = el('h2');
    h.appendChild(starBtn(r, after));
    h.appendChild(document.createTextNode(' ' + devLabel(r)));
    box.appendChild(h);
    const st = el('div', 'sub');
    st.appendChild(r.online ? tag(t('online'), 'ok') : tag(t('offline'), 'off'));
    st.appendChild(document.createTextNode(' ' + r.id + ' · ' + (r.platform || '') + ' · ' + versionText(r)));
    box.appendChild(st);
    box.appendChild(flagTags(r));
    box.appendChild(kv([
      ['col_note_name', r.note],
      ['col_name', r.name],
      ['col_hostname', r.hostname],
      ['col_account', r.account],
      ['col_channel', r.channel],
      ['col_update', r.update ? updateCell(r.update) : ''],
      ['col_last_seen', fmtTime(r.last_seen)],
      ['col_last_ip', r.last_ip],
      ['col_api', r.api_scheme ? r.api_scheme + ' ' + (r.api_host || '') : ''],
      ['col_registered', fmtTime(r.created)],
      ['col_macs', (r.macs || []).join(' ')],
      ['col_uuid', r.uuid_hint],
      ['conn_30d', String(r.conn_30d || 0)],
    ]));
    box.appendChild(deviceActions(r, after));
    // The machine's other records.
    const g = d.group || {};
    const gb = el('div', 'group-box');
    gb.appendChild(el('h3', null, t('group_title')));
    if ((g.members || []).length > 1) {
      gb.appendChild(el('p', 'sub', t('group_reason') + ': ' + (g.reasons || []).map(x => t('reason_' + x)).join(', ')));
      gb.appendChild(table([
        { k: 'col_id', v: m => m.id, cls: 'mono' },
        { k: 'col_status', v: m => m.online ? tag(t('online'), 'ok') : tag(t('offline'), 'off') },
        { k: 'col_last_seen', v: m => fmtTime(m.last_seen) },
        { k: 'col_version', v: versionText },
        { k: 'actions', v: m => m.id === r.id ? '' : (() => { const a = el('a', null, t('open')); a.href = '/admin/devices/' + encodeURIComponent(m.id); return a; })() },
      ], g.members));
    } else {
      gb.appendChild(el('p', 'sub', t('group_single')));
    }
    gb.appendChild(groupActions(r, after));
    const members = g.members || [];
    if (members.length > 1 && members[0].id !== r.id) {
      gb.appendChild(el('p', 'sub', t('delete_old_note')));
      gb.appendChild(smallBtn(t('act_device_delete'), () => actionDialog('device_delete', 'act_device_delete', r.id, [], { id: r.id },
        () => { location.href = '/admin/devices'; }), true));
    }
    box.appendChild(gb);
    box.appendChild(el('h3', null, t('detail_incoming')));
    box.appendChild(table(auditCols('conn'), d.incoming));
    box.appendChild(el('h3', null, t('detail_outgoing')));
    box.appendChild(table([
      { k: 'col_time', v: x => fmtTime(x.at) },
      { k: 'col_device', v: x => stack(x.device_name || x.device, x.device_name ? x.device : '') },
      { k: 'col_ip', v: x => x.ip || '', cls: 'mono' },
      { k: 'col_auth', v: x => x.auth },
    ], d.outgoing));
    box.appendChild(el('h3', null, t('kind_file')));
    box.appendChild(table(auditCols('file'), d.files));
    box.appendChild(el('h3', null, t('kind_alarm')));
    box.appendChild(table(auditCols('alarm'), d.alarms));
    if (r.nics_detail && r.nics_detail.length) {
      box.appendChild(el('h3', null, t('col_nics')));
      box.appendChild(table([
        { k: 'col_name', v: n => n.name || '' },
        { k: 'col_mac', v: n => n.mac || '', cls: 'mono' },
      ], r.nics_detail));
    }
  }

  function openDrawer(id, after) {
    let dr = document.getElementById('drawer');
    if (!dr) {
      dr = el('div', 'drawer');
      dr.id = 'drawer';
      document.body.appendChild(dr);
      document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !document.querySelector('dialog[open]')) closeDrawer(); });
    }
    clear(dr);
    dr.hidden = false;
    const close = el('button', 'btn-plain btn-small close', '✕');
    close.type = 'button';
    close.addEventListener('click', closeDrawer);
    dr.appendChild(close);
    const full = el('a', 'sub', t('open_page'));
    full.href = '/admin/devices/' + encodeURIComponent(id);
    dr.appendChild(full);
    const box = el('div');
    dr.appendChild(box);
    const reload = () => { deviceDetail(id, box, reload).catch(e => showError(e.message)); if (after) after(); };
    deviceDetail(id, box, reload).catch(e => { box.textContent = e.message; });
  }

  function closeDrawer() {
    const dr = document.getElementById('drawer');
    if (dr) dr.hidden = true;
  }

  async function viewDevice() {
    const id = decodeURIComponent(location.pathname.split('/').pop() || '');
    const box = el('div', 'panel');
    content().appendChild(box);
    const back = el('a', null, '← ' + t('nav_devices'));
    back.href = '/admin/devices';
    toolbar().appendChild(back);
    const reload = () => deviceDetail(id, box, reload).catch(e => showError(e.message));
    await deviceDetail(id, box, reload);
    document.getElementById('title').textContent = t('title_device') + ' · ' + id;
  }

  async function viewDevices() {
    const qs = new URLSearchParams(location.search);
    const state = {
      view: qs.get('view') || 'frequent', q: qs.get('q') || '', platform: qs.get('platform') || '',
      account: qs.get('account') || '', channel: qs.get('channel') || '', flag: qs.get('flag') || '',
      sort: qs.get('sort') || '', page: parseInt(qs.get('page') || '1', 10) || 1,
    };
    const tabs = el('div', 'tabs');
    const bar = toolbar();
    const q = el('input');
    q.type = 'search';
    q.placeholder = t('search_devices');
    q.value = state.q;
    const sel = (key, opts) => {
      const s = selectEl([{ value: '', label: t('filter_' + key) }].concat(opts), state[key]);
      s.addEventListener('change', () => { state[key] = s.value; state.page = 1; load(); });
      return s;
    };
    const platformSel = sel('platform', []);
    const accountSel = sel('account', []);
    const channelSel = sel('channel', [{ value: 'stable', label: 'stable' }, { value: 'test', label: 'test' }]);
    const flagSel = sel('flag', ['update_failed', 'outdated', 'alarm', 'old_ids', 'pin_offline'].map(f => ({ value: f, label: t('flag_' + f) })));
    const sortSel = sel('sort', ['frequent', 'name', 'last_seen', 'version', 'platform'].map(f => ({ value: f, label: t('sort_' + f) })));
    [q, platformSel, accountSel, channelSel, flagSel, sortSel].forEach(x => bar.appendChild(x));
    q.addEventListener('keydown', ev => { if (ev.key === 'Enter') { state.q = q.value; state.page = 1; load(); } });
    q.addEventListener('search', () => { state.q = q.value; state.page = 1; load(); });
    const c = content();
    c.appendChild(tabs);
    const body = el('div');
    c.appendChild(body);
    const pager = el('div', 'pager');
    c.appendChild(pager);
    const fill = (s, values) => {
      const keep = s.value;
      while (s.options.length > 1) s.remove(1);
      values.forEach(v => { const o = el('option', null, v); o.value = v; s.appendChild(o); });
      s.value = keep;
    };

    async function load() {
      showError('');
      const p = {};
      Object.keys(state).forEach(k => { if (state[k] && !(k === 'page' && state[k] === 1)) p[k] = String(state[k]); });
      history.replaceState(null, '', '/admin/devices' + (Object.keys(p).length ? '?' + new URLSearchParams(p).toString() : ''));
      const d = await api('/admin/api/devices?' + new URLSearchParams(p).toString());
      clear(tabs);
      [['frequent', d.counts.machines], ['all', d.counts.machines], ['online', d.counts.online], ['duplicates', d.counts.duplicates]].forEach(x => {
        const a = el('a', state.view === x[0] ? 'active' : null, t('view_' + x[0]));
        a.href = '#';
        a.appendChild(el('span', 'count', String(x[1])));
        a.addEventListener('click', ev => { ev.preventDefault(); state.view = x[0]; state.page = 1; load(); });
        tabs.appendChild(a);
      });
      fill(platformSel, d.facets.platforms || []);
      fill(accountSel, d.facets.accounts || []);
      clear(body);
      clear(pager);
      const again = () => load().catch(e => showError(e.message));
      if (state.view === 'duplicates') {
        if (!d.groups.length) body.appendChild(el('div', 'panel empty', t('dup_none')));
        body.appendChild(el('p', 'sub', t('dup_note')));
        d.groups.forEach(g => {
          const p = el('div', 'panel');
          p.appendChild(el('h2', null, t(g.kind === 'strong' ? 'dup_strong' : 'dup_weak') + ' · ' + g.reasons.map(x => t('reason_' + x)).join(', ')));
          p.appendChild(table([
            { k: 'col_name', v: r => stack(devLabel(r), r.hostname) },
            { k: 'col_id', v: r => r.id, cls: 'mono' },
            { k: 'col_status', v: r => r.online ? tag(t('online'), 'ok') : tag(t('offline'), 'off') },
            { k: 'col_last_seen', v: r => fmtTime(r.last_seen) },
            { k: 'col_version', v: versionText },
            { k: 'col_macs', v: r => (r.macs || []).join(' '), cls: 'mono' },
            { k: 'col_verdict', v: r => r.verdict ? t('verdict_' + r.verdict) : '' },
            { k: 'actions', v: r => groupActions(r, again) },
          ], g.members));
          body.appendChild(p);
        });
        return;
      }
      const w = table([
        { k: '', v: r => starBtn(r, again) },
        { k: 'col_name', v: r => stack(devLabel(r), [r.note && r.name !== r.note ? r.name : '', r.hostname !== r.name ? r.hostname : ''].filter(Boolean).join(' · ')) },
        { k: 'col_id', v: r => stack(r.id, (r.old_ids || []).length ? t('old_ids_n').replace('{n}', r.old_ids.length) : ''), cls: 'mono' },
        { k: 'col_status', v: r => r.online ? tag(t('online'), 'ok') : stack(tag(t('offline'), 'off'), fmtTime(r.last_seen)) },
        { k: 'col_account', v: r => r.account || '' },
        { k: 'col_platform', v: r => r.platform },
        { k: 'col_version', v: r => stack(versionText(r), r.channel === 'test' ? 'test' : '') },
        { k: 'conn_30d', v: r => { const s = el('span'); s.appendChild(spark(r.daily)); s.appendChild(document.createTextNode(' ' + r.conn_30d)); return s; } },
        { k: 'col_flags', v: flagTags },
      ], d.items);
      w.querySelectorAll('tbody tr').forEach((tr, i) => {
        tr.classList.add('clickable');
        tr.addEventListener('click', () => openDrawer(d.items[i].id, again));
      });
      body.appendChild(w);
      const pages = Math.max(1, Math.ceil(d.total / d.per_page));
      pager.appendChild(el('span', 'sub', t('pager').replace('{total}', d.total).replace('{page}', d.page).replace('{pages}', pages)));
      if (d.page > 1) pager.appendChild(smallBtn(t('prev'), () => { state.page--; load(); }));
      if (d.page < pages) pager.appendChild(smallBtn(t('next'), () => { state.page++; load(); }));
    }
    await load();
    const open = qs.get('open');
    if (open) openDrawer(open, () => load());
  }

  function infoText(info) {
    if (info === null || info === undefined) return '';
    // b51: certificate expiry (2001) in words.
    if (typeof info === 'object' && info.cert && typeof info.days_left === 'number') {
      return t(info.days_left < 0 ? 'todo_cert_expired' : 'todo_cert').replace('{cert}', t('cert_' + info.cert)).replace('{days}', info.days_left);
    }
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
        { k: 'col_alarm', v: r => stack(alarmName(r), String(r.typ)), cls: 'nowrap' },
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
    const purge = smallBtn(t('act_audit_purge'), () => actionDialog('audit_purge', 'act_audit_purge', '',
      [{ name: 'days', label: 'field_purge_days', type: 'number', value: '365' }], {}, null));
    [kind, dev, since, go, csv, purge].forEach(x => bar.appendChild(x));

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
      { k: 'col_account', v: r => { const a = el('a', null, r.name); a.href = '/admin/users/' + encodeURIComponent(r.name); return a; } },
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
      { k: 'col_channels', v: r => r.channels.map(channelText).join(', ') },
      {
        k: 'actions', v: r => rowButtons([
          smallBtn(t('act_user_passwd'), () => actionDialog('user_passwd', 'act_user_passwd', r.name,
            [{ name: 'new_password', label: 'field_new_password', type: 'password' }], { name: r.name })),
          r.enabled
            ? smallBtn(t('act_user_disable'), () => actionDialog('user_disable', 'act_user_disable', r.name, [], { name: r.name }))
            : smallBtn(t('act_user_enable'), () => actionDialog('user_enable', 'act_user_enable', r.name, [], { name: r.name })),
          r.name === ME ? null : smallBtn(t(r.is_admin ? 'act_user_admin_off' : 'act_user_admin_on'), () => actionDialog('user_admin',
            r.is_admin ? 'act_user_admin_off' : 'act_user_admin_on', r.name, [], { name: r.name, on: !r.is_admin }), true),
          r.name === ME ? null : smallBtn(t('act_user_delete'), () => actionDialog('user_delete', 'act_user_delete', r.name, [], { name: r.name }), true),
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
    if ((d.upload || {}).enabled) c.appendChild(reissueForm());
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
    await githubSection(c);
  }

  // GitHub Releases as an update source (doc 34 §6): settings, the last
  // check and the candidate versions. Nothing is published without "accept".
  async function githubSection(c) {
    const d = await api('/admin/api/update-source');
    const sec = section('gh_title');
    sec.id = 'github';
    const src = d.source;
    const keyNote = d.key_id ? 'key_id ' + d.key_id : t('gh_no_key');
    sec.appendChild(kv([
      ['gh_repo', src.repo + (src.mirror ? ' · ' + t('gh_mirror') + ' ' + src.mirror : '')],
      ['gh_state', src.enabled ? t('gh_enabled').replace('{h}', src.interval_h) : t('gh_disabled')],
      ['gh_checked', src.checked_at ? fmtTime(new Date(src.checked_at * 1000).toISOString()) : '—'],
      ['gh_key', keyNote],
      ['gh_last_error', src.last_error],
    ]));
    if (!d.updates_enabled) sec.appendChild(el('p', 'warn-note', t('gh_updates_off')));
    sec.appendChild(rowButtons([
      smallBtn(t('act_update_check_now'), () => actionDialog('update_check_now', 'act_update_check_now', src.repo, [], {}, null)),
      smallBtn(t('act_update_source_set'), () => actionDialog('update_source_set', 'act_update_source_set', '', [
        { name: 'repo', label: 'gh_repo', value: src.repo },
        { name: 'mirror', label: 'gh_mirror_field', value: src.mirror || '' },
        { name: 'interval_h', label: 'gh_interval', type: 'number', value: String(src.interval_h) },
        { name: 'enabled_text', label: 'gh_enable_field', value: src.enabled ? 'Y' : 'N' },
        { name: 'include_pre_text', label: 'gh_pre_field', value: src.include_pre ? 'Y' : 'N' },
      ], {}, null)),
    ]));
    sec.appendChild(el('p', 'sub', t('gh_note')));
    const stateTag = o => {
      if (o.state === 'downloading' && o.progress) {
        return tag(t('gh_st_downloading') + ' ' + Math.floor(100 * o.progress.done / Math.max(1, o.progress.total)) + '%', 'info');
      }
      return tag(t('gh_st_' + o.state), o.state === 'published' ? 'ok' : (o.state === 'failed' ? 'warn' : ''));
    };
    const usableTag = o => {
      const cls = o.usable === 'ok' ? 'ok' : (o.usable === 'bad_sig' ? 'err' : 'warn');
      const w = el('span');
      w.appendChild(tag(t('gh_us_' + o.usable), cls));
      if (o.reason) w.appendChild(el('div', 'sub', t('gh_reason_' + o.reason) !== 'gh_reason_' + o.reason ? t('gh_reason_' + o.reason) : o.reason));
      return w;
    };
    if ((d.offers || []).length) {
      sec.appendChild(table([
        { k: 'col_tag', v: o => stack(o.tag || '', fmtTime(o.published_at)) },
        { k: 'col_platform', v: o => o.platform },
        { k: 'col_build', v: o => o.build, cls: 'num' },
        { k: 'col_channel', v: o => o.channel },
        { k: 'col_size', v: o => o.size ? fmtBytes(o.size) : '', cls: 'num' },
        { k: 'gh_check', v: o => usableTag(o) },
        { k: 'col_state', v: o => stateTag(o) },
        {
          k: 'actions', v: o => {
            const tgt = o.tag + ' · ' + o.platform + ' build ' + o.build + ' (' + o.channel + ')';
            const can = o.usable === 'ok' && ['new', 'failed', 'ignored'].indexOf(o.state) >= 0;
            return rowButtons([
              can ? smallBtn(t(o.reason === 'promote' ? 'act_update_offer_promote' : 'act_update_offer_accept'), () => offerDialog(o, tgt)) : null,
              o.state === 'new' ? smallBtn(t('act_update_offer_ignore'), () => actionDialog('update_offer_ignore', 'act_update_offer_ignore', tgt, [], { offer_id: o.id }, null)) : null,
            ]);
          },
        },
      ], d.offers));
    }
    const rels = (d.releases || []).filter(r => r.status !== 'indexed');
    if (rels.length) {
      const ul = el('ul', 'sub');
      rels.forEach(r => ul.appendChild(el('li', null, r.tag + ' · ' + t('gh_rel_' + r.status) + (r.server_asset ? ' · ' + t('gh_server_asset') : ''))));
      sec.appendChild(ul);
    }
    c.appendChild(sec);
    if (new URLSearchParams(location.search).get('tab') === 'github') sec.scrollIntoView();
    if ((d.offers || []).some(o => ['queued', 'downloading', 'verifying'].indexOf(o.state) >= 0)) setTimeout(() => location.reload(), 3000);
  }

  // Accepting a version: what will happen, the notes as plain text, the SHA-256.
  function offerDialog(o, tgt) {
    actionDialog('update_offer_accept', o.reason === 'promote' ? 'act_update_offer_promote' : 'act_update_offer_accept',
      tgt + ' · SHA-256 ' + (o.sha256 || '') + '\n' + t('gh_accept_note').replace('{channel}', o.channel) +
      (o.notes ? '\n\n' + o.notes.slice(0, 1500) : ''), [], { offer_id: o.id }, null);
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
      if (!mf || !sf || !fi || (!pw.value && !windowOpen(2))) {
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

  // Reissue (doc 34 phase 2): the same installer with a new signed manifest,
  // as `release reissue` (promotion to stable, renewal before 180 days).
  function reissueForm() {
    const box = el('section', 'upload');
    box.appendChild(el('h2', null, t('reissue_title')));
    box.appendChild(el('p', 'sub', t('reissue_note')));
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
    const pw = field('field_admin_password', 'password');
    const btn = el('button', 'btn', t('reissue_go'));
    btn.type = 'submit';
    form.appendChild(btn);
    const err = el('p', 'error');
    err.hidden = true;
    const okMsg = el('p', 'sub');
    form.appendChild(err);
    form.appendChild(okMsg);
    box.appendChild(form);
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      err.hidden = true;
      const mf = man.files[0], sf = sig.files[0];
      if (!mf || !sf || (!pw.value && !windowOpen(2))) {
        err.textContent = t('upload_missing');
        err.hidden = false;
        return;
      }
      btn.disabled = true;
      try {
        const r = await api('/admin/api/release/reissue', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-QRD-CSRF': CSRF },
          body: JSON.stringify({ manifest: b64(new Uint8Array(await mf.arrayBuffer())), sig: (await sf.text()).trim(), password: pw.value }),
        });
        okMsg.textContent = r.message || t('upload_done');
        setTimeout(() => location.reload(), 1500);
      } catch (e) {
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

  async function viewAccess() {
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

  // ---------------------------------------------------------------- alarms (doc 34 §3.4)

  async function viewAlarms() {
    const qs = new URLSearchParams(location.search);
    const bar = toolbar();
    const stateSel = selectEl(['open', 'handled', 'all'].map(v => ({ value: v, label: t('alarm_state_' + v) })), qs.get('state') || 'open');
    const typSel = selectEl([{ value: '', label: t('filter_typ') }], qs.get('typ') || '');
    const dev = el('input');
    dev.placeholder = t('device_filter');
    dev.value = qs.get('device') || '';
    const go = el('button', 'btn', t('query'));
    go.type = 'button';
    const bulk = el('button', 'btn-plain', t('act_alarm_handle_sel'));
    bulk.type = 'button';
    bulk.disabled = true;
    [stateSel, typSel, dev, go, bulk].forEach(x => bar.appendChild(x));
    let next = null;
    let tbody = null;
    const picked = new Set();
    const more = el('button', 'btn-plain more', t('load_more'));
    more.type = 'button';
    const cols = [
      {
        k: '', v: r => {
          if (r.handled_at || UNHANDLEABLE.indexOf(r.typ) >= 0) return '';
          const c = el('input', 'chk');
          c.type = 'checkbox';
          c.checked = picked.has(r.id);
          c.addEventListener('change', () => {
            if (c.checked) picked.add(r.id); else picked.delete(r.id);
            bulk.disabled = picked.size === 0;
            bulk.textContent = t('act_alarm_handle_sel') + (picked.size ? ' (' + picked.size + ')' : '');
          });
          return c;
        },
      },
    ].concat(auditCols('alarm'));
    const load = async append => {
      showError('');
      const p = { state: stateSel.value };
      if (typSel.value) p.typ = typSel.value;
      if (dev.value.trim()) p.device = dev.value.trim();
      if (append && next !== null) p.before = String(next);
      const d = await api('/admin/api/alarms?' + new URLSearchParams(p).toString());
      if (!append) {
        const keep = typSel.value;
        while (typSel.options.length > 1) typSel.remove(1);
        (d.open_by_type || []).forEach(x => {
          const o = el('option', null, alarmName({ typ: x.typ, name: String(x.typ) }) + ' (' + x.open + ')');
          o.value = String(x.typ);
          typSel.appendChild(o);
        });
        if (keep && !Array.from(typSel.options).some(o => o.value === keep)) {
          const o = el('option', null, alarmName({ typ: +keep, name: keep }));
          o.value = keep;
          typSel.appendChild(o);
        }
        typSel.value = keep;
      }
      const c = content();
      if (!append || !tbody) {
        clear(c);
        picked.clear();
        bulk.disabled = true;
        bulk.textContent = t('act_alarm_handle_sel');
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
    go.addEventListener('click', () => load(false).catch(e => showError(e.message)));
    [stateSel, typSel].forEach(s => s.addEventListener('change', () => go.click()));
    dev.addEventListener('keydown', ev => { if (ev.key === 'Enter') go.click(); });
    more.addEventListener('click', () => load(true).catch(e => showError(e.message)));
    bulk.addEventListener('click', () => {
      const ids = Array.from(picked);
      actionDialog('alarm_handle', 'act_alarm_handle', t('n_alarms').replace('{n}', ids.length), [], { ids: ids },
        () => load(false).catch(e => showError(e.message)));
    });
    await load(false);
  }

  // ---------------------------------------------------------------- accounts

  function loginList(logins) {
    return table([
      { k: 'col_token', v: l => l.id, cls: 'mono' },
      { k: 'col_kind', v: l => stack(t('kind_' + l.kind), l.current ? t('this_session') : '') },
      { k: 'col_user', v: l => l.user || '' },
      { k: 'col_device', v: l => l.device ? stack(l.device_name || l.device, l.device_name ? l.device : '') : '' },
      { k: 'col_signed_in', v: l => fmtTime(l.created) },
      { k: 'col_expires', v: l => fmtTime(l.expires) },
      {
        k: 'actions', v: l => smallBtn(t('act_revoke'), () => actionDialog('token_revoke', l.current ? 'act_revoke_self' : 'act_revoke',
          l.id + (l.user ? ' · ' + l.user : ''), [], { prefix: l.id }, l.current ? () => { location.href = '/admin/login'; } : null)),
      },
    ], logins);
  }

  async function viewUser() {
    const name = decodeURIComponent(location.pathname.split('/').pop() || '');
    const back = el('a', null, '← ' + t('nav_users'));
    back.href = '/admin/users';
    toolbar().appendChild(back);
    const d = await api('/admin/api/user/' + encodeURIComponent(name));
    document.getElementById('title').textContent = t('title_user') + ' · ' + d.name;
    const c = content();
    const p = el('div', 'panel');
    p.appendChild(kv([
      ['col_account', d.name],
      ['col_admin', d.is_admin ? t('yes') : t('no')],
      ['col_status', d.enabled ? tag(t('enabled'), 'ok') : tag(t('disabled'), 'off')],
      ['col_channels', d.channels.map(channelText).join(', ') || '—'],
    ]));
    p.appendChild(rowButtons([
      smallBtn(t('act_user_passwd'), () => actionDialog('user_passwd', 'act_user_passwd', d.name,
        [{ name: 'new_password', label: 'field_new_password', type: 'password' }], { name: d.name })),
      d.enabled
        ? smallBtn(t('act_user_disable'), () => actionDialog('user_disable', 'act_user_disable', d.name, [], { name: d.name }))
        : smallBtn(t('act_user_enable'), () => actionDialog('user_enable', 'act_user_enable', d.name, [], { name: d.name })),
      d.logins.length ? smallBtn(t('act_revoke_user'), () => actionDialog('token_revoke', 'act_revoke_user', d.name, [], { user: d.name })) : null,
      d.name === ME ? null : smallBtn(t(d.is_admin ? 'act_user_admin_off' : 'act_user_admin_on'), () => actionDialog('user_admin',
        d.is_admin ? 'act_user_admin_off' : 'act_user_admin_on', d.name, [], { name: d.name, on: !d.is_admin }), true),
      d.name === ME ? null : smallBtn(t('act_user_delete'), () => actionDialog('user_delete', 'act_user_delete', d.name, [], { name: d.name },
        () => { location.href = '/admin/users'; }), true),
    ]));
    c.appendChild(p);
    c.appendChild(el('h2', null, t('nav_devices')));
    c.appendChild(table([
      { k: 'col_name', v: r => { const a = el('a', null, r.name || r.id); a.href = '/admin/devices/' + encodeURIComponent(r.id); return a; } },
      { k: 'col_id', v: r => r.id, cls: 'mono' },
      { k: 'col_platform', v: r => r.platform || '' },
      { k: 'col_status', v: r => r.online ? tag(t('online'), 'ok') : stack(tag(t('offline'), 'off'), fmtTime(r.last_seen)) },
    ], d.devices));
    c.appendChild(el('h2', null, t('col_login_list')));
    c.appendChild(loginList(d.logins));
  }

  async function viewSessions() {
    const d = await api('/admin/api/sessions');
    content().appendChild(el('p', 'sub', t('sessions_note')));
    content().appendChild(loginList(d.items));
  }

  // ---------------------------------------------------------------- updates

  async function viewUpdates() {
    const d = await api('/admin/api/updates');
    const c = content();
    c.appendChild(el('h2', null, t('version_dist')));
    c.appendChild(table([
      { k: 'col_platform', v: r => r.platform },
      { k: 'col_build', v: r => r.build, cls: 'num' },
      { k: 'col_devices', v: r => r.devices, cls: 'num' },
    ], d.distribution));
    c.appendChild(el('h2', null, t('title_updates')));
    c.appendChild(table([
      { k: 'col_name', v: r => { const a = el('a', null, devLabel(r)); a.href = '/admin/devices/' + encodeURIComponent(r.id); return stack(a, r.id); } },
      { k: 'col_platform', v: r => r.update_platform || r.platform },
      { k: 'col_version', v: r => stack(versionText(r), r.channel === 'test' ? 'test' : '') },
      { k: 'col_update', v: r => updateCell(r.update) },
      { k: 'col_api', v: r => r.api_scheme ? stack(r.api_scheme + ' ' + (r.api_host || ''), fmtTime(r.api_at)) : '' },
      { k: 'col_last_seen', v: r => r.online ? tag(t('online'), 'ok') : fmtTime(r.last_seen) },
      { k: 'col_flags', v: flagTags },
    ], d.items));
  }

  // ---------------------------------------------------------------- certificates (doc 34 §4, §5)

  async function viewCerts() {
    const d = await api('/admin/api/certs');
    const c = content();
    c.appendChild(certPanel(d.items, false));
    c.appendChild(el('p', 'sub', t('cert_source_' + d.source)));
    d.items.forEach(x => {
      const p = el('div', 'panel');
      p.appendChild(el('h2', null, certLabel(x)));
      p.appendChild(kv([
        ['cert_subject', x.subject],
        ['cert_issuer', x.issuer],
        ['cert_names', (x.names || []).join(', ')],
        ['cert_not_before', fmtTime(x.not_before)],
        ['cert_not_after', fmtTime(x.not_after)],
        ['cert_fp', x.fp],
        ['cert_path', x.path],
        ['cert_error', x.error],
      ]));
      p.appendChild(el('p', 'sub', t('cert_hint_' + x.cert)));
      if (x.cert === 'api') renewSection(p, x, d);
      if (x.cert === 'pinned') p.appendChild(smallBtn(t('act_cert_pinned_rotate'), () => actionDialog('cert_pinned_rotate',
        'act_cert_pinned_rotate', x.fp, [], {}, () => setTimeout(() => location.reload(), 1500)), true));
      c.appendChild(p);
    });
    await acmeSection(c, d);
    if ((d.events || []).length) c.appendChild(certEvents(d.events));
  }

  // Public-CA certificates by ACME DNS-01 (doc 34 §5.7): only for clients
  // that trust the public roots (public builds), never for internal clients.
  async function acmeSection(c, certs) {
    const d = await api('/admin/api/acme');
    const cfg = d.config, st = d.state;
    const sec = section('acme_title');
    sec.appendChild(el('p', 'warn-note', t('acme_warning')));
    sec.appendChild(kv([
      ['acme_state', cfg.enabled ? t('acme_on') : t('acme_off')],
      ['acme_directory', t('acme_dir_' + cfg.directory) !== 'acme_dir_' + cfg.directory ? t('acme_dir_' + cfg.directory) : cfg.directory],
      ['acme_names', (cfg.names || []).join(', ')],
      ['acme_dns', ((d.ddns || []).find(x => x.id === cfg.ddns_id) || {}).name],
      ['acme_last_run', d.running ? t('acme_running') : (st.last_run ? fmtTime(new Date(st.last_run * 1000).toISOString()) : '—')],
      ['acme_last_ok', st.last_ok ? fmtTime(new Date(st.last_ok * 1000).toISOString()) : '—'],
      ['acme_fails', st.fails ? String(st.fails) : ''],
      ['acme_last_error', st.last_error],
    ]));
    const api0 = (certs.items || []).find(x => x.cert === 'api') || {};
    const names = (cfg.names && cfg.names.length ? cfg.names : (api0.names || []).filter(n => !/^[0-9.:]+$/.test(n))).join(', ');
    const ddnsOpts = (d.ddns || []).map(x => ({ value: String(x.id), text: x.name + ' (' + x.provider + ')' }));
    const bar = el('div', 'row-actions');
    bar.appendChild(smallBtn(t('act_acme_set'), () => {
      if (!ddnsOpts.length) { showError(t('acme_no_ddns')); return; }
      actionDialog('acme_set', 'act_acme_set', '', [
        { name: 'enabled', label: 'acme_field_enabled', type: 'checkbox', value: cfg.enabled },
        { name: 'directory', label: 'acme_directory', type: 'select', value: cfg.directory,
          options: [{ value: 'staging', text: t('acme_dir_staging') }, { value: 'production', text: t('acme_dir_production') }] },
        { name: 'names_text', label: 'acme_names', value: names },
        { name: 'ddns_id', label: 'acme_dns', type: 'select', value: String(cfg.ddns_id || (ddnsOpts[0] || {}).value), options: ddnsOpts },
        { name: 'email', label: 'acme_email', value: cfg.email || '' },
        { name: 'confirm_clients', label: 'acme_confirm_clients', type: 'checkbox', value: cfg.confirmed },
        { name: 'confirm_relay', label: 'acme_confirm_relay', type: 'checkbox', value: cfg.confirmed },
        { name: 'confirm_cluster', label: 'acme_confirm_cluster', type: 'checkbox', value: cfg.confirmed },
      ], {}, null);
    }));
    if (cfg.confirmed && (cfg.names || []).length && !d.running) {
      bar.appendChild(smallBtn(t('act_acme_renew_now'), () => actionDialog('acme_renew_now', 'act_acme_renew_now', (cfg.names || []).join(', '), [], {}, null)));
    }
    sec.appendChild(bar);
    c.appendChild(sec);
    if (d.running) setTimeout(() => location.reload(), 5000);
  }

  // Renewal of the API certificate (doc 34 §5.4): request, sign on the
  // release Mac, upload, publish; rollback to the previous pair.
  function renewSection(p, x, d) {
    const pend = d.pending || {};
    const locked = d.source === 'env';
    const bar = el('div', 'row-actions');
    if (!pend.pending) {
      const names = (x.names || []).filter(n => !/^[0-9.:]+$/.test(n)).join(', ');
      bar.appendChild(smallBtn(t('act_cert_renew'), () => actionDialog('cert_csr_create', 'act_cert_renew', '',
        [{ name: 'names_text', label: 'field_cert_names', value: names }], {}, null)));
    }
    if (d.prev && !locked) {
      bar.appendChild(smallBtn(t('act_cert_rollback'), () => actionDialog('cert_rollback', 'act_cert_rollback',
        d.prev.fp + ' · ' + fmtTime(new Date(d.prev.not_after * 1000).toISOString()), [], {}, null), true));
    }
    p.appendChild(bar);
    if (locked) p.appendChild(el('p', 'warn-note', t('cert_locked_note')));
    if (!pend.pending) return;

    const box = el('div', 'renew');
    box.appendChild(el('h3', null, t('renew_title')));
    box.appendChild(kv([
      ['cert_names', (pend.names || []).join(', ')],
      ['renew_created', fmtTime(new Date(pend.created * 1000).toISOString())],
      ['renew_expires', pend.chain ? '—' : fmtTime(new Date(pend.expires * 1000).toISOString())],
    ]));
    // Step 2: the CSR and how to sign it.
    box.appendChild(el('h4', null, t('renew_step2')));
    const ta = el('textarea', 'pem');
    ta.readOnly = true;
    ta.rows = 6;
    ta.value = pend.csr || '';
    box.appendChild(ta);
    const dl = el('a', 'btn-plain btn-small', t('renew_download_csr'));
    dl.href = URL.createObjectURL(new Blob([pend.csr || ''], { type: 'application/pkcs10' }));
    dl.download = 'server.csr';
    const cp = smallBtn(t('copy'), () => { ta.select(); navigator.clipboard && navigator.clipboard.writeText(ta.value); });
    box.appendChild(rowButtons([dl, cp]));
    box.appendChild(el('p', 'sub', t('renew_sign_note')));
    box.appendChild(el('pre', 'mono cmd', pend.sign_cmd || ''));
    // Step 3: upload the chain.
    box.appendChild(el('h4', null, t('renew_step3')));
    const form = el('form', 'upload-form');
    const fl = el('label', null, t('field_chain_file'));
    const file = el('input');
    file.type = 'file';
    file.accept = '.pem,.crt,.cer';
    fl.appendChild(file);
    form.appendChild(fl);
    const pl = el('label', null, t('field_admin_password'));
    const pw = el('input');
    pw.type = 'password';
    pw.autocomplete = 'current-password';
    pl.appendChild(pw);
    form.appendChild(pl);
    if (windowOpen(2)) pl.hidden = true;
    const go = el('button', 'btn', t('renew_upload'));
    go.type = 'submit';
    form.appendChild(go);
    const res = el('div', 'checks');
    box.appendChild(form);
    box.appendChild(res);
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      clear(res);
      const f = file.files[0];
      if (!f) return;
      go.disabled = true;
      try {
        const r = await fetch('/admin/api/cert/upload', {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-QRD-CSRF': CSRF },
          body: JSON.stringify({ pem: await f.text(), password: pw.value }),
        });
        const b = await r.json().catch(() => ({}));
        if (b.error === 'elevate') { pl.hidden = false; res.appendChild(el('p', 'error', t('need_password'))); return; }
        if (b.windows) setWindows(b.windows);
        (b.checks || []).forEach(c2 => {
          const row = el('div', 'check ' + (c2.ok ? 'ok' : 'bad'));
          row.appendChild(el('span', 'mark', c2.ok ? '✓' : '✗'));
          row.appendChild(el('b', null, t('check_' + c2.id)));
          row.appendChild(el('span', 'sub', ' ' + (c2.detail || '')));
          res.appendChild(row);
        });
        if (!b.checks && b.error) res.appendChild(el('p', 'error', t('err_' + b.error)));
        if (b.ok) setTimeout(() => location.reload(), 1200);
      } catch (e) {
        res.appendChild(el('p', 'error', e.message));
      } finally {
        go.disabled = false;
        pw.value = '';
      }
    });
    // Step 4: publish (or, locked, the root commands).
    if (pend.chain) {
      box.appendChild(el('h4', null, t('renew_step4')));
      box.appendChild(kv([
        ['cert_issuer', pend.chain.issuer],
        ['cert_names', (pend.chain.names || []).join(', ')],
        ['cert_not_after', fmtTime(new Date(pend.chain.not_after * 1000).toISOString())],
        ['cert_fp', pend.chain.fp],
      ]));
      if (pend.locked) {
        box.appendChild(el('p', 'sub', t('renew_locked_cmds')));
        box.appendChild(el('pre', 'mono cmd', (pend.commands || []).join('\n')));
      } else {
        box.appendChild(el('p', 'sub', t('renew_publish_note')));
        const pub = el('button', 'btn btn-danger', t('act_cert_publish'));
        pub.type = 'button';
        pub.addEventListener('click', () => actionDialog('cert_publish', 'act_cert_publish', (pend.names || [])[0],
          [], { name: (pend.names || [])[0] }, null));
        box.appendChild(pub);
      }
    }
    box.appendChild(rowButtons([smallBtn(t('act_cert_csr_discard'), () => actionDialog('cert_csr_discard',
      'act_cert_csr_discard', (pend.names || []).join(', '), [], {}, null), true)]));
    p.appendChild(box);
  }

  function certEvents(items) {
    const s = section('cert_events');
    s.appendChild(table([
      { k: 'col_time', v: r => fmtTime(r.at) },
      { k: 'col_action', v: r => t('cert_ev_' + r.kind) + ' · ' + (r.cert || '') },
      { k: 'col_admin_user', v: r => r.by || '' },
      { k: 'col_result', v: r => r.result === 'ok' ? tag(t('ok'), 'ok') : tag(r.result || '', 'warn') },
      { k: 'col_detail', v: r => [r.to_fp ? '→ ' + r.to_fp.slice(0, 23) + '…' : '', r.detail || ''].filter(Boolean).join(' '), cls: 'mono' },
    ], items || []));
    return s;
  }

  // ---------------------------------------------------------------- system pages

  async function viewBackup() {
    const d = await api('/admin/api/backups');
    const c = content();
    const p = el('div', 'panel');
    p.appendChild(el('h2', null, t('title_backup')));
    p.appendChild(kv([
      ['backup_dir', d.dir],
      ['backup_recipients', d.recipients ? String(d.recipients) : t('backup_no_recipients') + ' (' + d.recipients_file + ')'],
      ['backup_age', d.age ? t('yes') : t('backup_no_age')],
      ['backup_last_run', d.running ? t('backup_running') : (d.last ? d.last + ' · ' + fmtTime(d.last_at) : '—')],
    ]));
    p.appendChild(el('p', 'sub', t('backup_note')));
    const now = el('button', 'btn', t('act_backup_now'));
    now.type = 'button';
    now.disabled = !!d.running || !d.recipients || !d.age;
    now.addEventListener('click', () => actionDialog('backup_now', 'act_backup_now', '', [], {}, () => setTimeout(() => location.reload(), 3000)));
    p.appendChild(now);
    c.appendChild(p);
    c.appendChild(table([
      { k: 'col_file', v: r => r.file, cls: 'mono' },
      { k: 'col_time', v: r => fmtTime(r.at) },
      { k: 'col_size', v: r => fmtBytes(r.size), cls: 'num' },
    ], d.items));
    if (d.running) setTimeout(() => location.reload(), 5000);
  }

  // Service settings (doc 33 §6.8 / §9.4): service file > console > .env > default.
  async function viewConfig() {
    const [d, h] = await Promise.all([api('/admin/api/config'), api('/admin/api/health')]);
    const c = content();
    c.appendChild(el('p', 'sub', t('config_note')));
    if ((d.reverted || []).length) {
      c.appendChild(el('p', 'warn-note', t('config_reverted') + ' ' + d.reverted.map(r => r.key).join(', ')));
    }
    const changes = {};
    const bar = el('div', 'save-bar');
    const count = el('span', 'sub');
    const discard = smallBtn(t('discard'), () => location.reload());
    const save = el('button', 'btn', t('save'));
    save.type = 'button';
    const saveRestart = el('button', 'btn btn-danger', t('save_restart'));
    saveRestart.type = 'button';
    const refresh = () => {
      const n = Object.keys(changes).length;
      count.textContent = n ? t('config_unsaved').replace('{n}', n) : '';
      bar.hidden = !n;
    };
    const groups = ['conn', 'security', 'features', 'records'];
    groups.forEach(g => {
      const items = d.items.filter(x => x.group === g);
      if (!items.length) return;
      const s = section('cfg_group_' + g);
      s.appendChild(table([
        { k: 'col_item', v: x => stack(t('cfg_' + x.name), x.name) },
        { k: 'col_value', v: x => control(x) },
        { k: 'col_default', v: x => x.default === '' ? '—' : x.default, cls: 'mono' },
        { k: 'col_source', v: x => sourceTag(x) },
      ], items));
      c.appendChild(s);
    });
    function sourceTag(x) {
      const box = el('span');
      box.appendChild(tag(t('cfg_src_' + x.source), x.source === 'service' ? 'warn' : (x.source === 'web' ? 'ok' : '')));
      if (x.pending) box.appendChild(tag(t('cfg_pending'), 'warn'));
      if (x.saved_by) box.appendChild(el('div', 'sub', x.saved_by + ' · ' + fmtTime(x.saved_at)));
      return box;
    }
    function control(x) {
      const shown = x.saved != null ? x.saved : x.current;
      if (x.source === 'service' || x.policy === 'read_only') {
        const w = el('span');
        w.appendChild(el('span', 'mono', x.current === '' ? '—' : x.current));
        w.appendChild(el('div', 'sub', x.source === 'service' ? t('cfg_locked_service') : t('cfg_locked_relax')));
        return w;
      }
      const set = v => {
        const orig = x.saved == null ? null : x.saved;
        if (v === orig) delete changes[x.name]; else changes[x.name] = v;
        refresh();
      };
      if (x.type === 'int') {
        const i = el('input');
        i.type = 'number';
        i.min = x.min; i.max = x.max;
        i.placeholder = x.default;
        i.value = x.saved != null ? x.saved : '';
        i.className = 'num-input';
        i.addEventListener('input', () => set(i.value.trim() === '' ? null : i.value.trim()));
        const w = el('span');
        w.appendChild(i);
        w.appendChild(el('div', 'sub', x.min + ' – ' + x.max + (x.saved == null && x.current !== x.default ? ' · ' + t('cfg_now') + ' ' + x.current : '')));
        return w;
      }
      const sel = el('select');
      const opts = [['', t('cfg_use_default') + ' (' + x.default + ')']];
      if (x.policy === 'strict_only') opts.push([x.strict, x.strict]);
      else opts.push(['Y', 'Y'], ['N', 'N']);
      opts.forEach(o => { const op = el('option', null, o[1]); op.value = o[0]; sel.appendChild(op); });
      sel.value = x.saved != null ? x.saved : '';
      sel.addEventListener('change', () => set(sel.value === '' ? null : sel.value));
      const w = el('span');
      w.appendChild(sel);
      if (x.policy === 'strict_only') w.appendChild(el('div', 'sub', t('cfg_strict_only')));
      if (shown !== x.current) w.appendChild(el('div', 'sub', t('cfg_now') + ' ' + x.current));
      return w;
    }
    const doSave = after => actionDialog('config_set', 'act_config_set',
      Object.keys(changes).map(k => k + '=' + (changes[k] === null ? t('cfg_use_default') : changes[k])).join(', '),
      [], { changes: changes }, after);
    const doRestart = () => actionDialog('service_restart', 'act_service_restart', 'QRDeskServer', [], {}, () => waitBack());
    save.addEventListener('click', () => doSave(null));
    saveRestart.addEventListener('click', () => doSave(() => doRestart()));
    [count, discard, save, saveRestart].forEach(x => bar.appendChild(x));
    c.appendChild(bar);
    refresh();
    if (d.items.some(x => x.pending)) {
      const p = el('div', 'panel');
      p.appendChild(el('p', null, t('cfg_pending_note')));
      const rb = el('button', 'btn btn-danger', t('act_service_restart'));
      rb.type = 'button';
      rb.addEventListener('click', doRestart);
      p.appendChild(rb);
      c.insertBefore(p, c.firstChild.nextSibling);
    }
    // Ports and listeners (read-only: the service file and install.sh decide them).
    const s = section('ports');
    const pp = h.ports;
    s.appendChild(table([
      { k: 'col_item', v: r => t(r[0]) },
      { k: 'col_detail', v: r => r[1], cls: 'mono' },
    ], [
      ['port_rendezvous', String(pp.rendezvous)],
      ['port_relay', String(pp.relay)],
      ['port_plain_api', pp.plain_api + ' (' + pp.plain_api_mode + ')'],
      ['port_tls_api', String(pp.tls_api)],
    ]));
    c.appendChild(s);
  }

  // After a restart: wait until the console answers again, then reload.
  function waitBack() {
    const note = el('div', 'panel');
    note.appendChild(el('p', null, t('restarting')));
    content().insertBefore(note, content().firstChild);
    let tries = 0;
    const tick = async () => {
      tries++;
      try {
        const r = await fetch('/admin/api/me', { credentials: 'same-origin' });
        if (r.ok && tries > 2) { location.reload(); return; }
      } catch (e) { /* still down */ }
      if (tries < 60) setTimeout(tick, 3000);
      else note.appendChild(el('p', 'error', t('restart_slow')));
    };
    setTimeout(tick, 4000);
  }

  async function viewOplog() {
    const more = el('button', 'btn-plain more', t('load_more'));
    more.type = 'button';
    let next = null;
    let tbody = null;
    const cols = [
      { k: 'col_time', v: r => fmtTime(r.at) },
      { k: 'col_admin_user', v: r => stack(r.admin || '', r.session ? '#' + r.session : '') },
      { k: 'col_action', v: r => stack(actionName(r.action || ''), (r.action || '') + ' · L' + r.level) },
      { k: 'col_target', v: r => r.target || '', cls: 'mono' },
      { k: 'col_result', v: r => r.result === 'ok' ? tag(t('ok'), 'ok') : tag(r.result || '', 'warn') },
      { k: 'col_ip', v: r => r.ip || '', cls: 'mono' },
    ];
    const load = async append => {
      const p = {};
      if (append && next !== null) p.before = String(next);
      const d = await api('/admin/api/oplog?' + new URLSearchParams(p).toString());
      const c = content();
      if (!append || !tbody) {
        clear(c);
        const w = table(cols, d.items);
        c.appendChild(w);
        tbody = w.querySelector('tbody');
        c.appendChild(more);
      } else d.items.forEach(r => tbody.appendChild(tableRow(cols, r)));
      next = d.next;
      more.hidden = next === null || next === undefined;
    };
    more.addEventListener('click', () => load(true).catch(e => showError(e.message)));
    await load(false);
  }

  async function viewIdsrv() {
    await idServersSection(content());
    const h = await api('/admin/api/health');
    const cl = h.cluster || {};
    const s = section('cluster');
    if (!cl.peer) s.appendChild(el('p', 'sub', t('cluster_off')));
    else {
      s.appendChild(kv([
        ['cluster_role', t('cluster_role_' + cl.role)],
        ['cluster_peer', cl.peer],
        ['cluster_state', t('cluster_state_' + cl.state) + (cl.fails ? ' (' + cl.fails + ')' : '')],
        ['cluster_last_ok', cl.last_ok ? fmtTime(cl.last_ok) : '—'],
        ['cluster_conflicts', String(cl.conflicts || 0)],
      ]));
      s.appendChild(el('p', 'sub', t('cluster_resync_note')));
      s.appendChild(smallBtn(t('act_cluster_resync'), () => actionDialog('cluster_resync', 'act_cluster_resync', cl.peer, [], {}), true));
    }
    content().appendChild(s);
  }

  const views = {
    overview: viewOverview,
    devices: viewDevices,
    device: viewDevice,
    audit: viewAudit,
    alarms: viewAlarms,
    users: viewUsers,
    user: viewUser,
    sessions: viewSessions,
    releases: viewReleases,
    updates: viewUpdates,
    relays: viewRelays,
    idsrv: viewIdsrv,
    ddns: viewDdns,
    health: viewHealth,
    certs: viewCerts,
    backup: viewBackup,
    config: viewConfig,
    access: viewAccess,
    oplog: viewOplog,
  };

  // Sidebar counts and dots (doc 34 §3.1), refreshed every minute.
  async function loadBadges() {
    let b;
    try { b = await api('/admin/api/badges'); } catch (e) { return; }
    const set = (k, v) => document.querySelectorAll('[data-badge="' + k + '"]').forEach(x => { x.textContent = v ? String(v) : ''; });
    const dot = (k, cls) => document.querySelectorAll('[data-dot="' + k + '"]').forEach(x => {
      x.className = 'dot' + (cls ? ' on dot-' + cls : '');
    });
    set('devices', b.devices);
    set('alarms', b.alarms);
    dot('activity', b.alarms ? 'red' : '');
    dot('offers', b.offers ? 'blue' : '');
    dot('releases', b.offers ? 'blue' : '');
    dot('relays', b.relays_down ? 'yellow' : '');
    dot('network', b.relays_down ? 'yellow' : '');
    const cc = b.certs === 'bad' ? 'red' : (b.certs === 'warn' ? 'yellow' : '');
    dot('certs', cc);
    dot('system', cc);
    // Folded groups open when something inside needs a look.
    if (b.relays_down) openGroup('network');
    if (cc) openGroup('system');
  }

  function openGroup(name) {
    const g = document.querySelector('details[data-grp="' + name + '"]');
    if (g) g.open = true;
  }

  async function initShell() {
    document.getElementById('logout').addEventListener('click', async () => {
      try { await fetch('/admin/api/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-QRD-CSRF': CSRF } }); } catch (e) { /* signed out anyway */ }
      location.href = '/admin/login';
    });
    try {
      const me = await api('/admin/api/me');
      ME = me.name;
      document.getElementById('who').textContent = me.name;
      CSRF = me.csrf || '';
      setWindows(me.windows);
      const own = document.getElementById('own-passwd');
      if (own) own.addEventListener('click', () => actionDialog('user_passwd', 'act_own_passwd', me.name,
        [{ name: 'new_password', label: 'field_new_password', type: 'password' }], { name: me.name },
        () => { location.href = '/admin/login'; }));
      if (me.role === 'backup') {
        // S6b: say so on every page; primary-only writes answer backup_readonly.
        const r = document.getElementById('role');
        r.textContent = t('backup_badge');
        r.hidden = false;
      }
      loadBadges();
      setInterval(loadBadges, 60000);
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
