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
  const UNHANDLEABLE = [2002, 2004, 2006, 2009, 2024, 2025, 2033];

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

  // `lost`: nobody knows whether the server did what it was asked.
  function noAnswer() {
    const err = new Error(t('err_network'));
    err.lost = true;
    return err;
  }

  // For a change that hands something out once. When its answer is lost, that and every later
  // refusal come with `hint`, what to do now. `gone` are the refusals a second try gets when an
  // earlier one was carried out: the hint alone then, whether or not a lost answer was noticed.
  function onlyOnce(send, hint, gone) {
    let lost = false;
    return async () => {
      try {
        return await send();
      } catch (e) {
        const why = e.body && e.body.error;
        e.maybe = gone.indexOf(why) >= 0;
        lost = lost || !!e.lost;
        if (e.lost || e.maybe) e.message = t(hint);
        else if (lost) e.message += ' ' + t(hint);
        throw e;
      }
    };
  }
  const BOUND = ['wrong_bind_code', 'totp_not_started', 'totp_already_enabled'];

  async function api(path, opts) {
    let r;
    const o = Object.assign({ credentials: 'same-origin', headers: { Accept: 'application/json' } }, opts || {});
    // A browser may send a request again by itself, untold. The number lets the server see that.
    if (o.method === 'POST') o.headers = Object.assign({ 'X-QRD-Once': crypto.getRandomValues(new Uint32Array(4)).join('-') }, o.headers);
    try {
      r = await fetch(path, o);
    } catch (e) {
      throw noAnswer();
    }
    let body = null;
    try { body = await r.json(); } catch (e) { body = null; }
    // Cut off on the way, or the answer of something in between: a write may have been made.
    if (!body && opts && opts.method === 'POST' && (r.ok || r.status >= 500)) throw noAnswer();
    if (body && body.error === 'repeated') throw noAnswer();
    if (r.status === 401 && body && body.error === 'elevate') {
      // The write needs the password (doc 34 §7): the dialog asks for it.
      const err = new Error(t('need_password'));
      err.elevate = body.level || 3;
      throw err;
    }
    if (r.status === 401 && page !== 'login' && page !== 'setup') {
      location.href = '/admin/login';
      throw new Error('');
    }
    if (!r.ok) {
      const msg = errText(body && body.error ? body.error : String(r.status));
      const err = new Error(body && body.detail ? msg + ': ' + body.detail : msg);
      err.body = body;
      throw err;
    }
    return body;
  }

  // Whether somebody has typed or clicked since the server last heard so.
  let used = false;
  ['keydown', 'input', 'pointerdown'].forEach(n =>
    window.addEventListener(n, () => { used = true; }, { capture: true, passive: true }));

  // For what the page asks by itself: it does not keep the sign-in alive. Unless the page was
  // used since the last time, so that filling in a long form counts as being there.
  async function poll(path) {
    const headers = { Accept: 'application/json' };
    const tell = used;
    if (!tell) headers['X-QRD-Auto'] = '1';
    used = false;
    try {
      return await api(path, { headers: headers });
    } catch (e) {
      used = used || tell;
      throw e;
    }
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
      // On a phone a row is a card and each cell says what it is.
      if (c.k) td.dataset.label = t(c.k);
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
    'acme_renew_now', 'limit_set', 'limit_end', 'conn_disconnect',
    'rekey_release', 'rekey_drop', 'device_rekey_once'];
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
    const words = { cert_rollback: 'rollback', service_restart: 'restart', cert_pinned_rotate: 'rotate', acme_set: 'ACME', cluster_resync: 'resync', device_rekey_all: 'allow-all' };
    return words[act] || act;
  }
  // Confirmation windows of this session: time (ms) until L1 / L2 writes need the password again.
  // `code`: until when a two-step code given before covers ordinary accounts (doc 83).
  const WIN = { l1: 0, l2: 0, code: 0 };
  let ME = '';
  let ROLE = '';
  function setWindows(w) {
    if (!w) return;
    const now = Date.now();
    WIN.l1 = now + (w.l1 || 0) * 1000;
    WIN.l2 = now + (w.l2 || 0) * 1000;
    WIN.code = now + (w.code || 0) * 1000;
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
  // `more(close)`, if given, returns what is shown under the title; `okKey` labels the button.
  function actionDialog(action, titleKey, target, fields, extra, onDone, more, okKey) {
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
      const after = () => { if (onDone) onDone(resp); else location.reload(); };
      // A new admin binds an authenticator right away (doc 83).
      if (resp && resp.enrol) return totpNewAdmin(target, resp, after);
      if (resp && resp.totp_cleared) return tell([t('totp_cleared').replace(/\{x\}/g, target)], after);
      // Done, but not all of it as wished.
      if (resp && resp.notes) return tell(resp.notes.map(t), after);
      after();
    }

    function tell(lines, then) {
      const dlg = el('dialog', 'action-dialog');
      lines.forEach(l => dlg.appendChild(el('p', null, l)));
      const btns = el('div', 'dialog-buttons');
      const ok = el('button', 'btn', t('confirm'));
      ok.addEventListener('click', () => dlg.close());
      btns.appendChild(ok);
      dlg.appendChild(btns);
      dlg.addEventListener('close', () => { dlg.remove(); then(); });
      document.body.appendChild(dlg);
      dlg.showModal();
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
      if (more) form.appendChild(more(() => close()));
      if (level >= 3) form.appendChild(el('p', 'warn-note', t('l3_note')));
      if (action === 'user_admin') form.appendChild(el('p', 'sub', t(extra.on ? 'admin_on_note' : 'admin_off_note')));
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
      (fields || []).forEach(f => addField(f.name, f.label, f.type, f.value, f.text || null, f.options));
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
      const ok = el('button', level >= 3 ? 'btn btn-danger' : 'btn', t(okKey || 'confirm'));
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
          if (e.body && e.body.error === 'limit_many') {
            // Goes through when confirmed once more; another address is asked about again.
            extra.sure = e.body.value;
            err.textContent = t('limit_many').replace('{x}', e.body.value).replace('{n}', e.body.devices);
          }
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

  // Painted here: no image address, so the page's content policy stays as strict as it was.
  function paint(qr) {
    const c = el('canvas', 'qr');
    const edge = 4; // the light border a reader needs
    const dot = 5;
    c.width = c.height = (qr.size + 2 * edge) * dot;
    const g = c.getContext('2d');
    g.fillStyle = '#fff';
    g.fillRect(0, 0, c.width, c.height);
    g.fillStyle = '#000';
    for (let i = 0; i < qr.dots.length; i++) {
      if (qr.dots[i] === '1') g.fillRect((i % qr.size + edge) * dot, (Math.floor(i / qr.size) + edge) * dot, dot, dot);
    }
    return c;
  }

  // Steps: the password; a code or recovery code, if the server asks for one. Or, to set up an
  // authenticator: password and setup code; the QR code and a first code; the recovery codes.
  function initLogin() {
    const $ = id => document.getElementById(id);
    const form = $('login');
    const second = $('second');
    let step = 'password';
    let input = null;
    let unsaved = false;
    let confirm = null;

    const field = (key, attrs) => {
      const l = el('label');
      l.appendChild(el('span', null, t(key)));
      const i = el('input');
      i.required = true;
      i.autocomplete = 'off';
      Object.assign(i, attrs || {});
      l.appendChild(i);
      second.appendChild(l);
      return i;
    };
    const codeField = () => field('login_code', { inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 9 });

    function show(next, resp) {
      const bound = input;
      step = next;
      input = null;
      showError('');
      second.textContent = '';
      second.hidden = step === 'password';
      $('who').hidden = step !== 'password' && step !== 'bind';
      $('bind').hidden = $('admin-only').hidden = step !== 'password';
      $('back').hidden = step === 'password' || step === 'saved';
      const asked = step === 'code' || step === 'recovery' || step === 'temp';
      $('other').hidden = !asked;
      $('temp').hidden = !asked || step === 'temp';
      $('go').disabled = false;
      $('go').textContent = t(step === 'bind' || step === 'scan' ? 'bind_next' : (step === 'saved' ? 'start_over' : 'sign_in'));
      if (step === 'code') {
        input = codeField();
        $('other').textContent = t('use_recovery');
      } else if (step === 'recovery') {
        input = field('login_recovery');
        $('other').textContent = t('use_code');
      } else if (step === 'temp') {
        input = field('login_temp');
        $('other').textContent = t('use_code');
      } else if (step === 'bind') {
        second.appendChild(el('p', 'hint', t('bind_note')));
        input = field('bind_code');
      } else if (step === 'scan') {
        const code = bound.value;
        second.appendChild(el('p', 'hint', t('bind_scan')));
        if (resp.qr) second.appendChild(paint(resp.qr));
        second.appendChild(el('p', 'hint', t('bind_secret')));
        second.appendChild(el('pre', 'mono token-box', resp.secret.replace(/(.{4})(?=.)/g, '$1 ')));
        input = codeField();
        confirm = onlyOnce(() => post('/admin/api/totp/confirm', { bind_code: code, code: input.value }), 'bind_maybe', BOUND);
      } else if (step === 'saved') {
        unsaved = true;
        second.appendChild(el('p', 'hint', t('bind_done')));
        second.appendChild(el('pre', 'mono token-box', resp.recovery.join('\n')));
        const l = el('label', 'check-label');
        const box = el('input');
        box.type = 'checkbox';
        box.addEventListener('change', () => { unsaved = !box.checked; $('go').disabled = unsaved; });
        l.appendChild(box);
        l.appendChild(document.createTextNode(' ' + t('bind_saved')));
        second.appendChild(l);
        $('go').disabled = true;
      }
      if (step === 'password') $('password').value = '';
      ((step === 'bind' && !$('username').value) || step === 'password' ? $('username') : (input || $('go'))).focus();
    }

    const post = (path, more) => api(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(Object.assign({ username: $('username').value, password: $('password').value }, more)),
    });

    async function send() {
      if (step === 'saved') return show('password');
      if (step === 'bind') return show('scan', await post('/admin/api/totp/bind', { bind_code: input.value }));
      if (step === 'scan') return show('saved', await confirm());
      const more = {};
      if (input) more[step] = input.value;
      await post('/admin/api/login', more);
      location.href = '/admin/';
    }

    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      showError('');
      const go = $('go');
      go.disabled = true;
      try {
        await send();
        if (step !== 'saved') go.disabled = false;
      } catch (e) {
        go.disabled = false;
        const code = e.body && e.body.error;
        if (step === 'password' && code === 'totp_required') return show('code');
        if (code === 'recovery_only' && (step === 'code' || step === 'temp')) show('recovery');
        if (code === 'totp_start_over' && step === 'scan') show('bind');
        if (e.maybe) show('password');
        if (code === 'wrong_credentials' && (step === 'code' || step === 'recovery' || step === 'temp')) show('password');
        showError(e.message);
        if (input) { input.value = ''; input.focus(); }
      }
    });
    $('other').addEventListener('click', () => show(step === 'code' ? 'recovery' : 'code'));
    $('temp').addEventListener('click', () => show('temp'));
    $('back').addEventListener('click', () => show('password'));
    $('bind').addEventListener('click', () => show('bind'));
    window.addEventListener('beforeunload', ev => { if (unsaved) { ev.preventDefault(); ev.returnValue = ''; } });
  }

  // ---------------------------------------------------------------- two-step verification (doc 83)

  // A dialog of several steps. `page` fills it anew; `ask`, while set, is asked before closing.
  function wizard(onClose) {
    const dlg = el('dialog', 'action-dialog wide');
    const w = { ask: null };
    const mayClose = () => !w.ask || window.confirm(w.ask);
    w.close = () => { if (mayClose()) dlg.close(); };
    // nodes under the title; go: the main button (label, run, danger); cancel: another label.
    w.page = (title, step, nodes, go, cancel) => {
      clear(dlg);
      const form = el('form');
      form.method = 'dialog';
      form.appendChild(el('h3', null, title));
      if (step) {
        const s = el('div', 'steps');
        ['step_confirm', 'step_bind', 'step_codes'].forEach((k, i) => s.appendChild(el(i + 1 === step ? 'b' : 'span', null, t(k))));
        form.appendChild(s);
      }
      nodes.filter(Boolean).forEach(n => form.appendChild(n));
      const err = el('p', 'error');
      err.setAttribute('role', 'alert');
      err.hidden = true;
      form.appendChild(err);
      const btns = el('div', 'dialog-buttons');
      if (cancel !== null) {
        const c = el('button', 'btn-plain', t(cancel || 'cancel'));
        c.type = 'button';
        c.addEventListener('click', w.close);
        btns.appendChild(c);
      }
      const ok = el('button', go.danger ? 'btn btn-danger' : 'btn', t(go.label));
      ok.type = 'submit';
      btns.appendChild(ok);
      form.appendChild(btns);
      w.ok = ok;
      form.addEventListener('submit', async ev => {
        ev.preventDefault();
        if (ok.disabled) return;
        err.hidden = true;
        ok.disabled = true;
        try {
          await go.run();
        } catch (e) {
          if (go.failed) go.failed(e);
          err.textContent = e.message;
          err.hidden = !e.message;
          err.scrollIntoView({ block: 'nearest' });
        }
        // Another page may have taken the place of this one meanwhile.
        if (w.ok === ok && !w.hold) ok.disabled = false;
      });
      dlg.appendChild(form);
      const first = form.querySelector('input:not([type=radio]):not([type=checkbox])');
      (first || ok).focus({ preventScroll: true });
    };
    dlg.addEventListener('cancel', ev => { if (!mayClose()) ev.preventDefault(); });
    dlg.addEventListener('close', () => { dlg.remove(); if (onClose) onClose(); });
    document.body.appendChild(dlg);
    dlg.showModal();
    return w;
  }

  function labelled(text, note, attrs) {
    const l = el('label');
    l.appendChild(el('span', null, text));
    if (note) l.appendChild(el('span', 'sub block', note));
    const i = el('input');
    i.autocomplete = 'off';
    Object.assign(i, attrs || {});
    l.appendChild(i);
    return { box: l, input: i };
  }

  const SIX = { inputMode: 'numeric', maxLength: 9, className: 'code6', placeholder: '000000' };

  // What the operator has to prove for a change of account `d`: their code, their password, the
  // account's name. Only what the server will ask for as far as the page knows; should it ask for
  // more, `failed` shows that too. The server decides.
  function proof(d, off, noCode) {
    const self = d.name === ME;
    const always = off || self || d.strict;
    const box = el('div');
    const code = labelled(fill('totp_mine', { me: ME }), fill('totp_mine_note', { me: ME }), SIX);
    const rec = labelled(t('login_recovery'), null, {});
    const swap = smallBtn(t('proof_recovery'), () => {
      const toRec = rec.box.hidden;
      rec.box.hidden = !toRec;
      code.box.hidden = toRec;
      code.input.value = rec.input.value = '';
      swap.textContent = t(toRec ? 'proof_code' : 'proof_recovery');
      (toRec ? rec : code).input.focus();
    });
    const pw = labelled(fill('totp_mine_pw', { me: ME }), null, { type: 'password', autocomplete: 'current-password' });
    const again = labelled(t('field_confirm').replace('{x}', d.name), null, {});
    rec.box.hidden = true;
    code.box.hidden = noCode || (!always && WIN.code > Date.now() + 5000);
    pw.box.hidden = !always && windowOpen(2);
    again.box.hidden = !off;
    swap.hidden = !self || !!noCode;
    [code.box, rec.box, swap, pw.box, again.box].forEach(x => box.appendChild(x));
    return {
      box: box,
      values: () => {
        const v = { password: pw.input.value };
        if (code.input.value) v.totp_code = code.input.value;
        if (rec.input.value) v.recovery = rec.input.value;
        if (off) v.confirm = again.input.value;
        return v;
      },
      failed: e => {
        const why = e.elevate ? 'elevate' : (e.body && e.body.error);
        // The code may have been used up.
        if (e.lost) { code.input.value = ''; rec.input.value = ''; }
        if (why === 'elevate') { pw.box.hidden = false; pw.input.focus(); }
        if (why === 'wrong_password') { pw.input.value = ''; pw.input.focus(); }
        if (why === 'totp_code_required' && rec.box.hidden) { code.box.hidden = false; swap.hidden = !self; code.input.focus(); }
        if (why === 'wrong_code') { code.input.value = ''; code.input.focus(); }
        if (why === 'wrong_recovery') { rec.input.value = ''; rec.input.focus(); }
      },
    };
  }

  async function totpSend(action, name, more) {
    const resp = await api('/admin/api/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-QRD-CSRF': CSRF },
      body: JSON.stringify(Object.assign({ action: action, name: name }, more)),
    }).catch(e => {
      // It may have been made: the page shows the state anew once the dialog is closed.
      totpChanged = totpChanged || !!e.lost;
      throw e;
    });
    setWindows(resp.windows);
    totpChanged = true;
    return resp;
  }

  function options(name, list, x) {
    const box = el('div');
    const radios = list.map((o, i) => {
      const l = el('label', 'opt');
      const r = el('input');
      r.type = 'radio';
      r.name = name;
      r.checked = i === 0;
      l.appendChild(r);
      const words = el('span');
      words.appendChild(el('span', null, t(o)));
      words.appendChild(el('span', 'sub block', fill(o + '_note', { x: x })));
      l.appendChild(words);
      box.appendChild(l);
      return r;
    });
    return { box: box, value: () => list[radios.findIndex(r => r.checked)], set: x => { radios[list.indexOf(x)].checked = true; } };
  }

  // What to scan, the same by hand, and the server's clock: codes depend on the time.
  function scanBox(resp, note) {
    const box = el('div');
    box.appendChild(el('p', 'sub', t(note)));
    if (resp.qr) box.appendChild(paint(resp.qr));
    box.appendChild(el('p', 'sub', t('bind_secret')));
    box.appendChild(el('pre', 'mono token-box', resp.secret.replace(/(.{4})(?=.)/g, '$1 ')));
    return box;
  }

  function serverClock(input, now) {
    const from = Date.now();
    const show = () => {
      if (!input.box.isConnected && Date.now() - from > 1500) return clearInterval(timer);
      const d = new Date(now * 1000 + Date.now() - from);
      input.box.children[1].textContent = t('server_time').replace('{t}', d.toLocaleTimeString(lang === 'zh' ? 'zh-CN' : 'en-GB', { hour12: false }));
    };
    const timer = setInterval(show, 1000);
    show();
  }

  function copyBtn(label, text) {
    const b = smallBtn(t(label), async () => {
      try {
        await navigator.clipboard.writeText(text);
        b.textContent = t('copied');
      } catch (e) {
        b.textContent = t('copy_failed');
      }
      setTimeout(() => { b.textContent = t(label); }, 2000);
    });
    return b;
  }

  // The recovery codes with the ways to keep them. `saved(true)` once the box is ticked.
  function recoveryBox(name, codes, saved) {
    const box = el('div', 'printable');
    box.appendChild(el('p', null, t('codes_note')));
    box.appendChild(el('p', 'print-only', 'QRDesk · ' + name));
    box.appendChild(el('pre', 'mono token-box rec', codes.join('\n')));
    const text = 'QRDesk ' + name + '\n' + codes.join('\n') + '\n';
    box.appendChild(rowButtons([
      copyBtn('copy', text),
      smallBtn(t('download_txt'), () => {
        const a = el('a');
        a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
        a.download = 'QRDesk-' + name.replace(/[^\p{L}\p{N}._-]/gu, '_') + '-recovery.txt';
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      }),
      smallBtn(t('print'), () => window.print()),
    ]));
    const l = el('label', 'check-label');
    const tick = el('input');
    tick.type = 'checkbox';
    tick.addEventListener('change', () => saved(tick.checked));
    l.appendChild(tick);
    l.appendChild(document.createTextNode(' ' + t('bind_saved')));
    box.appendChild(l);
    return box;
  }

  function codesPage(w, name, codes, step, text) {
    w.ask = t('codes_leave');
    w.hold = true;
    const good = el('p', 'good', fill(text, { x: name }));
    w.page(t('codes_title'), step, [good, recoveryBox(name, codes, on => {
      w.hold = !on;
      w.ok.disabled = !on;
      w.ask = on ? null : t('codes_leave');
    })], { label: 'finish', run: async () => { w.close(); } }, null);
    w.ok.disabled = true;
  }

  // The second and third step: scan, a first code, the recovery codes.
  function scanPage(w, name, enrol, note) {
    const six = labelled(fill('totp_first_code', { x: name }), ' ', SIX);
    const pw = labelled(fill('totp_mine_pw', { me: ME }), null, { type: 'password', autocomplete: 'current-password' });
    pw.box.hidden = true;
    serverClock(six, enrol.now);
    const send = onlyOnce(() => totpSend('user_totp_confirm', name, { code: six.input.value, password: pw.input.value }),
      name === ME ? 'bind_maybe_own' : 'bind_maybe', BOUND);
    w.page(fill('totp_scan_title', { x: name }), 2, [note ? el('p', 'warn-note', note) : null, scanBox(enrol, 'totp_scan_how'), six.box, pw.box], {
      label: 'totp_confirm',
      run: async () => {
        const resp = await send();
        codesPage(w, name, resp.recovery, 3, 'totp_now_on');
      },
      failed: e => {
        if (e.elevate) { pw.box.hidden = false; pw.input.focus(); return; }
        const why = e.body && e.body.error;
        if (why === 'wrong_code') { six.input.value = ''; six.input.focus(); }
        if (why === 'wrong_password') { pw.input.value = ''; pw.input.focus(); }
      },
    });
    six.input.focus();
  }

  function linkPage(w, name, resp) {
    const url = location.origin + '/account/setup#' + resp.bind_code;
    const copy = copyBtn('link_copy', url);
    w.page(fill('link_title', { x: name }), 0, [
      el('pre', 'mono token-box', url), rowButtons([copy]), el('p', 'sub', fill('link_note', { n: resp.valid_hours })),
    ], { label: 'finish', run: async () => { w.close(); } }, null);
  }

  function tempPage(w, name, resp) {
    w.page(fill('temp_shown', { x: name }), 0, [
      el('pre', 'mono token-box code6', resp.temp_code), rowButtons([copyBtn('copy', resp.temp_code)]),
      el('p', 'sub', fill('temp_how', { x: name, n: resp.valid_minutes })),
    ], { label: 'finish', run: async () => { w.close(); } }, null);
  }

  // After a change the page shows the new state; giving up before one leaves it alone.
  let totpChanged = false;
  const reload = () => { if (totpChanged) location.reload(); };

  // Turning it on, or replacing the phone. For one's own account only by scanning, and the old
  // phone works until the new one does.
  function totpStart(d, replace) {
    const w = wizard(reload);
    const self = d.name === ME;
    const how = options('how', ['totp_scan', 'totp_link'], d.name);
    const which = options('which', ['totp_keep', 'totp_lost'], d.name);
    const p = proof(d, false);
    const title = self ? t('own_replace') : fill(replace ? 'totp_replace_title' : 'totp_on_title', { x: d.name });
    const nodes = self ? [el('p', null, t('totp_keep_note'))] : [replace ? which.box : null, replace ? el('p', 'sub', t('totp_how')) : null, how.box];
    w.page(title, 1, nodes.concat([p.box]), {
      label: 'bind_next',
      run: async () => {
        const v = p.values();
        if (!self && replace) v.lost = which.value() === 'totp_lost';
        if (!self && how.value() === 'totp_link') return linkPage(w, d.name, await totpSend('user_totp_link', d.name, v));
        scanPage(w, d.name, (await totpSend('user_totp_begin', d.name, v)).enrol);
      },
      failed: p.failed,
    });
  }

  // A change of one step: withdraw a link, unlock, new recovery codes, off.
  function totpOnce(d, action, title, note, label, danger) {
    const w = wizard(reload);
    const p = proof(d, action === 'user_totp_off');
    let send = () => totpSend(action, d.name, p.values());
    if (action === 'user_totp_recovery') send = onlyOnce(send, 'codes_maybe', []);
    w.page(fill(title, { x: d.name }), 0, [note ? el('p', danger ? 'warn-note' : 'sub', fill(note, { x: d.name })) : null, p.box], {
      label: label,
      danger: danger,
      run: async () => {
        const resp = await send();
        if (resp.recovery) codesPage(w, d.name, resp.recovery, 0, 'codes_new');
        else if (resp.temp_code) tempPage(w, d.name, resp);
        else if (resp.rests) w.page(t('rules_rest_title'), 0, [el('p', 'warn-note', t('rules_rest'))], { label: 'finish', run: async () => { w.close(); } }, null);
        else w.close();
      },
      failed: p.failed,
    });
  }

  const untilWhen = secs => fmtTime(new Date(secs * 1000).toISOString());

  // Who has to have two-step verification: what is set, and the way to change it.
  function policyPanel(d) {
    const now = d.policy;
    const p = el('div', 'panel');
    p.appendChild(el('h2', null, t('policy_title')));
    const scope = now.scope === 'some' ? t('policy_some') + ' (' + now.names.join(', ') + ')' : t('policy_' + now.scope);
    p.appendChild(el('p', null, now.scope === 'off' ? t('policy_now_off') : fill('policy_now', { scope: scope, t: untilWhen(now.due), by: now.by })));
    if (now.rests) p.appendChild(el('p', now.scope === 'off' ? 'sub' : 'warn-note', t('rules_rest')));
    if (ROLE === 'backup') p.appendChild(el('p', 'sub', t('totp_on_primary')));
    else if (d.ask_code) p.appendChild(rowButtons([smallBtn(t('policy_change'), () => policyDialog(d))]));
    return p;
  }

  function policyDialog(d) {
    const w = wizard(reload);
    const now = d.policy;
    const scope = options('scope', ['policy_off', 'policy_admins', 'policy_all', 'policy_some'], '');
    const pick = el('div');
    const picks = d.items.map(u => {
      const l = el('label', 'check-label');
      const i = el('input');
      i.type = 'checkbox';
      i.checked = now.names.includes(u.name);
      l.appendChild(i);
      l.appendChild(document.createTextNode(' ' + u.name + (u.is_admin ? ' · ' + t('col_admin') : '')));
      pick.appendChild(l);
      return { on: i, name: u.name };
    });
    const grace = el('label');
    grace.appendChild(el('span', null, t('policy_grace')));
    const days = el('select');
    [0, 7, 30].forEach(n => {
      const o = el('option', null, t('policy_days_' + n));
      o.value = String(n);
      days.appendChild(o);
    });
    days.value = String(now.scope === 'off' ? 7 : now.days);
    grace.appendChild(days);
    const hit = el('p', 'warn-note');
    hit.setAttribute('role', 'status');
    const chosen = () => picks.filter(x => x.on.checked).map(x => x.name);
    // What the server will do, from the accounts this page was given; the server decides.
    const show = () => {
      const s = scope.value().slice(7);
      pick.hidden = s !== 'some';
      const names = chosen();
      grace.hidden = s === 'off';
      hit.hidden = s === 'off' || (s === 'some' && !names.length);
      const who = d.items.filter(u => u.enabled && !u.totp.on && (s === 'all' || (s === 'admins' && u.is_admin) || (s === 'some' && names.includes(u.name))));
      const n = Number(days.value);
      hit.textContent = !who.length ? t('policy_hit_none')
        : fill(n ? 'policy_hit' : 'policy_hit_now', { n: who.length, list: who.map(u => u.name).join(', '), t: untilWhen(Date.now() / 1000 + n * 86400) });
    };
    const p = proof({ name: '', strict: true }, false);
    w.page(t('policy_dialog'), 0, [el('p', 'sub', t('policy_scope_note')), scope.box, pick, grace, hit, p.box], {
      label: 'confirm',
      run: async () => {
        const s = scope.value().slice(7);
        const names = s === 'some' ? chosen() : [];
        if (s === 'some' && !names.length) throw new Error(t('policy_pick_first'));
        await totpSend('user_totp_policy', '', Object.assign({ scope: s, days: s === 'off' ? 0 : Number(days.value), names: names }, p.values()));
        w.close();
      },
      failed: p.failed,
    });
    scope.set('policy_' + now.scope);
    [scope.box, pick, days].forEach(x => x.addEventListener('change', show));
    show();
  }

  // Right after an account became an admin.
  function totpNewAdmin(name, resp, then) {
    const w = wizard(then);
    scanPage(w, name, resp.enrol, fill(resp.totp_cleared ? 'admin_scan_cleared' : 'admin_scan', { x: name }));
  }

  function totpTag(s) {
    const kind = { on: 'ok', off: 'off', waiting: 'info', rebind: 'warn', locked: 'warn', elsewhere: 'warn', needs: 'warn' }[s] || 'off';
    return tag(t('totp_state_' + s), kind);
  }

  function hoursMinutes(secs) {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return (h ? h + t('unit_hour') + ' ' : '') + m + t('unit_min');
  }

  // The card on an account's page and on "my security". Every change is made from here.
  function totpCard(d, askCode) {
    const x = d.totp;
    const acc = { name: d.name, strict: x.strict };
    const self = d.name === ME;
    const p = el('div', 'panel');
    const h = el('h2', null, t('totp'));
    h.appendChild(totpTag(x.state));
    p.appendChild(h);
    const at = s => fmtTime(new Date(s * 1000).toISOString());
    const closing = x.last && self ? 'own_close_note_last'
      : (self ? 'own_close_note' : (x.required || !d.is_admin ? 'totp_close_note' : 'totp_close_note_admin')) + (x.required ? '_needed' : '');
    const say = (k, o) => p.appendChild(el('p', null, fill(k, Object.assign({ x: d.name }, o || {}))));
    const facts = [
      x.enabled_at ? (x.enabled_by ? fill('totp_since_by', { t: at(x.enabled_at), by: x.enabled_by }) : fill('totp_since', { t: at(x.enabled_at) })) : '',
      x.on ? fill('totp_left', { n: x.recovery_left }) : '',
      x.last_used ? fill('totp_used', { t: at(x.last_used) }) : '',
    ].filter(Boolean).join('　·　');
    if (x.state === 'needs') say('totp_card_needs');
    if (x.state === 'off') say(d.is_admin ? 'totp_card_off_admin' : 'totp_card_off');
    if (x.state === 'off' && x.bind_by) p.appendChild(el('p', 'warn-note', fill('policy_due', { t: at(x.bind_by) })));
    if (x.state === 'elsewhere') p.appendChild(el('p', 'warn-note', t('err_totp_bind_here')));
    if (x.state === 'rebind') say('totp_card_rebind');
    if (x.state === 'locked') say('totp_card_locked', { left: hoursMinutes(x.locked_secs) });
    if (facts) p.appendChild(el('p', 'sub', facts));
    if (x.link) {
      const o = { t: at(x.link.at), left: hoursMinutes(x.link.left_secs), by: x.link.by || t('server_cli') };
      say(x.on ? 'totp_card_link_on' : (x.state === 'rebind' ? 'totp_card_link_rebind' : 'totp_card_waiting'), o);
    }
    if (x.temp) say('temp_card', { t: at(x.temp.at), left: hoursMinutes(x.temp.left_secs), by: x.temp.by });
    if (ROLE === 'backup') {
      p.appendChild(el('p', 'sub', t('totp_on_primary')));
      return p;
    }
    if (!askCode) {
      p.appendChild(el('p', 'warn-note', t(self ? 'totp_own_first' : 'totp_need_own').replace('{me}', ME)));
      return p;
    }
    const once = (key, action, title, note, label, danger) =>
      smallBtn(t(key), () => totpOnce(acc, action, title, note, label, danger), danger);
    p.appendChild(rowButtons([
      x.state === 'locked' ? once('totp_unlock', 'user_totp_unlock', 'totp_unlock_title', null, 'totp_unlock') : null,
      x.on ? smallBtn(t(self ? 'own_replace_btn' : 'totp_replace'), () => totpStart(acc, true))
        : smallBtn(t(x.state === 'off' || x.state === 'needs' ? 'totp_open' : 'totp_begin_again'), () => totpStart(acc, false)),
      x.on ? once('codes_renew', 'user_totp_recovery', 'codes_renew_title', 'codes_renew_note', 'codes_renew_go') : null,
      x.on && !self ? once('temp_issue', 'user_totp_temp', 'temp_title', 'temp_note', 'temp_go') : null,
      x.temp ? once('temp_cancel', 'user_totp_temp_cancel', 'temp_cancel_title', null, 'temp_cancel', true) : null,
      x.link ? once('link_cancel', 'user_totp_cancel', 'link_cancel_title', 'link_cancel_note', 'link_cancel', true) : null,
      x.on || x.state === 'rebind'
        ? once('totp_close', 'user_totp_off', 'totp_close_title', closing, 'totp_close_go', true) : null,
    ]));
    if (self) p.appendChild(el('p', 'sub', t('own_note')));
    return p;
  }

  // Disabling the last admin who has two-step verification, which is oneself, pauses the rules
  // and takes a code.
  function disableDialog(d) {
    const more = d.totp.last ? () => el('p', 'warn-note', t('disable_last')) : null;
    actionDialog('user_disable', 'act_user_disable', d.name, d.totp.last ? [codeField()] : [], { name: d.name }, null, more);
  }

  // "Make admin": says whose phone will be needed, and goes on to it.
  function adminDialog(d, askCode, then) {
    const on = !d.is_admin;
    const bind = on && askCode && !(d.totp.on && d.totp.by_admin);
    const word = bind ? (d.totp.on ? 'admin_will_rebind' : 'admin_will_bind') : (on && !askCode ? 'admin_blocked' : '');
    const more = word ? () => el('p', null, fill(word, { x: d.name })) : null;
    actionDialog('user_admin', on ? 'act_user_admin_on' : 'act_user_admin_off', d.name, on && askCode ? [codeField()] : [],
      { name: d.name, on: on }, then || null, more, bind ? 'admin_and_bind' : null);
  }

  // One's own code, for changes that could get around another admin's second step. An account
  // that was an admin until lately counts as one (`strict`).
  const codeField = () => ({ name: 'totp_code', text: fill('totp_mine', { me: ME }) + ' · ' + fill('totp_mine_note', { me: ME }) });

  // One's own password: the one there is, and a code or a recovery code, every time. The password
  // window does not count here.
  function ownPassword(askCode) {
    const w = wizard(() => {});
    const next = labelled(t('field_new_password'), null, { type: 'password', autocomplete: 'new-password' });
    const p = proof({ name: ME, strict: true }, false, !askCode);
    w.page(t('act_own_passwd'), 0, [el('p', 'sub', t('own_passwd_note')), next.box, p.box], {
      label: 'confirm',
      run: async () => {
        await totpSend('user_passwd', ME, Object.assign({ new_password: next.input.value }, p.values()));
        location.href = '/admin/login';
      },
      failed: p.failed,
    });
    next.input.focus();
  }

  async function viewSecurity() {
    const d = await api('/admin/api/user/' + encodeURIComponent(ME));
    content().appendChild(totpCard(d, d.totp.ask_code));
    const p = el('div', 'panel');
    p.appendChild(el('h2', null, t('own_password')));
    p.appendChild(rowButtons([smallBtn(t('act_own_passwd'), () => ownPassword(d.totp.ask_code))]));
    content().appendChild(p);
  }

  // The page of a setup link. The code stands behind the "#", which browsers do not send; it goes
  // out in the body of the requests only.
  async function initSetup() {
    const $ = id => document.getElementById(id);
    const form = $('setup'), part = $('part'), go = $('go');
    const link = location.hash.slice(1);
    let step = '';
    let password = '';
    let input = null;
    let unsaved = false;
    let confirm = null;
    const post = (what, more) => api('/account/api/setup/' + what, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(Object.assign({ bind_code: link }, more)),
    });
    const show = (next, nodes, field, label) => {
      step = next;
      input = field;
      clear(part);
      nodes.forEach(n => part.appendChild(n));
      go.hidden = !label;
      go.disabled = false;
      if (label) go.textContent = t(label);
      if (field) field.focus();
    };
    let name = '';
    const first = () => {
      password = '';
      const pw = labelled(t('setup_password'), null, { type: 'password', autocomplete: 'current-password', required: true });
      show('password', [pw.box], pw.input, 'bind_next');
    };
    window.addEventListener('beforeunload', ev => { if (unsaved) { ev.preventDefault(); ev.returnValue = ''; } });
    window.addEventListener('hashchange', () => location.reload());
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      showError('');
      go.disabled = true;
      try {
        if (step === 'password') {
          password = input.value;
          const resp = await post('begin', { password: password });
          const open = el('a', 'btn', t('setup_open'));
          open.href = resp.uri;
          const six = labelled(t('login_code'), ' ', Object.assign({ required: true }, SIX, { autocomplete: 'one-time-code' }));
          serverClock(six, resp.now);
          confirm = onlyOnce(() => post('confirm', { password: password, code: input.value }), 'bind_maybe', BOUND);
          show('scan', [open, scanBox(resp, 'setup_scan'), six.box], six.input, 'totp_confirm');
        } else if (step === 'scan') {
          const resp = await confirm();
          password = '';
          unsaved = true;
          show('saved', [el('p', 'good', t('setup_done')), recoveryBox(name, resp.recovery, on => { unsaved = !on; go.disabled = !on; })], null, 'finish');
          go.disabled = true;
        } else if (step === 'saved') {
          show('end', [el('p', null, t('setup_end'))], null, null);
        }
      } catch (e) {
        go.disabled = false;
        const why = e.body && e.body.error;
        if (e.maybe || why === 'wrong_bind_code') show('dead', [], null, null);
        else if (why === 'totp_start_over' || why === 'totp_not_started') first();
        showError(why === 'wrong_bind_code' && !e.maybe ? t('setup_dead') : e.message);
        if (input) { input.value = ''; input.focus(); }
      }
    });
    try {
      const d = await post('look', {});
      name = d.name;
      $('whose').textContent = fill('setup_whose', { x: d.name, left: hoursMinutes(d.left_secs) });
      first();
    } catch (e) {
      showError(e.body && e.body.error === 'wrong_bind_code' ? t('setup_dead') : e.message);
    }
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

  // One bar a day of two parts, the first at the bottom.
  function bars2(days, a, b, names) {
    const box = el('div', 'bars bars2');
    const max = Math.max(1, ...days.map(d => d[a] + d[b]));
    days.forEach(d => {
      const col = el('span');
      col.title = d.day + ' · ' + names[0] + ' ' + d[a] + ' · ' + names[1] + ' ' + d[b];
      [[b, 'part-b'], [a, 'part-a']].forEach(p => {
        const i = el('i', p[1]);
        i.style.height = d[p[0]] / max * 100 + '%';
        col.appendChild(i);
      });
      box.appendChild(col);
    });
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

    // Right column: load, certificates, trend, checks, versions
    right.appendChild(loadPanel());
    right.appendChild(certPanel(d.certs, true));
    const trend = d.trend7 || [];
    const tr = el('div', 'panel');
    tr.appendChild(el('h2', null, t('trend7')));
    tr.appendChild(bars(trend.map(x => x.n), trend.map(x => x.day.slice(5))));
    right.appendChild(tr);
    if (d.paths) right.appendChild(pathPanel(d.paths));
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

  // What the server is using, read again every ten seconds while the page is looked at (doc 66 §2).
  function loadPanel() {
    const box = el('div', 'panel');
    box.appendChild(el('h2', null, t('load_title')));
    const warn = el('p', 'warn-note');
    warn.hidden = true;
    box.appendChild(warn);
    const body = el('div');
    box.appendChild(body);
    const pct = v => typeof v === 'number' ? v.toFixed(1) + '%' : '—';
    const num = v => typeof v === 'number' ? String(v) : '—';
    const of = (a, b) => (typeof a === 'number' ? fmtBytes(a) : '—') + ' / ' + (typeof b === 'number' ? fmtBytes(b) : '—');
    const show = d => {
      const high = d.warn || [];
      box.classList.toggle('panel-warn', high.length > 0);
      warn.hidden = !high.length;
      warn.textContent = high.map(k => t('load_high_' + k)).join(' ');
      clear(body);
      body.appendChild(kv([
        ['load_cpu', pct(d.cpu) + (d.cores ? ' · ' + t('load_cores').replace('{n}', d.cores) : '')],
        ['load_avg', d.load ? d.load.map(x => x.toFixed(2)).join('  ') : '—'],
        ['load_mem', of(d.mem_used, d.mem_total)],
        ['load_own_cpu', pct(d.own_cpu)],
        ['load_own_mem', typeof d.rss === 'number' ? fmtBytes(d.rss) : '—'],
        ['load_unit_mem', of(d.unit_mem, d.unit_max)],
        ['load_fds', num(d.fds) + ' / ' + num(d.fds_max)],
        ['devices_online', num(d.devices_online)],
        ['load_web', typeof d.web_sessions === 'number' ? String(d.web_sessions) : ''],
      ]));
      if ((d.relays || []).length) {
        body.appendChild(table([
          { k: 'load_relay', v: x => x.name },
          { k: 'load_sessions', v: x => num(x.sessions), cls: 'num' },
          { k: 'load_mbps', v: x => typeof x.mbps === 'number' ? x.mbps.toFixed(1) : '—', cls: 'num' },
        ], d.relays));
      }
      if ((d.ports || []).length) {
        body.appendChild(table([
          { k: 'load_port', v: x => x.port + ' · ' + t('load_port_' + x.name) },
          { k: 'load_conns', v: x => x.conns, cls: 'num' },
        ], d.ports));
      }
    };
    let timer = null;
    let busy = false;
    const stop = () => { clearInterval(timer); timer = null; };
    const tick = async () => {
      if (busy) return;
      busy = true;
      try { show(await poll('/admin/api/load')); } catch (e) { /* what is shown stays until the next one */ }
      busy = false;
    };
    const follow = () => {
      if (document.hidden) return stop();
      if (timer !== null) return;
      tick();
      timer = setInterval(tick, 10000);
    };
    document.addEventListener('visibilitychange', follow);
    follow();
    return box;
  }

  // Sessions that went direct and that were relayed (doc 66 §3.3).
  function pathPanel(p) {
    const box = el('div', 'panel');
    box.appendChild(el('h2', null, t('paths_title')));
    const sum = k => p.days.reduce((n, d) => n + d[k], 0);
    const direct = sum('direct');
    const relay = sum('relay');
    const browser = sum('browser');
    if (!p.on) box.appendChild(el('p', 'warn-note', t('paths_off')));
    if (direct + relay === 0) box.appendChild(el('div', 'empty', t('none')));
    else {
      const names = [t('paths_direct'), t('paths_relay')];
      box.appendChild(bars2(p.days, 'direct', 'relay', names));
      const x = el('div', 'bars-ends');
      [p.days[0], p.days[p.days.length - 1]].forEach(d => x.appendChild(el('span', null, d.day.slice(5))));
      box.appendChild(x);
      const share = n => ' ' + n + ' (' + Math.round(n / (direct + relay) * 100) + '%)';
      const legend = el('div', 'legend');
      [[names[0] + share(direct), 'part-a'], [names[1] + share(relay), 'part-b']].forEach(l => {
        const i = el('span', null, l[0]);
        i.prepend(el('i', l[1]));
        legend.appendChild(i);
      });
      box.appendChild(legend);
    }
    const why = Object.keys(p.why || {}).sort((a, b) => p.why[b] - p.why[a]);
    if (why.length) {
      box.appendChild(table([
        { k: 'paths_why', v: k => t('why_' + k) },
        { k: 'paths_sessions', v: k => p.why[k], cls: 'num' },
      ], why));
    }
    if (browser) box.appendChild(el('p', 'sub', t('paths_browser').replace('{n}', browser)));
    box.appendChild(el('p', 'sub', t('paths_note')));
    return box;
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
      limitBtn('device', r.id, after),
      // Only matters while keys are protected (doc 72 §6.4).
      REG_PROOF === 'change' && r.proven_at ? smallBtn(t('act_device_rekey_once'), () => rekeyOnce(r.id, after)) : null,
    ]);
  }

  // ---------------------------------------------------------------- new device keys (doc 72 §6)

  let REG_PROOF = 'record';

  // The new keys waiting for a release, above the device list; nothing in `record` with none waiting.
  // With one key waiting, that key is meant, and its fingerprint has to be compared first.
  async function rekeyOnce(id, after) {
    let waits;
    try {
      waits = (await api('/admin/api/rekey')).items.filter(x => x.id === id);
    } catch (e) {
      return showError(e.message);
    }
    if (waits.length > 1) return showError(t('err_several_rekeys'));
    const extra = { id: id };
    if (waits.length) extra.pk = waits[0].new_pk;
    actionDialog('device_rekey_once', 'act_device_rekey_once', id, [], extra, after, () => {
      const x = el('div');
      if (waits.length) {
        x.appendChild(el('p', null, t('rekey_check')));
        x.appendChild(el('p', 'mono', waits[0].new_key));
      }
      x.appendChild(el('p', 'sub', t(waits.length ? 'rekey_once_waits' : 'rekey_once_note')));
      return x;
    });
  }

  async function rekeySection(box, after) {
    const d = await api('/admin/api/rekey');
    REG_PROOF = d.mode;
    clear(box);
    if (d.mode !== 'change' && !d.items.length) return;
    const p = el('div', 'panel');
    p.appendChild(el('h2', null, t('rekey_title') + ' (' + d.items.length + ')'));
    p.appendChild(el('p', 'sub', t(d.backup ? 'rekey_on_primary' : 'rekey_note')));
    if (d.peer_mode && d.peer_mode !== d.mode) p.appendChild(el('p', 'warn-note', t('rekey_peer_differs')));
    if (d.full) p.appendChild(el('p', 'warn-note', t('rekey_full').replace('{n}', d.max)));
    if (d.items.length) {
      p.appendChild(table([
        { k: 'col_device', v: r => stack(r.name || r.id, r.id + (r.account ? ' · ' + r.account : '')) },
        { k: 'col_status', v: r => r.online ? stack(tag(t('online'), 'ok'), t('rekey_original_online'))
          : stack(tag(t('offline'), 'off'), r.seen_secs === null ? t('rekey_seen_unknown') : fmtDuration(r.seen_secs)) },
        { k: 'rekey_old_key', v: r => r.old_key, cls: 'mono' },
        { k: 'rekey_new_key', v: r => r.new_key, cls: 'mono' },
        { k: 'rekey_from', v: r => stack(r.ip, [r.asking_name, r.platform, r.vouched ? t('rekey_vouched') : ''].filter(Boolean).join(' · ')) },
        { k: 'col_time', v: r => stack(fmtTime(new Date(r.last_at * 1000).toISOString()),
          t('rekey_times').replace('{n}', r.n) + (r.full ? ' · ' + t('rekey_full_id') : '')) },
        { k: 'actions', v: r => d.backup ? '' : rowButtons([
          smallBtn(t('act_rekey_release'), () => actionDialog('rekey_release', 'act_rekey_release', r.id, [], { id: r.id, pk: r.new_pk }, after,
            () => {
              const x = el('div');
              x.appendChild(el('p', null, t('rekey_check')));
              x.appendChild(el('p', 'mono', r.new_key));
              if (r.online) x.appendChild(el('p', 'warn-note', t('rekey_original_online')));
              x.appendChild(el('p', 'sub', t('rekey_release_note')));
              return x;
            }), true),
          smallBtn(t('act_rekey_drop'), () => actionDialog('rekey_drop', 'act_rekey_drop', r.id, [], { id: r.id, pk: r.new_pk }, after)),
        ]) },
      ], d.items));
    }
    if (d.mode === 'change' && !d.backup) {
      p.appendChild(smallBtn(t('act_device_rekey_all'), () => actionDialog('device_rekey_all', 'act_device_rekey_all', '', [], {}, after,
        () => el('p', 'sub', t('rekey_all_note'))), true));
    }
    box.appendChild(p);
  }

  // ---------------------------------------------------------------- temporary limits (doc 66 §4)

  // `value` empty: asked for. `reason`: of the limit that is being changed.
  function limitDialog(kind, value, after, reason) {
    const fields = [];
    if (!value) fields.push({ name: 'value', label: kind === 'source' ? 'limit_source' : 'limit_device' });
    fields.push({ name: 'reason', label: 'limit_reason', value: reason || '' });
    fields.push({ name: 'hours', label: 'limit_hours', type: 'select', value: '24', options:
      [1, 24, 168, 720].map(h => ({ value: String(h), text: t('limit_h' + h) })) });
    fields.push({ name: 'custom_hours', label: 'limit_custom', type: 'number', value: '0' });
    if (kind === 'device') fields.push({ name: 'disconnect', label: 'limit_disconnect', type: 'checkbox' });
    const extra = { kind: kind };
    if (value) extra.value = value;
    actionDialog('limit_set', kind === 'source' ? 'limit_new_source' : 'limit_new_device', value || '', fields, extra, after);
  }

  function limitBtn(kind, value, after) {
    return smallBtn(t('nav_limits'), () => limitDialog(kind, value, after || (() => { location.href = '/admin/limits'; })));
  }

  async function viewLimits() {
    const again = () => load().catch(e => showError(e.message));
    const bar = toolbar();
    bar.appendChild(smallBtn(t('limit_new_source'), () => limitDialog('source', '', again)));
    bar.appendChild(smallBtn(t('limit_new_device'), () => limitDialog('device', '', again)));
    const what = r => stack(r.value, t('limit_kind_' + r.kind));
    const load = async () => {
      const d = await api('/admin/api/limits');
      const c = content();
      clear(c);
      ['limits_note', 'limits_gaps', 'limits_devices'].forEach(k => c.appendChild(el('p', 'sub', t(k))));
      c.appendChild(el('h2', null, t('limits_active') + ' (' + d.active.length + ')'));
      c.appendChild(table([
        { k: 'col_target', v: what, cls: 'mono' },
        { k: 'limit_reason', v: r => r.reason },
        { k: 'limit_since', v: r => stack(fmtTime(r.created), r.by) },
        { k: 'limit_until', v: r => fmtTime(r.expires) },
        { k: 'actions', v: r => rowButtons([
          smallBtn(t('limit_change'), () => limitDialog(r.kind, r.value, again, r.reason)),
          smallBtn(t('limit_lift'), () => actionDialog('limit_end', 'limit_lift', r.value, [], { id: r.id }, again)),
        ]) },
      ], d.active));
      c.appendChild(el('h2', null, t('limits_ended')));
      c.appendChild(table([
        { k: 'col_target', v: what, cls: 'mono' },
        { k: 'limit_reason', v: r => r.reason },
        { k: 'limit_since', v: r => stack(fmtTime(r.created), r.by) },
        { k: 'col_end', v: r => stack(fmtTime(r.ended), r.ended_by ? t('limit_lifted_by').replace('{x}', r.ended_by) : t('limit_ran_out')) },
      ], d.ended));
    };
    await load();
  }

  // ---------------------------------------------------------------- live connections (doc 70 §8)

  async function viewLive() {
    const narrow = matchMedia('(max-width: 700px)');
    const c = content();
    c.appendChild(el('p', 'sub', t('live_note')));
    const backup = el('p', 'warn-note', t('live_backup'));
    backup.hidden = true;
    c.appendChild(backup);
    // What became of the connections one has ended here.
    const said = el('p', 'live-said');
    said.setAttribute('aria-live', 'polite');
    said.hidden = true;
    c.appendChild(said);
    const list = el('div');
    c.appendChild(list);
    const rest = el('p', 'sub');
    c.appendChild(rest);

    const ending = {}; // auth_id -> { at, who }
    let data = null;
    let got = 0;
    const who = r => r.peer_name || r.peer_id || r.ip || '—';
    const dev = r => r.device_name || r.device;
    const age = id => Date.now() - ending[id].at;
    const kind = r => webFiles(r) ? t('source_web_files') : t('live_type_' + (r.type >= 0 && r.type <= 4 ? r.type : 0)) + (r.source === 'browser' ? ' · ' + t('source_browser') : '');
    const lasted = r => {
      const s = r.secs + Math.round((Date.now() - got) / 1000);
      return s < 60 ? s + t('unit_sec') : fmtDuration(s);
    };

    function state(r) {
      const box = el('div');
      box.appendChild(r.running ? tag(t('live'), 'ok') : tag(t('live_unknown'), 'off'));
      if (!r.running) box.appendChild(el('div', 'sub', t('live_unknown_note')));
      else if (ending[r.auth_id]) {
        const a = age(r.auth_id);
        box.appendChild(el('div', 'sub', t(a < 15000 ? 'live_ending' : (a < 60000 ? 'live_slow' : 'live_failed'))));
      }
      return box;
    }

    // Limits the controlling device when it is one of ours, else where it comes from; then asks
    // about ending this connection again.
    function limitToo(r, close) {
      const id = String(r.peer_id || '');
      const device = r.source !== 'browser' && /^[A-Za-z0-9_-]+$/.test(id);
      if (!device && !r.ip) return null;
      const b = el('button', 'linklike', t('live_limit_too'));
      b.type = 'button';
      b.addEventListener('click', () => {
        close();
        limitDialog(device ? 'device' : 'source', device ? id : r.ip, () => ask(r));
      });
      return b;
    }

    function ask(r) {
      actionDialog('conn_disconnect', 'act_conn_disconnect', '', [],
        { device: r.device, conn_id: r.conn_id, auth_id: r.auth_id },
        () => { ending[r.auth_id] = { at: Date.now(), who: who(r) + ' → ' + dev(r) }; load(); },
        close => {
          const box = el('div');
          box.appendChild(el('p', null, t('live_ask').replace('{a}', () => who(r)).replace('{b}', () => dev(r))));
          const l = limitToo(r, close);
          if (l) box.appendChild(l);
          return box;
        });
    }

    function endBtn(r) {
      const b = smallBtn(t('act_conn_disconnect'), () => ask(r), true);
      b.disabled = !r.running || (ending[r.auth_id] !== undefined && age(r.auth_id) < 60000);
      b.dataset.id = r.auth_id;
      return b;
    }

    function cardOf(r) {
      const x = el('div', 'live-card');
      const top = el('div', 'live-top');
      top.appendChild(stack(dev(r), r.device_name ? r.device : ''));
      top.appendChild(state(r));
      x.appendChild(top);
      x.appendChild(stack(who(r), r.peer_name ? r.peer_id : ''));
      x.appendChild(el('div', 'sub', [kind(r), r.ip, lasted(r)].filter(Boolean).join(' · ')));
      x.appendChild(endBtn(r));
      return x;
    }

    // While a button is held down the list stays as it is: a new button under the finger would
    // take the click away.
    let held = false;
    let late = false;
    const hold = () => { held = true; };
    const release = () => {
      if (!held) return;
      // The click comes after this, with a finger a little later.
      setTimeout(() => {
        held = false;
        if (late) show();
      }, 100);
    };
    list.addEventListener('pointerdown', e => { if (e.target.closest('button')) hold(); });
    list.addEventListener('keydown', e => { if (e.key === ' ' && e.target.closest('button')) hold(); });
    ['pointerup', 'pointercancel', 'keyup', 'blur'].forEach(n => window.addEventListener(n, release));

    function show() {
      if (!data) return;
      late = held;
      if (held) return;
      const had = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.id : '';
      clear(list);
      const items = data.items || [];
      if (!items.length) list.appendChild(el('div', 'empty', t('live_none')));
      else if (narrow.matches) items.forEach(r => list.appendChild(cardOf(r)));
      else {
        list.appendChild(table([
          { k: 'col_device', v: deviceCell },
          { k: 'col_status', v: state },
          { k: 'col_peer', v: r => stack(who(r), r.peer_name ? r.peer_id : '') },
          { k: 'col_ip', v: r => r.ip || '', cls: 'mono' },
          { k: 'col_type', v: kind },
          { k: 'col_auth', v: r => r.auth || '' },
          { k: 'live_start', v: r => fmtTime(r.auth_at) },
          { k: 'live_since', v: lasted, cls: 'nowrap' },
          { k: 'actions', v: endBtn },
        ], items));
      }
      if (had) {
        const b = list.querySelector('button[data-id="' + had + '"]');
        if (b) b.focus();
      }
      backup.hidden = !data.backup;
      rest.textContent = [data.others ? t('live_others').replace('{n}', data.others) : '',
        data.more ? t('live_more').replace('{n}', data.more) : '', data.cut ? t('live_cut') : ''].filter(Boolean).join(' ');
    }

    let busy = false;
    let timer = null;
    async function load() {
      clearTimeout(timer);
      if (busy) return;
      busy = true;
      try {
        data = await poll('/admin/api/live');
        got = Date.now();
        showError('');
        const there = {};
        (data.items || []).forEach(r => { there[r.auth_id] = true; });
        const gone = Object.keys(ending).filter(id => !there[id]);
        if (gone.length) {
          said.textContent = gone.map(id => ending[id].who + ': ' + t('live_ended')).join(' ');
          said.hidden = false;
          gone.forEach(id => { delete ending[id]; });
        }
        show();
      } catch (e) {
        showError(e.message);
      }
      busy = false;
      next();
    }
    // Every second for a while after one has been ended, else every five; not while hidden.
    function next() {
      clearTimeout(timer);
      if (document.hidden) return;
      timer = setTimeout(load, Object.keys(ending).some(id => age(id) < 15000) ? 1000 : 5000);
    }
    document.addEventListener('visibilitychange', () => { if (document.hidden) clearTimeout(timer); else load(); });
    narrow.addEventListener('change', show);
    await load();
  }

  // On a phone the sidebar folds into a button.
  function phoneMenu() {
    const side = document.querySelector('.side');
    const b = el('button', 'btn-plain menu-btn', t('menu'));
    b.type = 'button';
    b.setAttribute('aria-expanded', 'false');
    b.addEventListener('click', () => {
      b.setAttribute('aria-expanded', String(side.classList.toggle('open')));
    });
    document.querySelector('.top').prepend(b);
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
      ['col_started', r.started ? fmtTime(r.started) : ''],
      ['col_last_ip', r.last_ip],
      ['col_api', r.api_scheme ? r.api_scheme + ' ' + (r.api_host || '') : ''],
      ['col_registered', fmtTime(r.created)],
      ['col_macs', (r.macs || []).join(' ')],
      ['col_uuid', r.uuid_hint],
      ['col_proven', r.proven_at ? fmtTime(r.proven_at) : t('proven_not')],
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
      { k: 'col_auth', v: authCell },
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
    REG_PROOF = await api('/admin/api/rekey').then(d => d.mode, () => REG_PROOF);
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
    const flagSel = sel('flag', ['update_failed', 'outdated', 'alarm', 'old_ids', 'pin_offline', 'unproven'].map(f => ({ value: f, label: t('flag_' + f) })));
    const sortSel = sel('sort', ['frequent', 'name', 'last_seen', 'version', 'platform'].map(f => ({ value: f, label: t('sort_' + f) })));
    [q, platformSel, accountSel, channelSel, flagSel, sortSel].forEach(x => bar.appendChild(x));
    q.addEventListener('keydown', ev => { if (ev.key === 'Enter') { state.q = q.value; state.page = 1; load(); } });
    q.addEventListener('search', () => { state.q = q.value; state.page = 1; load(); });
    const c = content();
    const rekey = el('div');
    c.appendChild(rekey);
    c.appendChild(tabs);
    const body = el('div');
    c.appendChild(body);
    const pager = el('div', 'pager');
    c.appendChild(pager);
    const proof = el('p', 'sub');
    c.appendChild(proof);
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
      const again = () => load().catch(e => showError(e.message));
      // A fault there must not hide the devices.
      await rekeySection(rekey, again).catch(e => showError(e.message));
      const d = await api('/admin/api/devices?' + new URLSearchParams(p).toString());
      clear(tabs);
      [['frequent', d.counts.machines], ['all', d.counts.machines], ['online', d.counts.online], ['duplicates', d.counts.duplicates]].forEach(x => {
        const a = el('a', state.view === x[0] ? 'active' : null, t('view_' + x[0]));
        a.href = '#';
        a.appendChild(el('span', 'count', String(x[1])));
        a.addEventListener('click', ev => { ev.preventDefault(); state.view = x[0]; state.page = 1; load(); });
        tabs.appendChild(a);
      });
      proof.textContent = d.proof ? t(REG_PROOF === 'change' ? 'proof_line_change' : 'proof_line').replace(/\{(\w+)\}/g, (m, k) => String(d.proof[k])) : '';
      fill(platformSel, d.facets.platforms || []);
      fill(accountSel, d.facets.accounts || []);
      clear(body);
      clear(pager);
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
    if (typeof info !== 'object') return String(info);
    // Anything else: its parts one after another.
    const part = v => v === null || v === undefined ? '' : (typeof v === 'object' ? Object.keys(v).map(k => part(v[k])).filter(Boolean).join(', ') : String(v));
    return Object.keys(info).filter(k => part(info[k]) !== '').map(k => k + ': ' + part(info[k])).join(' · ');
  }

  // {name} in a text, from `o`.
  function fill(key, o) {
    return t(key).replace(/\{(\w+)\}/g, (m, k) => o[k] === undefined || o[k] === null ? '—' : String(o[k]));
  }

  // The details of an alarm in words (doc 66 §6); other kinds part by part.
  function alarmText(r) {
    const i = r.info;
    if (!i || typeof i !== 'object') return infoText(i);
    switch (r.typ) {
      case 2024: return fill('info_2024', i);
      case 2025: {
        if (['start', 'end', 'refused', 'left'].indexOf(i.event) < 0) return infoText(i);
        const took = typeof i.secs !== 'number' ? '—' : (i.secs < 60 ? i.secs + t('unit_sec') : fmtDuration(i.secs));
        const why = i.reason ? t('webend_' + i.reason) : (i.by ? t('webend_by_' + i.by) : '');
        const size = typeof i.bytes === 'number' ? fmtBytes(i.bytes) : '—';
        return fill('info_2025_' + (i.kind === 'files' ? 'files_' : '') + i.event, Object.assign({}, i, { took: took, why: why, size: size }));
      }
      case 2026: return fill('info_2026', { free: fmtBytes(i.free), total: fmtBytes(i.total) });
      case 2027: {
        const age = i.hours === undefined ? (i.days || 0) * 24 : i.hours;
        const o = { age: age < 48 ? age + t('unit_hour') : Math.floor(age / 24) + t('unit_day'), why: i.unreadable };
        return fill(i.unreadable ? 'info_2027_unreadable' : (i.found ? 'info_2027_old' : 'info_2027_none'), o);
      }
      case 2028: return i.event === 'recovered' ? t('info_2028_recovered')
        : t('info_2028_stuck').replace('{what}', (i.what || []).map(x => t('item_self_' + x)).join(', ')) +
          (i.times > 1 ? t('info_2028_times').replace('{n}', i.times) : '');
      case 2029: return t('info_2029').replace('{what}', (i.what || []).map(x => t('high_' + x)).join(', '));
      case 2030: return fill('info_2030', i);
      case 2032: return fill('info_2032', i);
      case 2033: return t('info_2033_' + i.what) === 'info_2033_' + i.what ? infoText(i) : fill('info_2033_' + i.what, i);
      default: return infoText(i);
    }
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

  // A limit on where the alarm came from, else on the device it is about.
  function alarmLimit(r) {
    const ip = r.info && typeof r.info === 'object' && typeof r.info.ip === 'string' ? r.info.ip : '';
    if (ip) return limitBtn('source', ip);
    return r.device ? limitBtn('device', r.device) : '';
  }

  // The file connection beside a browser's screen session (doc 71 §6.11).
  function webFiles(r) {
    return r.source === 'browser' && r.type === 1;
  }

  // How the peer signed in, marked when it was a browser (the server fills `source`).
  function authCell(r) {
    return r.source === 'browser' ? stack(r.auth || '', t(webFiles(r) ? 'source_web_files' : 'source_browser')) : (r.auth || '');
  }

  // A file record of a browser is marked; the device writes that into `info`.
  function fileTypeCell(r) {
    return r.info && r.info.via === 'browser' ? stack(String(r.typ), t('source_web_files')) : r.typ;
  }

  function auditCols(kind) {
    if (kind === 'file') {
      return [
        { k: 'col_time', v: r => fmtTime(r.at) },
        { k: 'col_device', v: deviceCell },
        { k: 'col_peer', v: r => r.peer_id || '', cls: 'mono' },
        { k: 'col_type', v: fileTypeCell, cls: 'num' },
        { k: 'col_path', v: r => r.path || '', cls: 'mono' },
        { k: 'col_info', v: r => infoText(r.info), cls: 'mono' },
      ];
    }
    if (kind === 'alarm') {
      return [
        { k: 'col_time', v: r => fmtTime(r.at) },
        { k: 'col_device', v: deviceCell },
        { k: 'col_alarm', v: r => stack(alarmName(r), String(r.typ)), cls: 'nowrap' },
        { k: 'col_info', v: alarmText },
        { k: 'col_handled', v: handledCell },
        { k: 'actions', v: alarmLimit },
      ];
    }
    return [
      { k: 'col_time', v: r => fmtTime(r.start || r.auth_at) },
      { k: 'col_device', v: deviceCell },
      { k: 'col_peer', v: r => stack(r.peer_name || r.peer_id || '', r.peer_name ? r.peer_id : '') },
      { k: 'col_ip', v: r => r.ip || '', cls: 'mono' },
      { k: 'col_auth', v: r => r.auth_at ? authCell(r) : tag(t('refused'), 'warn') },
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
    content().appendChild(policyPanel(d));
    const mine = need => need && d.ask_code ? [codeField()] : [];
    // Folded away: what is behind a word in the row.
    const folded = (label, node) => {
      const f = el('details', 'fold');
      f.appendChild(el('summary', null, label));
      f.appendChild(node);
      return f;
    };
    content().appendChild(table([
      { k: 'col_account', v: r => { const a = el('a', null, r.name); a.href = '/admin/users/' + encodeURIComponent(r.name); return a; } },
      {
        k: 'col_admin', v: r => {
          if (!r.is_admin) return t('no');
          return tag(t('yes'), 'info');
        },
      },
      { k: 'col_status', v: r => r.enabled ? tag(t('enabled'), 'ok') : tag(t('disabled'), 'off') },
      {
        k: 'totp', v: r => {
          const box = stack(totpTag(r.totp.state));
          if (r.is_admin && r.totp.state === 'off') box.appendChild(el('div', 'warn-note', t('totp_unbound')));
          if (r.totp.state === 'off' && r.totp.bind_by) box.appendChild(el('div', 'sub', fill('policy_due', { t: untilWhen(r.totp.bind_by) })));
          return box;
        },
      },
      { k: 'col_devices', v: r => r.devices, cls: 'num' },
      {
        k: 'col_login_list', v: r => {
          if (!r.logins.length) return '0';
          const ul = el('ul', 'list');
          r.logins.forEach(l => {
            const li = el('li', 'mono', l.id + ' · ' + t('kind_' + l.kind) + ' · ' + (l.device || '') + ' · ' + l.created);
            ul.appendChild(li);
          });
          return folded(t('n_items').replace('{n}', r.logins.length), ul);
        },
      },
      { k: 'col_channels', v: r => r.channels.map(channelText).join(', ') },
      {
        k: 'actions', v: r => {
          const pw = smallBtn(t('act_user_passwd'), () => actionDialog('user_passwd', 'act_user_passwd', r.name,
            [{ name: 'new_password', label: 'field_new_password', type: 'password' }].concat(mine(r.strict)), { name: r.name }));
          const status = r.enabled
            ? smallBtn(t('act_user_disable'), () => disableDialog(r))
            : smallBtn(t('act_user_enable'), () => actionDialog('user_enable', 'act_user_enable', r.name, mine(r.strict), { name: r.name }));
          if (r.name === ME) {
            return rowButtons([smallBtn(t('title_security'), () => { location.href = '/admin/security'; })]);
          }
          const del = smallBtn(t('act_user_delete'), () => actionDialog('user_delete', 'act_user_delete', r.name, mine(r.strict), { name: r.name }), true);
          return rowButtons([
            d.ask_code && ROLE !== 'backup' && ['off', 'needs', 'rebind'].includes(r.totp.state)
              ? smallBtn(t(r.totp.state === 'rebind' ? 'totp_begin_again' : 'totp_open_list'), () => totpStart({ name: r.name, strict: r.strict }, false)) : null,
            smallBtn(t(r.is_admin ? 'act_user_admin_off' : 'act_user_admin_on'), () => adminDialog(r, d.ask_code), r.is_admin),
            folded(t('more_actions'), rowButtons([pw, status, del])),
          ]);
        },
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
      { k: 'col_detail', v: r => r.item === 'web_entrance' ? inWords(r.detail) : r.detail, cls: 'mono' },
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
        ['cluster_reg_proof', cl.reg_proof + (cl.peer_reg_proof ? ' / ' + cl.peer_reg_proof : '')],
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
          const l = await poll('/admin/api/ddns/logs');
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
    const mine = need => need && d.totp.ask_code ? [codeField()] : [];
    p.appendChild(rowButtons([
      d.is_me ? smallBtn(t('act_own_passwd'), () => ownPassword(d.totp.ask_code))
        : smallBtn(t('act_user_passwd'), () => actionDialog('user_passwd', 'act_user_passwd', d.name,
          [{ name: 'new_password', label: 'field_new_password', type: 'password' }].concat(mine(d.totp.strict)), { name: d.name })),
      d.enabled
        ? smallBtn(t('act_user_disable'), () => disableDialog(d))
        : smallBtn(t('act_user_enable'), () => actionDialog('user_enable', 'act_user_enable', d.name, mine(d.totp.strict), { name: d.name })),
      d.logins.length ? smallBtn(t('act_revoke_user'), () => actionDialog('token_revoke', 'act_revoke_user', d.name, [], { user: d.name })) : null,
      d.name === ME ? null : smallBtn(t(d.is_admin ? 'act_user_admin_off' : 'act_user_admin_on'), () => adminDialog(d, d.totp.ask_code), d.is_admin),
      d.name === ME ? null : smallBtn(t('act_user_delete'), () => actionDialog('user_delete', 'act_user_delete', d.name, mine(d.totp.strict), { name: d.name },
        () => { location.href = '/admin/users'; }), true),
    ]));
    c.appendChild(p);
    c.appendChild(totpCard(d, d.totp.ask_code));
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
    if (d.web) webAcmeSection(c, d, ddnsOpts);
    if (d.running) setTimeout(() => location.reload(), 5000);
  }

  // "code detail" from the server: the code in words, the detail kept.
  function inWords(s) {
    const [code, ...rest] = String(s || '').split(' ');
    const k = 'err_' + code;
    return t(k) === k ? s : t(k) + (rest.length ? ' (' + rest.join(' ') + ')' : '');
  }

  // The browser entrance's own certificate (doc 63 §3.12), for QRD_WEB_HOST.
  function webAcmeSection(c, d, ddnsOpts) {
    const cfg = d.web.config, st = d.web.state;
    const time = s => s ? fmtTime(new Date(s * 1000).toISOString()) : '—';
    const sec = section('acme_web_title');
    sec.appendChild(el('p', 'sub', t(d.web.locked ? 'acme_web_locked' : 'acme_web_hint')));
    if (!d.web.locked) sec.appendChild(el('p', 'warn-note', t('acme_web_public')));
    sec.appendChild(kv([
      ['acme_state', cfg.enabled ? t('acme_web_on') : t('acme_off')],
      ['acme_directory', t('acme_dir_' + cfg.directory)],
      ['acme_names', (cfg.names || []).join(', ')],
      ['acme_dns', ((d.ddns || []).find(x => x.id === cfg.ddns_id) || {}).name],
      ['acme_last_run', d.running ? t('acme_running') : time(st.last_run)],
      ['acme_last_ok', time(st.last_ok)],
      ['acme_fails', st.fails ? String(st.fails) : ''],
      ['acme_last_error', inWords(st.last_error)],
      ['acme_test_ok', st.test_ok ? time(st.test_ok) : ''],
      ['acme_waiting', d.web.issued_waiting ? t('acme_waiting_yes') : ''],
    ]));
    if (!d.web.locked) {
      const bar = el('div', 'row-actions');
      bar.appendChild(smallBtn(t('act_acme_set'), () => {
        if (!ddnsOpts.length) { showError(t('acme_no_ddns')); return; }
        actionDialog('acme_set', 'act_acme_set', '', [
          { name: 'enabled', label: 'acme_field_enabled', type: 'checkbox', value: cfg.enabled },
          { name: 'directory', label: 'acme_directory', type: 'select', value: cfg.directory,
            options: [{ value: 'staging', text: t('acme_dir_staging') }, { value: 'production', text: t('acme_dir_production') }] },
          { name: 'names_text', label: 'acme_names', value: (cfg.names || []).join(', ') },
          { name: 'ddns_id', label: 'acme_dns', type: 'select', value: String(cfg.ddns_id || (ddnsOpts[0] || {}).value), options: ddnsOpts },
          { name: 'email', label: 'acme_email', value: cfg.email || '' },
        ], { cert: 'web' }, null);
      }));
      if (cfg.ddns_id && (cfg.names || []).length && !d.running) {
        bar.appendChild(smallBtn(t('act_acme_renew_now'), () => actionDialog('acme_renew_now', 'act_acme_renew_now', cfg.names.join(', '), [], { cert: 'web' }, null)));
      }
      if (d.web.pending && !d.running) {
        bar.appendChild(smallBtn(t('act_acme_discard'), () => actionDialog('cert_csr_discard', 'act_acme_discard', (cfg.names || []).join(', '), [], { cert: 'web' }, null), true));
      }
      sec.appendChild(bar);
    }
    c.appendChild(sec);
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
      if (x.type === 'choice') x.choices.forEach(v => opts.push([v, v]));
      else if (x.policy === 'strict_only') opts.push([x.strict, x.strict]);
      else opts.push(['Y', 'Y'], ['N', 'N']);
      opts.forEach(o => { const op = el('option', null, o[1]); op.value = o[0]; sel.appendChild(op); });
      sel.value = x.saved != null ? x.saved : '';
      sel.addEventListener('change', () => set(sel.value === '' ? null : sel.value));
      const w = el('span');
      w.appendChild(sel);
      if (x.policy === 'strict_only') w.appendChild(el('div', 'sub', t('cfg_strict_only')));
      if (shown !== x.current) w.appendChild(el('div', 'sub', t('cfg_now') + ' ' + x.current));
      if (x.name === 'QRD_REG_PROOF') regProofHints(w, x);
      return w;
    }
    // Doc 72 §6.2: what stands in the way of `change` (the server refuses it), and what to look at first.
    function regProofHints(w, x) {
      w.appendChild(el('div', 'sub', t('reg_proof_note')));
      if (x.current === 'change') return;
      api('/admin/api/rekey').then(r => {
        if (r.blocked) w.appendChild(el('div', 'warn-note', t('err_' + r.blocked)));
        w.appendChild(el('div', 'sub', t('reg_proof_would').replace('{n}', r.counts.would_refuse)));
        if (r.old_clients.length) {
          w.appendChild(el('div', 'sub', t('reg_proof_old').replace('{n}', r.old_clients.length) + ' ' +
            r.old_clients.slice(0, 20).map(o => o.name || o.id).join(', ')));
        }
      }).catch(() => {});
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
      { k: 'col_admin_user', v: r => stack(r.admin || t('server_self'), r.session ? '#' + r.session : '') },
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
    live: viewLive,
    audit: viewAudit,
    alarms: viewAlarms,
    users: viewUsers,
    user: viewUser,
    sessions: viewSessions,
    releases: viewReleases,
    updates: viewUpdates,
    relays: viewRelays,
    idsrv: viewIdsrv,
    limits: viewLimits,
    ddns: viewDdns,
    health: viewHealth,
    certs: viewCerts,
    backup: viewBackup,
    config: viewConfig,
    access: viewAccess,
    oplog: viewOplog,
    security: viewSecurity,
  };

  // Sidebar counts and dots (doc 34 §3.1), refreshed every minute.
  async function loadBadges() {
    let b;
    try { b = await poll('/admin/api/badges'); } catch (e) { return; }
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
    phoneMenu();
    try {
      const me = await api('/admin/api/me');
      ME = me.name;
      ROLE = me.role;
      document.getElementById('who').textContent = me.name;
      CSRF = me.csrf || '';
      setWindows(me.windows);
      if (me.role === 'backup') {
        // S6b: say so on every page; primary-only writes answer backup_readonly.
        const r = document.getElementById('role');
        r.textContent = t('backup_badge');
        r.hidden = false;
      }
      if (me.bind_by) {
        const b = el('p', 'warn-note', fill('policy_banner', { t: untilWhen(me.bind_by) }));
        b.setAttribute('role', 'status');
        toolbar().before(b);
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
    else if (page === 'setup') initSetup();
    else initShell();
  }

  start();
})();
