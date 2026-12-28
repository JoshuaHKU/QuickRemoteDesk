// Signing in, setting up the authenticator, the list of devices.
import init, { qr } from './qrd_web.js';
import { Remote } from './remote.js';
import { otherLanguage, paint, t, tc } from './words.js';

const $ = id => document.getElementById(id);
const VIEWS = ['start', 'login', 'bind', 'own', 'devices', 'remote'];
const POLL_MS = 15000;
let me = null, remote = null, devices = [], view = '';

/** Calls the server. Throws an Error whose message is the code. */
async function api(path, body) {
  let r, j;
  try {
    r = await fetch('/web/api/' + path, body === undefined ? {} : {
      method: 'POST', body: JSON.stringify(body),
      headers: { 'content-type': 'application/json', ...(me && { 'x-qrd-csrf': me.csrf }) },
    });
    j = await r.json();
  } catch { throw new Error('network'); }
  if (!r.ok) throw new Error(j.error || 'other');
  return j;
}

const words = e => tc('e_', e.message, 'e_other');

function show(v) {
  view = v;
  for (const x of VIEWS) $(x).hidden = x !== v;
  $('top').hidden = v === 'remote';
  $('who').textContent = me ? me.name : '';
  $('logout').hidden = !me;
  $('to-own').hidden = !(me && me.own && v === 'devices');
}

// ---------------------------------------------------------------- sign-in

/** What is asked for besides the password: `code`, `recovery` or `temp`, as the server calls it. */
let kind = 'code';

function second(on, what = 'code') {
  kind = what;
  $('second').hidden = !on;
  const six = kind === 'code', other = kind === 'recovery';
  $('code-label').textContent = six ? t('code') : t(other ? 'recovery_code' : 'temp_code');
  $('use-recovery').textContent = t(six ? 'use_recovery' : 'use_code');
  $('use-temp').hidden = kind === 'temp';
  $('code').inputMode = six ? 'numeric' : 'text';
  $('code').value = '';
}

/** The phone of the account that is signed in is being replaced: the bind code is its own. */
let replacing = false;

function leaveTo(key) {
  $('to-login').dataset.t = key;
  $('to-login').textContent = t(key);
}

/** Nothing of a setup that was not finished stays in the page. */
function clearBind() {
  $('bind-form').reset();
  $('bind-form').hidden = false;
  $('secret-box').hidden = $('recovery-box').hidden = true;
  $('secret').textContent = $('recovery').textContent = $('bind-error').textContent = '';
  $('bind-who').hidden = replacing = false;
  leaveTo('back_to_login');
  $('bind-own').hidden = true;
  $('qr').width = $('qr').height = 1;
}

/** Only when there is no sign-in: a page that looks signed out must be signed out. */
function toLogin(error = '') {
  me = null;
  clearBind();
  devices = [];
  explain(null);
  second(false);
  $('pass').value = '';
  $('login-error').textContent = error;
  show('login');
  ($('user').value ? $('pass') : $('user')).focus();
}

/** One submission at a time: the buttons rest while the server answers. */
function onSubmit(form, error, go) {
  const button = form.querySelector('.main');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    error.textContent = '';
    try { await go(); } catch (x) { error.textContent = words(x); }
    button.disabled = false;
  });
}

onSubmit($('login-form'), $('login-error'), async () => {
  const body = { username: $('user').value, password: $('pass').value };
  if (!$('second').hidden) body[kind] = $('code').value;
  try {
    await api('login', body);
  } catch (e) {
    if (e.message !== 'totp_required') { $('code').value = ''; throw e; }
    second(true);
    $('code').focus();
    return;
  }
  $('pass').value = '';
  second(false);
  await enter();
});

$('use-recovery').onclick = () => { second(true, kind === 'code' ? 'recovery' : 'code'); $('code').focus(); };
$('use-temp').onclick = () => { second(true, 'temp'); $('code').focus(); };

// ---------------------------------------------------------------- authenticator

function toBind() {
  clearBind();
  $('bind-user').value = $('user').value;
  show('bind');
}

function drawQr(uri) {
  const q = qr(uri), c = $('qr'), g = c.getContext('2d'), n = q[0], px = 4, edge = 4;
  c.width = c.height = (n + 2 * edge) * px;
  g.fillStyle = '#fff';
  g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#000';
  for (let i = 0; i < n * n; i++) if (q[i + 1]) g.fillRect((i % n + edge) * px, ((i / n | 0) + edge) * px, px, px);
}

/**
 * What confirming answers when it was done before. The browser sends a request again by itself when
 * the connection ends without an answer, and the page only sees what the second one got.
 */
const DONE_BEFORE = ['network', 'wrong_bind_code', 'totp_already_enabled', 'totp_not_started'];

onSubmit($('bind-form'), $('bind-error'), async () => {
  const body = { username: $('bind-user').value, password: $('bind-pass').value, bind_code: $('bind-code').value.trim() };
  if ($('secret-box').hidden) {
    const r = await api('totp/bind', body);
    drawQr(r.uri);
    $('secret').textContent = r.secret;
    $('secret-box').hidden = false;
    $('bind-totp').focus();
    return;
  }
  const r = await api('totp/confirm', { ...body, code: $('bind-totp').value.trim() }).catch(e => {
    if (replacing && e.message === 'totp_start_over') {
      toOwn();
      $('own-error').textContent = words(new Error('own_again'));
      return null;
    }
    // A new secret is needed: back to the first step, where the fields keep what was typed.
    if (e.message === 'totp_start_over') {
      $('secret-box').hidden = true;
      $('secret').textContent = $('bind-totp').value = '';
    }
    if (DONE_BEFORE.includes(e.message)) throw new Error(replacing ? 'own_maybe' : 'bind_maybe');
    throw e;
  });
  if (!r) return;
  $('user').value = body.username;
  // Every sign-in of the account ended with it, this one too.
  me = null;
  show('bind');
  clearBind();
  $('bind-form').hidden = true;
  $('recovery').textContent = r.recovery.join('\n');
  $('recovery-box').hidden = false;
});

// ---------------------------------------------------------------- one's own phone and recovery codes

let ownRecovery = false;

function ownKind(other) {
  ownRecovery = other;
  $('own-label').textContent = t(ownRecovery ? 'recovery_code' : 'code');
  $('own-other').textContent = t(ownRecovery ? 'own_use_code' : 'own_use_recovery');
  $('own-code').inputMode = ownRecovery ? 'text' : 'numeric';
}

function toOwn() {
  $('own-form').reset();
  $('own-form').hidden = false;
  $('own-done').hidden = true;
  $('own-codes').textContent = $('own-error').textContent = '';
  ownKind(false);
  show('own');
  $('own-pass').focus();
}

onSubmit($('own-form'), $('own-error'), async () => {
  const what = document.querySelector('[name=own-what]:checked').value, pass = $('own-pass').value;
  let r;
  try {
    r = await api('own/' + what, { password: pass, [ownRecovery ? 'recovery' : 'code']: $('own-code').value });
  } catch (e) {
    $('own-code').value = '';
    if (e.message === 'not_signed_in') return toLogin(words(e));
    // The old ones may be void although nothing arrived.
    if (e.message === 'network' && what === 'recovery') throw new Error('own_codes_maybe');
    throw e;
  }
  if (what === 'recovery') {
    $('own-form').reset();
    $('own-form').hidden = true;
    $('own-codes').textContent = r.recovery.join('\n');
    $('own-done').hidden = false;
    return;
  }
  clearBind();
  replacing = true;
  $('bind-user').value = me.name;
  $('bind-pass').value = pass;
  $('bind-code').value = r.bind_code;
  $('own-form').reset();
  $('bind-who').hidden = true;
  $('bind-own').hidden = false;
  leaveTo('own_back');
  drawQr(r.uri);
  $('secret').textContent = r.secret;
  $('secret-box').hidden = false;
  show('bind');
  $('bind-totp').focus();
});

$('to-own').onclick = toOwn;
$('own-other').onclick = () => { ownKind(!ownRecovery); $('own-code').value = ''; $('own-code').focus(); };
$('own-back').onclick = () => { toOwn(); show('devices'); load(); };

$('to-bind').onclick = toBind;
// Leaving a replacement half done changes nothing: the sign-in is still there.
$('to-login').onclick = () => { if (replacing) { clearBind(); show('devices'); load(); } else toLogin(); };

// ---------------------------------------------------------------- devices

/** To the list if there is a sign-in, to the login if there is none, else a way to try again. */
async function enter() {
  try {
    me = await api('me'); // also brings the server's key
  } catch (e) {
    if (e.message === 'not_signed_in') return toLogin();
    $('start-text').textContent = words(e);
    return show('start');
  }
  show('devices');
  await load();
}

/** The device whose "not now" was asked about: its reason stays in the list until the list changes it. */
let asked = null;

/** What the list was left with to say; stays until somebody does something. */
let said = '';

/** `auto`: not asked for by anybody, so the server does not take it for a sign of life. */
async function load(auto = false, note = '') {
  if (note || !auto) said = note;
  try {
    devices = (await api(auto ? 'devices?auto=1' : 'devices')).devices;
    $('devices-error').textContent = said || (devices.length ? '' : t('no_devices'));
  } catch (e) {
    if (e.message === 'not_signed_in') return toLogin(words(e));
    $('devices-error').textContent = words(e);
  }
  list();
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

/** Why a device cannot be connected to, as the key of its short words; '' if it can be tried. */
function closed(d) {
  if (!d.online) return 'offline';
  // Not known yet: connecting waits until it is.
  return { off: 'dev_off', old: 'dev_old' }[d.browser] || '';
}

function list() {
  // Those that can be reached first; the server's order otherwise.
  const rank = d => (d.online ? 0 : 2) + ['on', 'unknown', 'off', 'old'].indexOf(d.browser) / 4;
  // The buttons are made anew; whoever had one by the keyboard keeps it.
  const held = $('list').contains(document.activeElement) && document.activeElement.dataset.id;
  const one = devices.find(d => d.id === asked), still = one && closed(one);
  if (!still) explain(null);
  else {
    // The reason may be another one by now. Said again only then.
    const how = t(still + '_how');
    if ($('devices-said').textContent !== how) $('devices-said').textContent = how;
  }
  $('list').replaceChildren(...[...devices].sort((a, b) => rank(a) - rank(b)).map(d => {
    const li = el('li'), box = el('div', '', 'grow'), b = el('button', t('connect'), 'main');
    const no = closed(d), why = no || (d.browser === 'on' ? 'online' : 'dev_unknown');
    const line = el('span', [d.platform, t(why)].filter(Boolean).join(' · '), why === 'online' ? 'on' : 'muted');
    line.id = 'why-' + d.id;
    box.append(el('b', d.name || d.id), line);
    if (no && d.id === asked) box.append(el('p', t(no + '_how'), 'how'));
    b.type = 'button';
    b.dataset.id = d.id;
    // Not `disabled`: it can still be asked why, and a screen reader says that it is unavailable.
    // As an attribute: the grey goes by it, and older browsers do not make one from the property.
    b.setAttribute('aria-disabled', String(!!no));
    b.setAttribute('aria-describedby', line.id);
    b.onclick = () => (no ? explain(d.id) : open(d));
    li.append(box, b);
    return li;
  }));
  if (held) $('list').querySelector(`[data-id="${CSS.escape(held)}"]`)?.focus({ preventScroll: true });
}

/** Says below the device what to do about it, and aloud. */
function explain(id) {
  asked = id;
  $('devices-said').textContent = '';
  if (id) list();
}

function open(d) {
  if (remote) return;
  $('devices-note').textContent = '';
  explain(null);
  show('remote');
  remote = new Remote({
    device: d, api, serverPk: me.server_pk, mayFiles: me.files === true,
    done(expired, note) {
      remote = null;
      $('devices-note').textContent = note;
      show('devices');
      // "Expired" may be the permit or the device alone. The answer to this decides.
      load(expired, expired ? t('c_ended') : '');
    },
  });
}

$('refresh').onclick = () => { $('devices-note').textContent = ''; load(); };
$('start-again').onclick = start;
$('logout').onclick = async () => {
  try { await api('logout', {}); } catch (e) {
    // Never look signed out while the server still thinks otherwise.
    if (e.message !== 'not_signed_in') { $('devices-error').textContent = words(e); return; }
  }
  toLogin();
};
$('lang').onclick = () => {
  otherLanguage();
  $('lang').textContent = t('other_lang');
  const kept = $('code').value;
  second(!$('second').hidden, kind);
  $('code').value = kept;
  ownKind(ownRecovery);
  explain(null);
  list();
};
setInterval(() => { if (view === 'devices' && !document.hidden) load(true); }, POLL_MS);

// ---------------------------------------------------------------- start

let ready = false;

async function start() {
  $('start-again').disabled = true;
  try {
    if (!ready) await init();
    ready = true;
    await enter();
  } catch (e) {
    $('start-text').textContent = e instanceof WebAssembly.CompileError ? t('c_broken') : t('e_network');
    show('start');
  }
  $('start-again').disabled = false;
}

paint();
$('lang').textContent = t('other_lang');
await start();
