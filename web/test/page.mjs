// The page in a real browser, through the real server and relay, against simulated devices
// (doc 63 §3.13).
//   node web/test/page.mjs <samples> [--show] [--keep] [--shots <directory>] [--minutes N]
// `--minutes`: afterwards one session for so long, watching the memory.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { HOST, PASS, Rig, STAND_IN, sleep, totp, until } from './rig.mjs';

const args = process.argv.slice(2), has = f => args.includes(f), minutes = has('--minutes') ? +args[args.indexOf('--minutes') + 1] : 0;
const shots = has('--shots') && args[args.indexOf('--shots') + 1];
const rig = new Rig();
let page, passed = 0;

async function step(name, f) {
  const t = Date.now();
  await f();
  passed++;
  console.log(`ok  ${name} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
}

/** A picture of the page in both colour schemes, to look at. */
async function shot(name) {
  if (!shots) return;
  for (const value of ['light', 'dark']) {
    await page.call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] });
    writeFileSync(`${shots}/${name}-${value}.png`, Buffer.from((await page.call('Page.captureScreenshot')).data, 'base64'));
  }
  await page.call('Emulation.setEmulatedMedia', { features: [] });
}

const near = (a, b, d = 40) => a.every((x, i) => Math.abs(x - b[i]) <= d);
const picture = async (what, rgb, ms = 10000) => {
  let c;
  await until('the picture: ' + what, async () => near(c = await page.colour(0.05, 0.05), rgb), ms).catch(e => { throw new Error(`${e.message}, it is ${c}`); });
};
const RED = [254, 0, 0], BLUE = [0, 0, 254];
const connected = ms => page.until('connected', `document.getElementById('cover').hidden && !document.getElementById('remote').hidden && document.getElementById('screen').width > 1`, ms);
const open = id => page.ev(`document.querySelector('#list button[data-id="${id}"]').click()`);
const back = async () => { await page.ev(`document.getElementById('cover-back').click()`); await page.shown('devices'); };

/** Two-step verification for an account, without the page; the page's own way is tested once. */
async function enrol(name, bind_code) {
  const post = (path, body) => page.ev(`fetch('/web/api/${path}', { method: 'POST', headers: { 'content-type': 'application/json' }, body: ${JSON.stringify(JSON.stringify(body))} }).then(r => r.json())`);
  const who = { username: name, password: PASS, bind_code };
  const { secret } = await post('totp/bind', who);
  const r = await post('totp/confirm', { ...who, code: totp(secret) });
  assert.equal(r.recovery?.length > 0, true, JSON.stringify(r));
  return r.recovery;
}

async function signIn(name, recovery) {
  await page.shown('login');
  await page.fill({ user: name, pass: PASS }, 'login-form');
  await page.shown('second');
  await page.ev(`document.getElementById('use-recovery').click()`);
  await page.fill({ code: recovery.shift() }, 'login-form');
  await page.shown('devices');
}

async function run() {
  const A = '100000001', B = '100000002', A2 = '100000003';
  const kinds = { 200000001: 'refuse', 200000002: 'no_v2', 200000003: 'wrong_key', 200000004: 'bad_relay', 200000005: 'no_login', 200000006: 'old', 200000007: 'off', 200000008: 'offline', 200000009: 'silent' };
  const refusing = { 300000001: 'web_off', 300000002: 'web_id_list', 300000003: 'web_refused', 300000004: 'web_kind', 300000005: 'open' };
  const D = '400000001', hostile = { [D]: 'open', 400000002: 'huge' };
  await rig.start({ ...refusing, ...hostile, [A]: 'open', [B]: 'password', [A2]: 'accept', ...kinds }, args[0]);
  const codeA = rig.account('测试用户', [A, B, A2]), codeB = rig.account('errors', Object.keys(kinds)), codeC = rig.account('refusals', Object.keys(refusing)), codeD = rig.account('hostile', Object.keys(hostile));
  await rig.browser(has('--show'));
  page = await rig.page();
  await page.call('Page.addScriptToEvaluateOnNewDocument', { source: STAND_IN });

  let secret;
  await step('setting up the authenticator in the page', async () => {
    await page.go(rig.origin + '/web');
    await page.shown('login');
    assert.equal(await page.ev('location.pathname'), '/web/');
    if (await page.ev('document.documentElement.lang') === 'en') await page.ev(`document.getElementById('lang').click()`);
    await page.ev(`document.getElementById('to-bind').click()`);
    const who = { 'bind-user': '测试用户', 'bind-pass': PASS };
    await page.fill({ ...who, 'bind-code': 'wrong-code' }, 'bind-form');
    await page.says('bind-error', '绑定码不对');
    await page.fill({ ...who, 'bind-code': codeA }, 'bind-form');
    await page.shown('secret-box');
    // Leaving in the middle leaves nothing behind; the same code begins again.
    const left = () => page.ev(`[...document.querySelectorAll('#bind input')].map(i => i.value).join('') + document.getElementById('secret').textContent + document.getElementById('qr').width`);
    assert.ok((await left()).includes(PASS));
    await page.ev(`document.getElementById('to-login').click()`);
    assert.equal(await left(), '1');
    await page.ev(`document.getElementById('to-bind').click()`);
    await page.fill({ ...who, 'bind-code': codeA }, 'bind-form');
    await page.shown('secret-box');
    await shot('bind');
    secret = await page.text('secret');
    assert.ok(await page.ev(`document.getElementById('qr').width`) > 100);
    await page.fill({ 'bind-totp': totp(secret) }, 'bind-form');
    await page.shown('recovery-box');
    assert.equal(await page.ev(`document.getElementById('qr').width`), 1);
    assert.ok((await page.text('recovery')).split('\n').length >= 5);
    assert.equal(await page.text('secret'), '');
    await page.ev(`document.getElementById('to-login').click()`);
    assert.equal(await page.text('recovery'), '');
  });

  await step('without an authenticator, one reported lost, and an answer that got lost', async () => {
    const name = 'binding', code = rig.account(name, []);
    const says = async (id, words, picture) => {
      await page.says(id, words);
      if (!shots) return;
      await shot(picture);
      await page.size(390, 844);
      await shot(picture + '-phone');
      await page.call('Emulation.clearDeviceMetricsOverride');
    };
    await page.fill({ user: name, pass: PASS }, 'login-form');
    await says('login-error', '现在没有绑定验证器', 'not-bound');
    const answer = (status, error) => page.ev(`window.real = fetch; window.fetch = () => Promise.resolve(new Response('{"error":"${error}"}', { status: ${status} }))`);
    for (const [error, words] of [['totp_rebind', '旧手机已报失'], ['totp_bind_here', '在这台服务器上要重新绑定'], ['totp_unreadable', '用恢复码登录'], ['totp_must_bind', '要先开启两步验证']]) {
      await answer(403, error);
      await page.fill({ pass: PASS }, 'login-form');
      await says('login-error', words, error);
      await page.ev(`window.fetch = real`);
    }

    await page.ev(`document.getElementById('to-bind').click()`);
    if (shots) await says('bind', '绑定链接', 'bind-help');
    await page.fill({ 'bind-user': name, 'bind-pass': PASS, 'bind-code': code }, 'bind-form');
    await page.shown('secret-box');
    const key = await page.text('secret');
    await page.fill({ 'bind-totp': '000000' }, 'bind-form');
    await page.says('bind-error', '验证码不对');
    // It arrives and is carried out, but the answer does not come back.
    await page.ev(`window.real = fetch; window.fetch = async (...a) => { await real(...a); throw new TypeError('gone'); }`);
    await page.fill({ 'bind-totp': totp(key) }, 'bind-form');
    await says('bind-error', '可能已经开启', 'bind-maybe');
    await page.ev(`window.fetch = real`);
    // Pressed again, or sent again by the browser: carried out before, and it says the same.
    await page.fill({}, 'bind-form');
    await page.until('an answer', `!document.querySelector('#bind-form .main').disabled`);
    await page.says('bind-error', '可能已经开启');
    await page.ev(`document.getElementById('to-login').click()`);
    await page.fill({ user: name, pass: PASS }, 'login-form');
    await page.shown('second');
    await page.fill({ code: totp(key, 1) }, 'login-form');
    await page.shown('devices');
    // Turned off by an administrator: signed out, and told so.
    rig.utils('user', 'totp', 'reset', name);
    await page.ev(`document.getElementById('refresh').click()`);
    await page.shown('login');
    await page.fill({ user: name, pass: PASS }, 'login-form');
    await page.says('login-error', '已被管理员关闭');
  });

  await step('signing in: wrong password, wrong code, right code', async () => {
    await page.fill({ user: '测试用户', pass: 'nope' }, 'login-form');
    await page.says('login-error', '账号或密码不对');
    await page.ev(`window.real = fetch; window.fetch = () => Promise.resolve(new Response('{"error":"not_allowed"}', { status: 403 }))`);
    await page.fill({ pass: 'nope' }, 'login-form');
    await page.says('login-error', '服务器不允许这次连接');
    await page.ev(`window.fetch = real`);
    await page.fill({ pass: PASS }, 'login-form');
    await page.shown('second');
    await page.fill({ code: '000000' }, 'login-form');
    await page.says('login-error', '验证码不对');
    await shot('login');
    // Each code works once, and the last one was used for the setup.
    await page.fill({ code: totp(secret, 1) }, 'login-form');
    await page.shown('devices');
    assert.equal(await page.ev(`document.getElementById('pass').value`), '');
    await page.says('who', '测试用户');
    await page.says('list', '在线');
  });

  let spot;
  await step('connecting, picture and cursor', async () => {
    await page.until('the button', `document.querySelector('#list button[data-id="${A}"]')?.ariaDisabled === 'false'`);
    await open(A);
    const l = await rig.next(A, { ev: 'login' });
    assert.ok(l.sig, 'the page’s signature holds');
    assert.equal(l.caps, 2);
    await connected();
    await picture('red', RED);
    assert.match(await page.ev(`document.getElementById('screen').style.cursor`), /^url\("data:image\/png/);
    spot = await page.spot('#screen');
    assert.ok(Math.abs(spot.w / spot.h - 16 / 9) < 0.01);
    // It moves, and every frame is answered.
    rig.tell(A, 'stats');
    const s1 = await rig.next(A, { ev: 'stats' });
    await sleep(1000);
    rig.tell(A, 'stats');
    const s2 = await rig.next(A, { ev: 'stats' });
    assert.ok(s2.acks - s1.acks > 20, `${s2.acks - s1.acks} frames in a second`);
    await page.says('r-rtt', 'ms', 5000);
    await shot('remote');
  });

  await step('less motion asked for: the round button fades at once', async () => {
    // How far it has faded right after it began to.
    const fading = () => page.ev(`(() => { const b = document.getElementById('ball'), was = b.hidden; b.hidden = false; b.classList.remove('idle');
      getComputedStyle(b).opacity; b.classList.add('idle'); const o = +getComputedStyle(b).opacity; b.classList.remove('idle'); b.hidden = was; return o; })()`);
    assert.ok(await fading() > 0.9, 'slowly without that setting');
    await page.call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    assert.equal(await fading(), 0.45);
    await page.call('Emulation.setEmulatedMedia', { features: [] });
  });

  await step('mouse', async () => {
    await page.click(spot.x + spot.w / 2, spot.y + spot.h / 2);
    const m = await rig.next(A, { ev: 'mouse', mask: 0 });
    assert.ok(Math.abs(m.x - 960) <= 2 && Math.abs(m.y - 540) <= 2, JSON.stringify(m));
    await rig.next(A, { ev: 'mouse', mask: 1 << 3 | 1 });
    await rig.next(A, { ev: 'mouse', mask: 1 << 3 | 2 });
    await page.click(spot.x + 1, spot.y + 1, 'right');
    await rig.next(A, { ev: 'mouse', mask: 2 << 3 | 1 });
    await rig.next(A, { ev: 'mouse', mask: 2 << 3 | 2 });
    await page.mouse('mouseWheel', spot.x + 50, spot.y + 50, { deltaX: 0, deltaY: 120 });
    const w = await rig.next(A, { ev: 'mouse', mask: 3 });
    assert.ok(w.y < 0 && w.x === 0);
    // Dragged out of the picture: stays at the edge, and the button comes up.
    await page.mouse('mousePressed', spot.x + 9, spot.y + 9, { button: 'left', buttons: 1, clickCount: 1 });
    await page.mouse('mouseMoved', 0, 1, { buttons: 1 });
    await page.mouse('mouseReleased', 0, 1, { button: 'left', buttons: 0, clickCount: 1 });
    await rig.next(A, { ev: 'mouse', mask: 0, x: 0, y: 0 });
    await rig.next(A, { ev: 'mouse', mask: 1 << 3 | 2 });
  });

  await step('keys, held keys, input method, special keys', async () => {
    await page.key('keyDown', 'ShiftLeft', 'Shift', 8, 16);
    await page.key('keyDown', 'KeyA', 'A', 8);
    await rig.next(A, { ev: 'key', key: 0x2a, down: true });
    await rig.next(A, { ev: 'key', key: 0x1e, down: true });
    await rig.next(A, { ev: 'held', keys: 2 });
    // The window loses the focus: everything comes up.
    await page.ev(`dispatchEvent(new Event('blur'))`);
    await rig.next(A, { ev: 'key', key: 0x1e, down: false });
    await rig.next(A, { ev: 'key', key: 0x2a, down: false });
    await rig.next(A, { ev: 'held', keys: 0 });
    await page.key('keyUp', 'KeyA', 'a');
    await page.key('keyUp', 'ShiftLeft', 'Shift', 0, 16);
    await page.call('Input.imeSetComposition', { text: 'ni', selectionStart: 2, selectionEnd: 2 });
    await page.call('Input.insertText', { text: '你好' });
    await rig.next(A, { ev: 'key', key: { text: '你好' } });
    assert.equal(await page.ev(`document.getElementById('keys').value`), '');
    const special = v => page.ev(`(() => { const s = document.getElementById('r-special'); s.value = '${v}'; s.dispatchEvent(new Event('change')); })()`);
    await special('ctrl_alt_del');
    await rig.next(A, { ev: 'key', key: 'CtrlAltDel' });
    await special('lock_screen');
    await rig.next(A, { ev: 'key', key: 'LockScreen' });
    await special('switch_window');
    await rig.next(A, { ev: 'key', key: 0x0f, down: true });
  });

  await step('clipboard both ways', async () => {
    await page.ev(`pasteKey('本机文字 text')`);
    await rig.next(A, { ev: 'clipboard', text: '本机文字 text' });
    await rig.next(A, { ev: 'key', key: 0x2f, down: true });
    await rig.next(A, { ev: 'key', key: 0x2f, down: false });
    await page.ev(`pasteKey('长文字，'.repeat(80000))`);
    assert.equal((await rig.next(A, { ev: 'clipboard' })).len, 960000);
    await page.ev(`pasteKey(Array.from(crypto.getRandomValues(new Uint8Array(60000)), x => x.toString(16) + '\u4e00').join('').repeat(3))`);
    await page.ev(`pasteKey(Array.from({ length: 6 }, () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(50000))))).join(''))`);
    await page.says('toast', '文字太长');
    rig.tell(A, 'clipboard', '远端文字');
    await page.until('the text', `clip.texts.at(-1) === '远端文字'`);
    await page.says('toast', '已放进这台电脑的剪贴板');
    // The same again: the text goes again, because the device may hold something else by now.
    await page.ev(`pasteKey('again')`);
    await rig.next(A, { ev: 'clipboard', text: 'again' });
    await page.ev(`pasteKey('again')`);
    await rig.next(A, { ev: 'clipboard', text: 'again' });
    await rig.next(A, { ev: 'key', key: 0x2f, down: false });
    // Switched off: nothing in or out, but the key still goes.
    const clip = on => page.ev(`(() => { const c = document.getElementById('r-clip'); if (c.checked === ${on}) throw 1; c.click(); })()`);
    await clip(false);
    await rig.next(A, { ev: 'option', no_clipboard: 2 });
    rig.tell(A, 'clipboard', 'not wanted');
    await page.ev(`pasteKey('secret')`);
    await rig.next(A, { ev: 'key', key: 0x2f, down: false });
    assert.ok(!rig.events.some(e => e.ev === 'clipboard'));
    assert.equal(await page.ev(`clip.texts.at(-1)`), '远端文字');
    await clip(true);
    await rig.next(A, { ev: 'option', no_clipboard: 1 });
    assert.ok(await page.ev(`document.getElementById('r-copy').hidden`));
    // Without the permission there is a button.
    await page.ev(`clip.fail = true`);
    rig.tell(A, 'bigclip');
    await page.shown('r-copy');
    await page.ev(`clip.fail = false`);
    await page.ev(`document.getElementById('r-copy').click()`, true);
    await page.until('the long text', `clip.texts.at(-1).length === 360000`);
  });

  await step('switching the display', async () => {
    await page.ev(`(() => { const s = document.getElementById('r-display'); s.value = '1'; s.dispatchEvent(new Event('change')); })()`);
    await rig.next(A, { ev: 'switch', display: 1 });
    await rig.next(A, { ev: 'capture', set: [1] });
    await picture('blue', BLUE);
    assert.equal(await page.ev(`document.getElementById('screen').width`), 1280);
    const r = await page.spot('#screen');
    rig.events.length = 0;
    await page.click(r.x + r.w / 2, r.y + r.h / 2);
    const m = await rig.next(A, { ev: 'mouse', mask: 0 });
    assert.ok(Math.abs(m.x - 1920 - 640) <= 2, JSON.stringify(m));
  });

  await step('hidden, shown, resized, quality, view only, a note', async () => {
    const hide = on => page.ev(`Object.defineProperty(document, 'hidden', { value: ${on}, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    await hide(true);
    await rig.next(A, { ev: 'capture', set: [] });
    await sleep(1500);
    await hide(false);
    await rig.next(A, { ev: 'capture', set: [1] });
    await rig.next(A, { ev: 'refresh', display: 1 });
    await picture('blue again', BLUE);
    await page.call('Emulation.setDeviceMetricsOverride', { width: 1000, height: 700, deviceScaleFactor: 2, mobile: false });
    await until('the new size', () => rig.events.findLast(e => e.ev === 'option' && e.view >> 16 === 2000));
    await page.call('Emulation.clearDeviceMetricsOverride');
    await page.ev(`document.querySelector('[name=quality][value=best]').click()`);
    await rig.next(A, { ev: 'option', quality: 4 });
    rig.tell(A, 'input', 'off');
    await page.shown('r-denied');
    rig.tell(A, 'input', 'on');
    await page.until('input again', `document.getElementById('r-denied').hidden`);
    rig.tell(A, 'say', '<img src=x onerror=alert(1)>');
    await page.says('toast', '对方电脑说：Note');
    await page.says('toast', '<img src=x onerror=alert(1)>');
  });

  await step('windows out of reach: said while they are there', async () => {
    const hidden = `document.getElementById('r-blocked').hidden`;
    assert.ok(await page.ev(hidden));
    rig.tell(A, 'uac', 'on');
    await page.says('r-blocked', '管理员确认窗口（UAC）');
    await shot('uac');
    rig.tell(A, 'uac', 'off');
    await page.until('nothing said', hidden);
    rig.tell(A, 'elevated', 'on');
    await page.says('r-blocked', '以管理员身份运行');
    rig.tell(A, 'helped', 'on');
    await page.until('nothing said', hidden);
    rig.tell(A, 'elevated', 'off');
    rig.tell(A, 'helped', 'off');
    // Left on until the connection is lost below: the next one begins without.
    rig.tell(A, 'uac', 'on');
    await page.shown('r-blocked');
  });

  await step('a broken stream recovers', async () => {
    rig.events.length = 0;
    rig.tell(A, 'junk');
    await rig.next(A, { ev: 'refresh', display: 1 }, 8000);
    await picture('blue after an error', BLUE);
  });

  await step('a display is unplugged', async () => {
    rig.tell(A, 'displays', '1');
    await rig.next(A, { ev: 'capture', set: [0] });
    await picture('red', RED);
    assert.ok(await page.ev(`document.getElementById('r-display').hidden`));
    rig.tell(A, 'displays', '2');
    await page.shown('r-display');
  });

  await step('every codec', async () => {
    const done = [];
    for (const [codec, probe] of [['h264', 'avc1.640033'], ['h265', 'hev1.1.6.L153.B0'], ['av1', 'av01.0.08M.08'], ['vp8', 'vp8'], ['vp9', 'vp09.00.40.08']]) {
      if (!(await page.ev(`VideoDecoder.isConfigSupported({ codec: '${probe}' }).then(r => r.supported)`))) { console.log(`    ${codec}: not in this browser`); continue; }
      await page.ev(`(() => { const c = document.getElementById('screen'); c.getContext('2d').fillRect(0, 0, c.width, c.height); })()`);
      rig.tell(A, 'codec', codec);
      await picture(codec, RED).catch(e => { throw new Error(`${codec}: ${e.message}`); });
      rig.tell(A, 'stats');
      const s1 = await rig.next(A, { ev: 'stats' });
      await sleep(700);
      rig.tell(A, 'stats');
      const n = (await rig.next(A, { ev: 'stats' })).acks - s1.acks;
      assert.ok(n > 12, `${codec}: ${n} frames`);
      done.push(codec);
    }
    console.log('    ' + done.join(', '));
  });

  await step('lost connection: comes back by itself, same display', async () => {
    await page.ev(`(() => { const s = document.getElementById('r-display'); s.value = '1'; s.dispatchEvent(new Event('change')); })()`);
    await picture('blue', BLUE);
    rig.events.length = 0;
    rig.tell(A, 'cut');
    await page.says('cover-more', '秒后重试', 5000);
    assert.ok(await page.ev(`document.getElementById('r-blocked').hidden`));
    await shot('retry');
    await rig.next(A, { ev: 'login', sig: true });
    await rig.next(A, { ev: 'switch', display: 1 });
    await picture('blue', BLUE);
    rig.tell(A, 'switch_user');
    await rig.next(A, { ev: 'login', sig: true });
    await connected();
  });

  const quiet = `document.getElementById('r-notice').hidden`;
  const noLogin = () => assert.ok(!rig.events.some(e => e.id === A && e.ev === 'login'), 'connected anew');
  /** Lets nothing through between the browser and the server for `ms`, and does `f` meanwhile. */
  const pause = async (ms, f) => {
    const t = Date.now();
    rig.events.length = 0;
    rig.link.paused = true;
    try { await f(); await sleep(Math.max(0, t + ms - Date.now())); } finally { rig.link.paused = false; }
  };

  await step('nothing arrives for 10 s: said, on a phone as well, and nothing else changes', async () => {
    await page.ev(`window.aloud = []; new MutationObserver(() => aloud.push(document.getElementById('r-notice-said').textContent)).observe(document.getElementById('r-notice-said'), { childList: true })`);
    await page.call('Emulation.setDeviceMetricsOverride', { width: 360, height: 740, deviceScaleFactor: 3, mobile: true });
    await sleep(1000);
    await pause(10000, async () => {
      await sleep(6000);
      assert.ok(await page.ev(quiet), 'too early');
      await page.says('r-notice-text', '秒没有收到数据，网络可能较慢', 2500);
      const look = async () => {
        const [n, b, text, wide] = [await page.spot('#r-notice'), await page.spot('#r-now'), await page.spot('#r-notice-text'), await page.ev(`document.documentElement.scrollWidth`)];
        assert.ok(n.x >= 0 && n.w <= 360 * 0.92 + 1 && wide <= 360, JSON.stringify({ n, wide }));
        assert.ok(Math.abs(n.x + n.w / 2 - 180) < 1, 'in the middle');
        assert.ok(b.h >= 44 && b.x >= n.x && b.x + b.w <= n.x + n.w, JSON.stringify(b));
        assert.ok(await page.ev(`parseFloat(getComputedStyle(document.getElementById('r-notice-text')).fontSize)`) >= 15);
        const at = r => page.ev(`document.elementFromPoint(${r.x + r.w / 2}, ${r.y + r.h / 2})?.id`);
        assert.equal(await at(b), 'r-now');
        assert.ok(['stage', 'screen'].includes(await at(text)), 'the rest lets clicks through');
        assert.ok(n.y >= (await page.spot('#stage')).y, 'below the bar');
      };
      await look();
      await shot('slow-phone');
      await page.key('keyDown', 'KeyA', 'a');
      await page.key('keyUp', 'KeyA', 'a');
      assert.ok(!(await page.ev(`document.getElementById('stage').classList.contains('paused')`)));
    });
    await page.until('nothing said', quiet, 3000);
    await rig.next(A, { ev: 'key', key: 0x1e, down: true });
    await page.call('Emulation.clearDeviceMetricsOverride');
    noLogin();
    const aloud = await page.ev('aloud');
    assert.equal(aloud.filter(x => x.includes('网络可能较慢')).length, 1, 'read aloud once: ' + aloud.join());
  });

  await step('nothing arrives for 20 s: input is paused, then goes on', async () => {
    await page.key('keyDown', 'ShiftLeft', 'Shift', 8, 16);
    await rig.next(A, { ev: 'key', key: 0x2a, down: true });
    await pause(20000, async () => {
      await page.says('r-notice-text', '操作已暂停', 17000);
      assert.ok(await page.ev(`document.getElementById('stage').classList.contains('paused')`));
      await shot('stalled');
      await page.key('keyDown', 'KeyB', 'b');
      await page.key('keyUp', 'KeyB', 'b');
    });
    await page.key('keyUp', 'ShiftLeft', 'Shift', 0, 16);
    await rig.next(A, { ev: 'key', key: 0x2a, down: false });
    await page.until('nothing said', quiet, 3000);
    assert.ok(!(await page.ev(`document.getElementById('stage').classList.contains('paused')`)));
    await page.key('keyDown', 'KeyC', 'c');
    await page.key('keyUp', 'KeyC', 'c');
    await rig.next(A, { ev: 'key', key: 0x2e, down: true });
    noLogin();
    assert.ok(!rig.events.some(e => e.ev === 'key' && e.key === 0x30), 'typed during the pause');
  });

  await step('nothing arrives for 40 s: ends after 30 and comes back by itself', async () => {
    await pause(40000, async () => {
      await page.says('cover-text', '没有应答', 33000);
      assert.ok(await page.ev(quiet));
    });
    await rig.next(A, { ev: 'login', sig: true }, 30000);
    await connected();
    await picture('blue', BLUE);
  });

  await step('reconnecting at once, by the button', async () => {
    await page.ev(`autos.length = 0`);
    await pause(8500, async () => {
      await page.shown('r-now', 9000);
      rig.events.length = 0;
      await page.clickOn('#r-now');
      await page.says('cover-text', '正在向服务器申请');
      assert.ok(await page.ev(quiet));
    });
    // The device is told that the old session is over; the new one does not wait for that.
    await until('both', () => ['close', 'login'].every(ev => rig.events.some(e => e.id === A && e.ev === ev)));
    assert.equal(rig.events.find(e => e.id === A && e.ev === 'close').reason, '');
    await connected();
    await picture('blue', BLUE);
    assert.deepEqual(await page.ev(`autos`), [false]);
    assert.ok(!rig.events.some(e => e.ev === 'mouse' && e.mask), 'the click was not for the device');
  });

  const toDisplay = i => page.ev(`(() => { const s = document.getElementById('r-display'); s.value = '${i}'; s.dispatchEvent(new Event('change')); })()`);
  await step('a picture that takes 10 s to arrive: said, but input goes on', async () => {
    rig.tell(A, 'codec', 'vp8');
    await sleep(1000);
    rig.events.length = 0;
    rig.tell(A, 'heavy', '400000');
    rig.link.rate = 40000;
    const t = Date.now(), said = new Set();
    await toDisplay(0);
    let typed = 0;
    await until('the large picture', async () => {
      said.add((await page.ev(`document.getElementById('r-notice').hidden ? '' : document.getElementById('r-notice-text').textContent`)).replace(/\d+/, 'n'));
      if (!typed && [...said].some(x => x.includes('网络可能较慢'))) {
        typed = Date.now() - t;
        await page.key('keyDown', 'KeyA', 'a');
        await page.key('keyUp', 'KeyA', 'a');
        await rig.next(A, { ev: 'key', key: 0x1e, down: true }, 1500);
      }
      return near(await page.colour(0.05, 0.05), RED);
    }, 25000);
    const took = Date.now() - t;
    rig.link.rate = 0;
    console.log(`    it took ${(took / 1000).toFixed(1)} s, typed after ${(typed / 1000).toFixed(1)} s; said: ${[...said].filter(Boolean).join(' ')}`);
    assert.ok(took > 8500 && typed > 6500 && typed < took, 'the test itself');
    assert.ok([...said].some(x => x.includes('正在等画面')));
    assert.ok(![...said].some(x => /暂停|解码/.test(x)), [...said].join());
    await page.until('nothing said', quiet, 3000);
    noLogin();
    assert.equal(rig.events.filter(e => e.ev === 'refresh').length, 0, 'asked for the picture again');
    rig.tell(A, 'codec', 'vp9');
  });

  await step('a decoder that stops without an error is replaced', async () => {
    let shows = 0;
    for (const mode of ['queue', 'swallow']) {
      await sleep(1000);
      await page.ev(`stopped.length = 0; stop = '${mode}'`);
      await toDisplay(shows = 1 - shows);
      await page.until('the stopped decoder', `stopped.length === 1`);
      const t = Date.now();
      await page.ev(`stop = ''`);
      await page.says('r-notice-text', '正在恢复', 9000);
      await picture('after ' + mode, shows ? BLUE : RED, 6000);
      console.log(`    ${mode}: ${((Date.now() - t) / 1000).toFixed(1)} s`);
      assert.equal(await page.ev(`stopped[0].state`), 'closed');
      await page.until('nothing said', quiet, 1000);
    }
    await toDisplay(1);
    await picture('blue', BLUE);
    noLogin();
  });

  await step('back from another tab to a connection that only looks alive: found out in seconds', async () => {
    const hide = on => page.ev(`Object.defineProperty(document, 'hidden', { value: ${on}, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    // Long enough for a new set of retries, with an answer in between.
    for (let i = 0; i < 2; i++) { await page.ev('skip(16000)'); await sleep(4000); }
    assert.ok(await page.ev(`document.getElementById('cover').hidden`));
    // Away for a moment only, a picture from before may still be on its way: longer.
    for (const [away, least, most] of [[5200, 4000, 7000], [300, 9000, 12000]]) {
      rig.link.paused = true;
      await hide(true);
      await sleep(away);
      await hide(false);
      const t = Date.now();
      await page.until('noticed', `!document.getElementById('cover').hidden`, most + 2000);
      assert.ok(Date.now() - t > least && Date.now() - t < most, `after ${Date.now() - t} ms`);
      rig.link.paused = false;
      await rig.next(A, { ev: 'login', sig: true }, 20000);
      await connected();
    }
  });

  await step('the network, the computer or the page is back: tries once at once', async () => {
    const hide = on => page.ev(`Object.defineProperty(document, 'hidden', { value: ${on}, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    const network = offline => page.call('Network.emulateNetworkConditions', { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
    const again = `document.getElementById('cover-ok').textContent === '重新连接' && document.getElementById('cover-more').textContent === '' && !document.getElementById('cover').hidden`;
    const asked = () => page.ev(`performance.getEntriesByType('resource').filter(e => e.name.endsWith('/web/api/connect')).length`);
    await page.call('Network.enable');
    await page.ev(`autos.length = 0`);
    // `skip` makes the pauses between the tries short.
    const giveUp = async () => {
      await network(true);
      rig.tell(A, 'cut');
      await until('it gives up', async () => { await page.ev(`skip(30000)`); await sleep(300); return page.ev(again); }, 30000);
    };
    await giveUp();
    // Still no network: one try for each time the page is shown, and none in between.
    const before = await asked();
    await hide(true);
    await sleep(500);
    assert.equal(await asked(), before);
    await hide(false);
    await until('one more try', async () => await asked() === before + 1 && await page.ev(again));
    await sleep(1500);
    assert.equal(await asked(), before + 1);
    await network(false);
    await page.ev(`dispatchEvent(new Event('online'))`);
    await rig.next(A, { ev: 'login', sig: true });
    await connected();
    // Nothing to do for a connection that works.
    const n = await asked();
    await page.ev(`dispatchEvent(new Event('online'))`);
    await hide(true);
    await hide(false);
    await sleep(11000); // it asked the device, and got its answer
    assert.equal(await asked(), n);
    assert.ok(await page.ev(`document.getElementById('cover').hidden`));
    // That one try gave no new set of retries; the button does.
    rig.tell(A, 'cut');
    await until('asks first', () => page.ev(again));
    assert.ok(await page.ev(`autos.length > 2 && autos.every(Boolean)`), `the page tried by itself: ${await page.ev('autos.join()')}`);
    await page.ev(`autos.length = 0`);
    await page.ev(`document.getElementById('cover-ok').click()`);
    await rig.next(A, { ev: 'login', sig: true });
    await connected();
    assert.deepEqual(await page.ev(`autos`), [false]);
  });

  await step('the server restarts: comes back by itself, no device is taken for old', async () => {
    const browser = () => page.ev(`fetch('/web/api/devices').then(r => r.json()).then(r => r.devices.map(d => d.browser + ' ' + d.online).join())`).catch(String);
    assert.equal(await browser(), 'on true,on true,on true');
    // Not asked too often: the server limits calls, and the page needs some.
    const allUnheard = () => until('online, not heard of', async () => { await sleep(700); return await browser() === 'unknown true,unknown true,unknown true'; });
    // As a deployment does it. The devices are online again before they send their heartbeat.
    rig.tell('*', 'beats', 'off');
    rig.events.length = 0;
    await rig.restart(2000);
    await allUnheard();
    await page.says('cover-text', '等对方电脑应答', 30000);
    await sleep(1000);
    assert.equal(await page.ev(`document.getElementById('cover').hidden`), false);
    rig.tell('*', 'beats', 'on');
    await rig.next(A, { ev: 'login', sig: true });
    await connected();
    await picture('blue again', BLUE);

    // The list in the same moment. Connecting works from there as well.
    await page.ev(`document.getElementById('r-leave').click()`);
    await page.shown('devices');
    rig.tell('*', 'beats', 'off');
    await rig.restart(0);
    await allUnheard();
    await page.ev(`document.getElementById('refresh').click()`);
    await page.says('list', '正在确认');
    assert.ok(!(await page.text('list')).includes('升级'));
    await shot('checking');
    await open(A);
    await page.says('cover-text', '等对方电脑应答');
    rig.tell('*', 'beats', 'on');
    await connected();
  });

  await step('changed data ends it for good; so does the other side', async () => {
    rig.tell(A, 'tamper');
    await page.says('cover-text', '被改动');
    assert.equal(await page.text('cover-more'), '');
    await page.ev(`document.getElementById('cover-ok').click()`);
    await rig.next(A, { ev: 'login', sig: true });
    await connected();
    rig.tell(A, 'close', 'closed by <b>user</b>');
    await page.says('cover-text', '对方断开了连接');
    await page.says('cover-more', '对方电脑说：closed by <b>user</b>');
    await page.ev(`document.getElementById('cover-ok').click()`);
    await connected();
    // Somebody there clicked "stop sharing": the page stays away until asked.
    rig.events.length = 0;
    rig.tell(A, 'close', 'Sharing was stopped manually on the remote device');
    await page.says('cover-text', '对方在本机停止了共享。需要时可以重新连接');
    // Nor when the browser kept the page and shows it again, or the network comes back.
    {
      const n = await page.ev(`autos.length`);
      await page.ev(`dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })); dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })); dispatchEvent(new Event('online'))`);
      await sleep(1500);
      assert.equal(await page.ev(`autos.length`), n);
      await page.says('cover-text', '对方在本机停止了共享。需要时可以重新连接');
    }
    assert.equal(await page.text('cover-more'), '');
    assert.equal(await page.text('cover-ok'), '重新连接');
    await sleep(2500);
    assert.ok(!rig.events.some(e => e.ev === 'asked'), 'connected again by itself');
    await back();
  });

  await step('device password and second factor', async () => {
    await open(B);
    await page.says('cover-text', `请输入“${B}”这台电脑的密码（不是登录账号的密码）`);
    assert.deepEqual(await page.ev(`(i => [i.type, i.autocomplete])(document.getElementById('cover-input'))`), ['password', 'new-password']);
    await page.fill({ 'cover-input': 'no' }, 'cover-box');
    await page.says('cover-text', '密码不对');
    await page.fill({ 'cover-input': 'device password' }, 'cover-box');
    await page.says('cover-text', '两步验证码');
    await page.fill({ 'cover-input': '654321' }, 'cover-box');
    await page.says('cover-text', '验证码不对');
    await page.fill({ 'cover-input': '123456' }, 'cover-box');
    await connected();
    // The user leaves: the device is told.
    await page.ev(`document.getElementById('r-leave').click()`);
    await rig.next(B, { ev: 'close', reason: '' });
    await page.shown('devices');
  });

  await step('waiting for someone to accept; leaving the page', async () => {
    await open(A2);
    await page.says('cover-text', '点“接受”');
    await connected();
    await page.go('about:blank');
    await rig.next(A2, { ev: 'close' });
  });

  await step('signed out elsewhere while connected', async () => {
    await page.go(rig.origin + '/web/');
    await page.until('the button', `document.querySelector('#list button[data-id="${A}"]')?.ariaDisabled === 'false'`);
    await open(A);
    await connected();
    await page.ev(`fetch('/web/api/me').then(r => r.json()).then(m => fetch('/web/api/logout', { method: 'POST', headers: { 'x-qrd-csrf': m.csrf } }))`);
    await page.shown('login');
    await page.says('login-error', '登录已过期');
  });

  await step('the refusals of the real device, in both languages, not retried', async () => {
    await signIn('refusals', await enrol('refusals', codeC));
    await page.until('the list', `document.querySelectorAll('#list li').length === 5 && !document.querySelector('#list button[aria-disabled=true]')`);
    const lang = () => page.ev(`document.getElementById('lang').click()`);
    const refused = async words => {
      await page.says('cover-text', words);
      assert.equal(await page.text('cover-more'), '');
      assert.ok(await page.ev(`!document.getElementById('cover-ok').hidden`));
    };
    for (const [id, zh, en] of [
      [300000001, '那台电脑没有允许浏览器控制', 'Browser control is turned off'], [300000002, '只接受名单里的设备 ID', 'only accepts listed device IDs'],
      [300000003, '没有接受这次浏览器登录', 'did not accept this browser sign-in'], [300000004, '只能控制屏幕', 'can only control the screen'],
    ]) {
      await open(id);
      await refused(zh);
      await back();
      await lang();
      await open(id);
      await refused(en);
      await back();
      await lang();
    }
    // The switch is turned off during a session.
    await open(300000005);
    await connected();
    rig.tell('300000005', 'close', 'Browser control is turned off on this device');
    await refused('那台电脑没有允许浏览器控制');
    await sleep(1500);
    assert.equal(rig.events.filter(e => e.id === '300000005' && e.ev === 'login').length, 1);
    await back();
    await page.ev(`document.getElementById('logout').click()`);
    await page.shown('login');
  });

  await step('messages made to grow are refused before they do', async () => {
    await signIn('hostile', await enrol('hostile', codeD));
    await page.until('the list', `document.querySelectorAll('#list button[aria-disabled=false]').length === 2`);
    const before = await memory();
    await open('400000002');
    await page.says('cover-text', '无法识别的数据');
    await rig.next('400000002', { ev: 'huge', left: true });
    await back();
    for (const what of ['displays', 'frames']) {
      await open(D);
      await connected();
      rig.tell(D, 'flood', what);
      await page.says('cover-text', '无法识别的数据');
      await back();
    }
    const after = await memory();
    console.log(`    WebAssembly ${before.wasm} -> ${after.wasm} MB, process ${before.rss} -> ${after.rss} MB`);
    assert.ok(after.wasm < 80, JSON.stringify(after));
  });

  await step('a failure inside the module: the connection goes, the page says so', async () => {
    await open(D);
    await connected();
    rig.events.length = 0;
    await page.ev(`import('./qrd_web.js').then(({ Session: { prototype: p } }) => { p.on_tick = p.free = () => { throw new Error('broken on purpose'); }; })`);
    await page.says('cover-text', '页面出错');
    await rig.next(D, { ev: 'end' });
    assert.ok(page.complaints.length && page.complaints.every(c => c.includes('broken on purpose')), page.complaints.join());
    page.complaints.length = 0;
    // The button loads the page anew; the sign-in is still there.
    await page.ev(`document.getElementById('cover-ok').click()`);
    await page.until('the list', `!document.getElementById('devices').hidden && document.querySelectorAll('#list li').length === 2`);
  });

  await step('the server out of reach at the start; the list asks by itself', async () => {
    const other = await rig.page();
    await other.call('Page.addScriptToEvaluateOnNewDocument', { source: `
      { delete Element.prototype.ariaDisabled; // as in older browsers
        const every = setInterval, ask = fetch; window.setInterval = (f, ms) => every(f, ms === 15000 ? 300 : ms);
        window.down = true; window.fetch = (u, o) => down && String(u).includes('/api/') ? Promise.reject(new TypeError('down')) : ask(u, o); }` });
    await other.go(rig.origin + '/web/');
    await other.shown('start');
    await other.says('start-text', '连不上服务器');
    assert.ok(await other.ev(`document.getElementById('login').hidden`));
    await other.ev(`down = false; document.getElementById('start-again').click()`);
    await other.shown('devices');
    await other.until('buttons that say whether they can be used', `document.querySelector('#list li') && !document.querySelector('#list button:not([aria-disabled])')`);
    await other.until('its own request', `performance.getEntriesByType('resource').some(e => e.name.endsWith('/web/api/devices?auto=1'))`);
    await rig.call('Target.closeTarget', { targetId: other.target });
    // Or the first tab may stay in the background, where it wants no picture.
    await page.call('Page.bringToFront');
    await page.until('in front', `!document.hidden`);
    await page.ev(`document.getElementById('logout').click()`);
    await page.shown('login');
  });

  let recovery;
  await step('devices that cannot be reached say why', async () => {
    recovery = await enrol('errors', codeB);
    await signIn('errors', recovery);
    await page.until('the list', `document.querySelectorAll('#list li').length === 9 && document.querySelector('#list button[data-id="200000001"]').ariaDisabled === 'false'`);
    await shot('devices');
    const line = id => page.ev(`(() => { const b = document.querySelector('#list button[data-id="${id}"]'); return [b.ariaDisabled === 'true' && !b.disabled, b.parentNode.textContent, document.getElementById(b.getAttribute('aria-describedby')).textContent]; })()`);
    // One that cannot be used looks and sounds like it, and says what to do about it when it is clicked.
    for (const [id, words, how, english] of [
      [200000006, '不支持浏览器控制', '请先在那台电脑上升级', 'Update QRDesk there'],
      [200000007, '未允许浏览器控制', '设置 › 本机被控 › 来自浏览器', 'Settings › Incoming access › From a browser'],
      [200000008, '离线', '请确认它已开机', 'This computer is offline'],
    ]) {
      const [off, text, described] = await line(id);
      assert.ok(off && text.includes(words) && described.includes(words) && !text.includes(how), text);
      for (const say of [how, english]) {
        await page.clickOn(`#list button[data-id="${id}"]`);
        assert.ok((await line(id))[1].includes(say), 'the reason is in the list');
        assert.ok((await page.text('devices-said')).includes(say), 'and read aloud');
        assert.equal(await page.ev(`document.querySelectorAll('#list .how').length`), 1);
        assert.ok(await page.ev(`!document.getElementById('devices').hidden && document.activeElement.dataset.id === '${id}'`));
        await page.ev(`document.getElementById('lang').click()`);
      }
    }
    // It stays when the list is fetched anew, and goes when the device can be reached.
    await page.clickOn('#list button[data-id="200000007"]');
    await shot('devices-why');
    // The border stays grey under the pointer.
    const [x, y] = await page.ev(`(() => { const r = document.querySelector('#list button[data-id="200000007"]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
    await page.call('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    await page.until('the pointer', `document.querySelector('#list button[data-id="200000007"]').matches(':hover')`);
    assert.ok(await page.ev(`(() => { const s = getComputedStyle(document.querySelector('#list button[data-id="200000007"]')); return s.borderColor === s.backgroundColor; })()`));
    const browsers = on => page.ev(`(() => { window.realFetch ??= fetch; window.fetch = !${on} ? realFetch : async (u, o) => {
      const r = await realFetch(u, o);
      if (!String(u).includes('/web/api/devices')) return r;
      const j = await r.json();
      for (const d of j.devices) if (d.browser !== 'unknown') d.browser = 'on';
      return new Response(JSON.stringify(j)); }; pollNow(); })()`);
    // Nor does the page move, though the button that was clicked keeps the keyboard.
    await page.ev(`document.body.style.paddingBottom = '3000px'; scrollTo(0, 2000); document.querySelector('#list li').dataset.old = 1; pollNow()`);
    await page.until('the list again', `!document.querySelector('#list li[data-old]')`);
    assert.deepEqual(await page.ev(`[scrollY, document.activeElement.dataset.id]`), [2000, '200000007']);
    await page.ev(`document.body.style.paddingBottom = ''; scrollTo(0, 0)`);
    assert.ok((await line(200000007))[1].includes('来自浏览器'));
    // Another reason by now: the new one is read aloud as well.
    await page.ev(`window.realFetch ??= fetch; window.fetch = async (u, o) => {
      const r = await realFetch(u, o);
      if (!String(u).includes('/web/api/devices')) return r;
      const j = await r.json();
      j.devices.find(d => d.id === '200000007').browser = 'old';
      return new Response(JSON.stringify(j)); }; pollNow()`);
    await page.until('the other reason', `document.getElementById('devices-said').textContent.includes('升级')`);
    await page.ev(`window.fetch = realFetch; pollNow()`);
    await page.until('the first again', `document.getElementById('devices-said').textContent.includes('来自浏览器')`);
    // Readable in both schemes, and not the colour of one that works.
    for (const value of ['light', 'dark']) {
      await page.call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] });
      const [ratio, same] = await page.ev(`(() => {
        const css = id => getComputedStyle(document.querySelector('#list button[data-id="' + id + '"]')), rgb = s => s.match(/\\d+/g).slice(0, 3).map(Number);
        const light = s => rgb(s).map(v => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
        const off = css(200000007), [a, b] = [light(off.color), light(off.backgroundColor)].sort((x, y) => y - x);
        return [off.opacity * (a + 0.05) / (b + 0.05), off.backgroundColor === css(200000001).backgroundColor]; })()`);
      assert.ok(ratio >= 4.5 && !same, `${value}: ${ratio}`);
    }
    await page.call('Emulation.setEmulatedMedia', { features: [] });
    for (const [id, words] of [[200000001, '对方拒绝了连接'], [200000002, '版本太旧'], [200000003, '无法确认对方电脑的身份'], [200000004, '没有可用的中继服务器'], [200000005, '对方不允许登录']]) {
      await open(id);
      await page.says('cover-text', words);
      if (id === 200000005) await page.says('cover-more', 'Not <b>today</b>');
      assert.ok(await page.ev(`!document.getElementById('cover-ok').hidden`));
      await back();
    }
    // Force the two the list would not let through.
    await browsers(true);
    await page.until('all of them', `document.querySelectorAll('#list button[aria-disabled=true]').length === 1`);
    assert.equal(await page.text('devices-said') + await page.ev(`document.querySelectorAll('#list .how').length`), '0');
    for (const [id, words] of [[200000006, '版本太旧'], [200000007, '对方拒绝了连接']]) {
      await open(id);
      await page.says('cover-text', words);
      await back();
    }
    await browsers(false);
  });

  await step('every error code, as text and as the close reason alone', async () => {
    const codes = { offline: '设备不在线', refused: '对方拒绝了连接', not_allowed: '服务器不允许这次连接', old_version: '版本太旧', not_ready: '还没有收到那台电脑的状态', busy: '已满', timeout: '没有应答', no_link: '没有接通那台电脑', relay_not_listed: '没有可用的中继', something_new: '网络连接断开' };
    await page.ev(`window.real = [WebSocket, fetch.bind(window)];
      window.fetch = (u, o) => String(u).endsWith('/connect') ? Promise.resolve(new Response('{"cid":"x"}')) : real[1](u, o);
      window.WebSocket = class { static OPEN = 1; readyState = 1; close() {} send() { setTimeout(() => {
        if (fake.text) this.onmessage({ data: JSON.stringify({ t: 'error', code: fake.code }) });
        this.onclose?.({ code: 1008, reason: fake.code }); }); } constructor() { setTimeout(() => this.onopen()); } }`);
    for (const text of [true, false]) for (const [code, words] of Object.entries(codes)) {
      await page.ev(`window.fake = ${JSON.stringify({ code, text })}`);
      await open(200000001);
      await page.says('cover-text', words);
      const again = await page.text('cover-more');
      assert.equal(/秒后重试/.test(again), ['busy', 'timeout', 'no_link', 'not_ready'].includes(code), `${code}: ${again}`);
      await back();
    }
    // Limited by the server: the answer to the request itself. In both languages, and not tried again,
    // whatever comes back.
    await page.ev(`window.asked = 0; window.fetch = (u, o) => String(u).endsWith('/connect') ? (asked++, Promise.resolve(new Response('{"error":"not_allowed"}', { status: 403 }))) : real[1](u, o)`);
    for (const words of ['服务器不允许这次连接', 'The server does not allow this connection']) {
      await page.ev('asked = 0');
      await open(200000001);
      await page.until('the words', `document.getElementById('cover-text').textContent === ${JSON.stringify(words)}`);
      await page.ev(`dispatchEvent(new Event('online')); document.dispatchEvent(new Event('visibilitychange'))`);
      await sleep(1500);
      assert.equal(await page.ev('asked'), 1);
      assert.equal(await page.text('cover-more'), '');
      await back();
      await page.ev(`document.getElementById('lang').click()`);
    }
    await page.ev(`window.fetch = (u, o) => String(u).endsWith('/connect') ? Promise.resolve(new Response('{"cid":"x"}')) : real[1](u, o)`);
    // The sign-in still holds, so this is about the permit or the device: back to the list.
    await page.ev(`window.fake = { code: 'expired', text: false }`);
    await open(200000001);
    await page.shown('devices');
    await page.says('devices-error', '许可已失效');
    // The list fetching itself anew leaves that standing; somebody asking for it does not.
    const lists = `performance.getEntriesByType('resource').filter(e => e.name.includes('/web/api/devices')).length`;
    const n = await page.ev(lists);
    await page.ev('pollNow()');
    await page.until('the list again', `${lists} > ${n}`);
    await sleep(300);
    assert.ok((await page.text('devices-error')).includes('许可已失效'));
    await page.ev(`document.getElementById('refresh').click()`);
    await page.until('nothing said', `document.getElementById('devices-error').textContent === ''`);
    assert.ok(await page.ev(`document.getElementById('login').hidden && !document.getElementById('logout').hidden`));
    await page.ev(`[window.WebSocket, window.fetch] = real`);
  });

  await step('no answer; then the relay’s and server’s end', async () => {
    await page.go(rig.origin + '/web/');
    await page.shown('devices');
    await page.until('the list', `document.querySelectorAll('#list li').length === 9`);
    await open(200000009);
    await page.says('cover-text', '等对方电脑应答', 5000);
    await page.says('cover-text', '没有应答', 25000);
    await back();
  });

  await step('English, and signing out', async () => {
    await page.ev(`document.getElementById('lang').click()`);
    await page.says('devices', 'My devices');
    await shot('english');
    await page.ev(`document.getElementById('logout').click()`);
    await page.shown('login');
    await page.go(rig.origin + '/web/');
    await page.shown('login');
    // Every word exists in both languages.
    const missing = await page.ev(`import('./words.js').then(async w => {
      const keys = [...document.querySelectorAll('[data-t]')].map(e => e.dataset.t).concat([...document.querySelectorAll('[data-title]')].map(e => e.dataset.title));
      const bad = keys.filter(k => w.t(k) === k); w.otherLanguage(); return bad.concat(keys.filter(k => w.t(k) === k)); })`);
    assert.deepEqual(missing, []);
  });

  assert.deepEqual(page.complaints, [], 'the browser had something to complain about');
  assert.deepEqual(rig.unexpected, [], 'the real device would have refused this');
  if (minutes) await step(`${minutes} minutes of one session`, () => long(A, secret));
}

/** Memory of the page's process, of the script and of the WebAssembly. */
async function memory() {
  const { processInfo } = await rig.call('SystemInfo.getProcessInfo');
  const pids = processInfo.filter(p => p.type === 'renderer').map(p => p.id);
  const rss = execFileSync('ps', ['-o', 'rss=', '-p', pids.join()], { encoding: 'utf8' }).trim().split('\n').map(Number);
  await page.call('HeapProfiler.collectGarbage');
  const { usedSize } = await page.call('Runtime.getHeapUsage');
  const { result } = await page.call('Runtime.evaluate', { expression: 'WebAssembly.Memory.prototype' });
  const { objects } = await page.call('Runtime.queryObjects', { prototypeObjectId: result.objectId });
  const { result: n } = await page.call('Runtime.callFunctionOn', { objectId: objects.objectId, functionDeclaration: 'function() { return this.reduce((s, m) => s + m.buffer.byteLength, 0); }', returnByValue: true });
  const mb = x => +(x / 1048576).toFixed(1);
  return { rss: mb(Math.max(...rss) * 1024), heap: mb(usedSize), wasm: mb(n.value) };
}

async function long(A, secret) {
  // The code after the last one used; wait for its time.
  await page.ev(`document.documentElement.lang`);
  await page.fill({ user: '测试用户', pass: PASS }, 'login-form');
  await page.shown('second');
  await until('a new code', async () => {
    await page.fill({ code: totp(secret, 1) }, 'login-form');
    await sleep(3000);
    return page.ev(`!document.getElementById('devices').hidden`);
  }, 90000);
  await page.until('the button', `document.querySelector('#list button[data-id="${A}"]')?.ariaDisabled === 'false'`);
  await open(A);
  await connected();
  const { x, y, w, h } = await page.spot('#screen');
  const seen = [], t0 = Date.now(), end = t0 + minutes * 60000;
  let i = 0, asked = 0, last;
  rig.rates.length = 0;
  while (Date.now() < end) {
    // Something of everything, all the time.
    await page.mouse('mouseMoved', x + i * 7 % w, y + i * 3 % h);
    if (i % 5 === 0) { await page.key('keyDown', 'KeyA', 'a'); await page.key('keyUp', 'KeyA', 'a'); }
    if (i % 100 === 0) rig.tell(A, 'clipboard', 'text ' + i);
    if (i % 400 === 0) rig.tell(A, 'bigclip');
    if (i % 300 === 150) await page.ev(`(() => { const s = document.getElementById('r-display'); s.value = String(1 - s.value); s.dispatchEvent(new Event('change')); })()`);
    if (Date.now() - t0 >= asked * minutes * 60000 / 12) {
      asked++;
      seen.push(await memory());
      rig.tell(A, 'stats');
      const { acks } = await rig.next(A, { ev: 'stats' }), at = Date.now();
      const rate = last ? ((acks - last.acks) / (at - last.at) * 1000).toFixed(1) : '-';
      last = { acks, at };
      console.log(`    ${((at - t0) / 60000).toFixed(1)} min`, JSON.stringify(seen.at(-1)), `${rate} per second`, await page.ev('document.hidden') ? 'IN THE BACKGROUND' : '');
    }
    rig.events.length = 0;
    i++;
    await sleep(50);
  }
  rig.tell(A, 'stats');
  const s = await rig.next(A, { ev: 'stats' });
  console.log(`    ${s.acks} frames, ${(s.acks / (Date.now() - t0) * 1000).toFixed(1)} per second; rates asked for: ${rig.rates.map(([t, f]) => `${((t - t0) / 1000).toFixed(0)} s: ${f}`).join(', ') || 'none'}`);
  assert.deepEqual(page.complaints, []);
  assert.deepEqual(rig.unexpected, []);
  // The first quarter warms up; after it nothing may keep growing.
  const [early, late] = [seen[3], seen.at(-1)];
  assert.ok(late.wasm <= early.wasm + 2 && late.heap <= early.heap + 3 && late.rss <= early.rss * 1.25 + 20, `grew from ${JSON.stringify(early)} to ${JSON.stringify(late)}`);
}

let failed = false;
try {
  await run();
  console.log(`all ${passed} steps passed, ${HOST} on loopback`);
} catch (e) {
  failed = true;
  console.error('FAILED', e);
  if (page) console.error('page:', page.complaints, await page.ev(`JSON.stringify({ hidden: document.hidden, focus: document.hasFocus(), size: document.getElementById('screen').width, cover: document.getElementById('cover').hidden, rtt: document.getElementById('r-rtt').textContent }) + location.href + ' | ' + document.body.innerText.slice(0, 600)`).catch(String));
  console.error('devices:', rig.log('host').slice(-1500), rig.events.slice(-15));
}
rig.stop(failed || has('--keep'));
setTimeout(() => process.exit(failed ? 1 : 0), 700);
