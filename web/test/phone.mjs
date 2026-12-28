// The page as a phone uses it: fingers, soft keyboard, turning, the panel; then settings, watching
// only, pasting, leaving and locking, and a keyboard without a mouse (doc 71 §2-4). Chrome plays
// the phone, so this says nothing about real soft keyboards; doc 71 §9 does.
//   node web/test/phone.mjs <samples> [--show] [--keep] [--shots <directory>]
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { Rig, STAND_IN, sleep, until } from './rig.mjs';

const args = process.argv.slice(2), has = f => args.includes(f);
const shots = has('--shots') && args[args.indexOf('--shots') + 1];
const rig = new Rig(), A = '100000001', OLD = '100000002';
let page, passed = 0;

async function step(name, f) {
  const t = Date.now();
  rig.events.length = 0;
  await f();
  passed++;
  console.log(`ok  ${name} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
}

const shot = async name => { if (shots) writeFileSync(`${shots}/${name}.png`, Buffer.from((await page.call('Page.captureScreenshot')).data, 'base64')); };
const hidden = id => page.ev(`document.getElementById('${id}').hidden`);
const click = id => page.ev(`document.getElementById('${id}').click()`, true);
const pick = (name, value) => page.ev(`document.querySelector('[name=${name}][value="${value}"]').click()`);
const events = (ev, more = {}) => rig.events.filter(e => e.ev === ev && Object.entries(more).every(([k, v]) => e[k] === v));
const connected = () => page.until('connected', `document.getElementById('cover').hidden && document.getElementById('screen').width > 1 && !document.getElementById('remote').hidden`);
async function open(id = A) {
  await page.until('the button', `document.querySelector('#list button[data-id="${id}"]')?.ariaDisabled === 'false'`);
  await page.ev(`document.querySelector('#list button[data-id="${id}"]').click()`);
  await connected();
}
const LEFT = 1 << 3, RIGHT = 2 << 3;
/** Nothing arrives there within a moment. */
const nothing = async (what, f) => {
  await sleep(300);
  rig.events.length = 0;
  await f();
  await sleep(400);
  assert.deepEqual(rig.events.filter(e => ['key', 'mouse', 'clipboard'].includes(e.ev)), [], what);
};
/** Every button and key that went down came up again. */
const released = () => {
  for (const b of [1, 2, 4]) { const l = rig.events.findLast(e => e.ev === 'mouse' && e.mask >> 3 === b); assert.ok(!l || (l.mask & 7) === 2, `button ${b} is down`); }
  const down = new Set();
  for (const e of events('key')) if (typeof e.key === 'number') down[e.down ? 'add' : 'delete'](e.key);
  assert.deepEqual([...down], [], 'keys are down');
};

async function run() {
  await rig.start({ [A]: 'open', [OLD]: 'older' }, args[0]);
  const code = rig.account('phone', [A, OLD]);
  await rig.browser(has('--show'));
  page = await rig.page();
  await page.call('Page.addScriptToEvaluateOnNewDocument', { source: STAND_IN + `
    window.lamps = []; window.lampsOn = () => lamps.filter(l => !l.off).length;
    Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: { request: async () => { const l = new EventTarget(); l.release = async () => { l.off = true; l.dispatchEvent(new Event('release')); }; lamps.push(l); return l; } } });` });
  await page.size(390, 844);
  await page.call('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  await page.go(rig.origin + '/web/');
  await page.shown('login');
  if (await page.ev('document.documentElement.lang') === 'en') await click('lang');
  await page.enter('phone', code);

  await step('to be put on the home screen', async () => {
    const { data, errors } = await page.call('Page.getAppManifest');
    assert.deepEqual(errors, []);
    const m = JSON.parse(data);
    assert.deepEqual([m.name, m.display, m.start_url, m.scope], ['QRDesk', 'standalone', '/web/', '/web/']);
    for (const i of ['icon-192.png', 'icon-512.png', 'apple-touch-icon.png']) {
      const size = await page.ev(`new Promise(r => { const i = new Image(); i.onload = () => r(i.width + ' ' + i.height); i.onerror = () => r('no'); i.src = '${i}'; })`);
      assert.match(size, /^(192 192|512 512|180 180)$/, i);
    }
  });

  await step('a phone: no bar, the picture has the whole screen', async () => {
    await open();
    const l = await rig.next(A, { ev: 'login' });
    assert.deepEqual([l.pointer, l.fps, l.no_keyboard, l.keep, l.view], [2, 30, 0, 0, 1170 << 16 | 2532]);
    await page.says('toast', '双指点右键');
    assert.ok(await hidden('bar'));
    const s = await page.spot('#stage'), b = await page.spot('#ball');
    assert.deepEqual([s.x, s.y, s.w, s.h], [0, 0, 390, 844]);
    assert.deepEqual([b.w, b.h, b.x], [48, 48, 390 - 48 - 12]);
    assert.ok(Math.abs(b.y + 24 - 422) < 3);
    assert.equal(await page.ev('document.activeElement.id'), 'stage');
    await page.until('the pointer', `!document.getElementById('pointer').hidden`);
    await page.ev(`document.getElementById('toast').hidden = true`);
    await shot('phone');
  });

  await step('one finger: tap, slide, hold and drag', async () => {
    await page.tap([200, 700]);
    const at = await rig.next(A, { ev: 'mouse', mask: 0 });
    assert.deepEqual([at.x, at.y], [960, 540]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 1 });
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    await page.slide([[100, 700]], [[160, 700]]);
    await page.touch('touchEnd');
    const m = await until('it moved', () => events('mouse', { mask: 0 }).at(-1));
    assert.ok(m.x > 1100 && Math.abs(m.y - 540) < 9, JSON.stringify(m));
    assert.equal(events('mouse', { mask: LEFT | 1 }).length, 0);
    // Held: a sign first, the button with the slide only.
    rig.events.length = 0;
    await page.touch('touchStart', [100, 700]);
    await page.until('the sign', `document.getElementById('pointer').className === 'long'`);
    assert.equal(events('mouse', { mask: LEFT | 1 }).length, 0);
    for (let i = 1; i < 6; i++) await page.touch('touchMove', [100, 700 - 12 * i]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 1 });
    assert.equal(await page.ev(`document.getElementById('pointer').className`), 'drag');
    await page.touch('touchEnd');
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    // Cut short by the phone.
    await page.touch('touchStart', [100, 700]);
    await sleep(520);
    for (let i = 1; i < 4; i++) await page.touch('touchMove', [100, 700 - 12 * i]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 1 });
    await page.touch('touchCancel');
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
  });

  await step('two fingers: right click, scroll', async () => {
    await page.tap([100, 700], [180, 700]);
    await rig.next(A, { ev: 'mouse', mask: RIGHT | 1 });
    await rig.next(A, { ev: 'mouse', mask: RIGHT | 2 });
    await page.slide([[100, 700], [180, 700]], [[100, 560], [180, 560]], 12);
    await page.touch('touchEnd');
    const w = await rig.next(A, { ev: 'mouse', mask: 3 });
    assert.ok(w.y < 0 && w.x === 0, 'fingers up, page up: ' + JSON.stringify(w));
    assert.equal(events('mouse', { mask: LEFT | 1 }).length, 0);
  });

  const scale = () => page.ev(`new DOMMatrix(getComputedStyle(document.getElementById('screen')).transform).a`);
  await step('pinching: larger here at once, a finer picture asked for once', async () => {
    await nothing('pinching sends no input', async () => {
      await page.slide([[180, 422], [210, 422]], [[60, 422], [330, 422]], 14);
      await page.touch('touchEnd');
    });
    const k = await scale();
    assert.ok(k > 3 && k < 9, String(k));
    // The display is sent in full already at this level or the next below; never more than once.
    await sleep(4500);
    const views = events('option').filter(e => e.view);
    assert.ok(views.length <= 1, JSON.stringify(views));
    // Turning keeps it.
    await page.size(844, 390);
    await sleep(300);
    assert.ok(Math.abs(await scale() - k) < 0.01);
    assert.ok(await hidden('bar'));
    await shot('phone-lying');
    await page.size(390, 844);
    await click('r-menu');
    await click('t-fit');
    assert.equal(await page.ev(`document.getElementById('screen').style.transform`), '');
    await sleep(1200);
  });

  await step('directly: where the finger is; the choice stays', async () => {
    await click('ball');
    await page.until('the panel', `document.getElementById('panel').open`);
    await shot('phone-panel');
    await pick('touch', 'direct');
    await click('p-close');
    const c = await page.spot('#screen');
    rig.events.length = 0;
    await page.tap([c.x + c.w / 4, c.y + c.h / 2]);
    const m = await rig.next(A, { ev: 'mouse', mask: 0 });
    assert.ok(Math.abs(m.x - 480) < 6 && Math.abs(m.y - 540) < 6, JSON.stringify(m));
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    // Held without sliding: the right button.
    await page.touch('touchStart', [c.x + 50, c.y + 50]);
    await sleep(560);
    await page.touch('touchEnd');
    await rig.next(A, { ev: 'mouse', mask: RIGHT | 2 });
    assert.equal(await page.ev(`localStorage.getItem('qrd.touch')`), 'direct');
    await pick('touch', 'pad');
  });

  await step('hold to drag, and the next tap as a right click', async () => {
    await click('t-hold');
    assert.equal(await page.text('ball-mark'), '↔');
    await page.slide([[100, 700]], [[150, 700]]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 1 });
    await page.touch('touchEnd');
    await sleep(200);
    assert.equal(events('mouse', { mask: LEFT | 2 }).length, 0, 'in several strokes');
    await click('t-hold');
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    // Whatever lets go of the button also puts the control out.
    await click('t-hold');
    await page.slide([[100, 700]], [[150, 700]]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 1 });
    await page.ev(`dispatchEvent(new Event('blur'))`);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    await page.touch('touchEnd');
    assert.equal(await page.ev(`document.getElementById('t-hold').ariaPressed`), 'false');
    assert.ok(await hidden('ball-mark'));
    await click('t-right');
    await page.tap([100, 700]);
    await rig.next(A, { ev: 'mouse', mask: RIGHT | 2 });
    await page.until('used up', `document.getElementById('t-right').ariaPressed === 'false'`);
  });

  const row = label => page.ev(`(() => { const b = [...document.querySelectorAll('#row-keys button')].find(b => b.textContent === ${JSON.stringify(label)}); b.scrollIntoView({ inline: 'center' }); const r = b.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
  await step('the soft keyboard and its row', async () => {
    await click('r-keyboard');
    assert.equal(await page.ev('document.activeElement.id'), 'keys');
    assert.ok(!(await hidden('row')));
    assert.equal(await page.ev(`getComputedStyle(document.getElementById('keys')).fontSize`), '16px');
    await shot('phone-keys');
    // An input method: nothing until it is done.
    await page.call('Input.imeSetComposition', { text: 'ni', selectionStart: 2, selectionEnd: 2 });
    await sleep(200);
    assert.equal(events('key').length, 0);
    await page.call('Input.insertText', { text: '你好' });
    await rig.next(A, { ev: 'key', key: { text: '你好' } });
    await sleep(200);
    assert.equal(events('key').length, 0, 'once only');
    // Deleting, also when the field is empty by now.
    await sleep(1300);
    await page.ev(`document.execCommand('delete')`);
    await rig.next(A, { ev: 'key', key: 0x0e, down: true });
    await rig.next(A, { ev: 'key', key: 0x0e, down: false });
    // Keys as phones report them, without a position.
    await page.ev(`document.getElementById('keys').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', keyCode: 13, bubbles: true, cancelable: true }))`);
    await rig.next(A, { ev: 'key', key: 0x1c, down: false });
    // Ctrl for the next key.
    rig.events.length = 0;
    await page.tap(await row('Ctrl'));
    assert.equal(await page.ev(`document.querySelector('#row-keys [data-mod="0"]').ariaPressed`), 'true');
    assert.equal(events('key').length, 0, 'never down by itself');
    await page.call('Input.insertText', { text: 'c' });
    await rig.next(A, { ev: 'key', key: 0x1d, down: true });
    await rig.next(A, { ev: 'key', key: 0x2e, down: true });
    await rig.next(A, { ev: 'key', key: 0x1d, down: false });
    assert.equal(await page.ev(`document.querySelector('#row-keys [data-mod="0"]').ariaPressed`), 'false');
    assert.equal(await page.ev('document.activeElement.id'), 'keys', 'the row does not take the focus');
    // Held: repeats, and the click at its end is not one more.
    rig.events.length = 0;
    const at = await row('←');
    await page.touch('touchStart', at);
    await sleep(900);
    await page.touch('touchEnd');
    await sleep(300);
    const n = events('key', { down: true }).length;
    assert.ok(n >= 4 && n <= 7, `${n} times`);
    released();
    await sleep(300);
    assert.equal(events('key', { down: true }).length, n);
    await page.tap(await row('F12'));
    await rig.next(A, { ev: 'key', key: 0x58, down: false });
    // The keyboard makes neither the picture nor the report smaller.
    assert.equal(events('option').filter(e => e.view).length, 0);
    await click('row-hide');
    assert.ok(await hidden('row'));
    assert.equal(await page.ev('document.activeElement.id'), 'stage');
  });

  await step('a word half typed: before the key or the click, or not at all, and never twice', async () => {
    const compose = async text => {
      await click('r-keyboard');
      await sleep(100);
      rig.events.length = 0;
      await page.call('Input.imeSetComposition', { text, selectionStart: text.length, selectionEnd: text.length });
      await sleep(150);
      assert.equal(events('key').length, 0);
    };
    const commit = text => page.call('Input.insertText', { text });
    const texts = () => events('key').filter(e => e.key?.text).map(e => e.key.text);
    const toast = () => page.ev(`document.getElementById('toast').hidden ? '' : document.getElementById('toast').textContent`);
    // Letters of a word that is not chosen: the key waits, and says so.
    for (const k of ['Tab', '⌫', '→', 'Ctrl']) {
      await compose('ni');
      await page.tap(await row(k));
      await until('the word about it', async () => (await toast()).includes('请先选好词'));
      await sleep(200);
      assert.deepEqual([events('key'), await page.ev('document.activeElement.id')], [[], 'keys'], k);
      await commit('你');
      await sleep(400);
      assert.deepEqual(texts(), ['你'], k);
    }
    // A click drops it, whatever the browser says about it later.
    await compose('ni');
    await page.tap([200, 200]);
    await rig.next(A, { ev: 'mouse', mask: 9 });
    await until('the word about it', async () => (await toast()).includes('没有发送'));
    await sleep(400);
    assert.deepEqual(events('key'), []);
    // One word chosen and letters left: the same.
    await compose('你 hao');
    await page.tap(await row('Tab'));
    await until('the word about it', async () => (await toast()).includes('请先选好词'));
    assert.deepEqual(events('key'), []);
    await commit('你好');
    await sleep(400);
    assert.deepEqual(texts(), ['你好']);
    await compose('你 hao');
    await page.tap([200, 200]);
    await rig.next(A, { ev: 'mouse', mask: 9 });
    await until('the word about it', async () => (await toast()).includes('没有发送'));
    await sleep(400);
    assert.deepEqual(events('key'), []);
    // Characters are words already: they go first, once.
    for (const [name, end, then] of [['a key', async () => page.tap(await row('Tab')), e => e.key === 0x0f && e.down], ['a click', () => page.tap([200, 200]), e => e.ev === 'mouse' && e.mask === 9]]) {
      await compose('你好');
      await end();
      await until(name, () => rig.events.some(then));
      await sleep(400);
      assert.deepEqual(texts(), ['你好'], name);
      assert.ok(rig.events.findIndex(e => e.key?.text) < rig.events.findIndex(then), name);
      released();
    }
    for (const [name, end] of [['the row put away', () => click('row-hide')], ['the panel', () => click('ball')], ['the focus lost', () => page.ev(`document.getElementById('keys').blur()`)]]) {
      for (const [text, want] of [['你好', ['你好']], ['ni', []]]) {
        await compose(text);
        await end();
        await sleep(400);
        assert.deepEqual([texts(), await hidden('row')], [want, true], `${name}, ${text}`);
        await page.ev(`document.getElementById('panel').close()`);
      }
    }
  });

  await step('Backspace held down on the soft keyboard: every one of them, and the field is left alone', async () => {
    await click('r-keyboard');
    await sleep(100);
    await page.ev(`(() => { const k = document.getElementById('keys'), d = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value'); window.writes = 0; Object.defineProperty(k, 'value', { configurable: true, get() { return d.get.call(this); }, set(v) { writes++; d.set.call(this, v); } }); })()`);
    rig.events.length = 0;
    // As an iPhone does it: `keydown`, then the field loses one character, again and again.
    for (let i = 0; i < 60; i++) {
      await page.call('Input.dispatchKeyEvent', { type: 'rawKeyDown', code: 'Backspace', key: 'Backspace', windowsVirtualKeyCode: 8, autoRepeat: i > 0, commands: ['deleteBackward'] });
      await sleep(i ? 30 : 500);
    }
    await page.call('Input.dispatchKeyEvent', { type: 'keyUp', code: 'Backspace', key: 'Backspace', windowsVirtualKeyCode: 8 });
    await sleep(300);
    assert.equal(events('key').filter(e => e.key === 0x0e && e.down).length, 60);
    assert.equal(await page.ev('writes'), 0);
    released();
    await sleep(1300);
    assert.equal(await page.ev('writes'), 1, 'filled up when it rests');
    await page.ev(`delete document.getElementById('keys').value`);
    // Shift of a real keyboard is part of an arrow.
    rig.events.length = 0;
    await page.key('keyDown', 'ShiftLeft', 'Shift', 8, 16);
    await page.key('keyDown', 'ArrowLeft', 'ArrowLeft', 8, 37);
    await page.key('keyUp', 'ArrowLeft', 'ArrowLeft', 8, 37);
    await page.key('keyUp', 'ShiftLeft', 'Shift', 0, 16);
    await sleep(300);
    assert.deepEqual(events('key').map(e => [e.key, e.down]), [[0x2a, true], [0xe04b, true], [0xe04b, false], [0x2a, false]]);
    await click('row-hide');
  });

  await step('a new connection shows the same part as large', async () => {
    await page.touch('touchStart', [150, 400], [250, 400]);
    await page.touch('touchMove', [110, 400], [290, 400]);
    await page.touch('touchMove', [50, 380], [350, 380]);
    await page.touch('touchEnd');
    const seen = () => page.ev(`document.getElementById('screen').style.transform`);
    await until('larger', async () => /scale\((?!1\))/.test(await seen()));
    const was = await seen();
    rig.tell(A, 'cut');
    await rig.next(A, { ev: 'login' }, 10000);
    await connected();
    assert.equal(await seen(), was);
    await click('t-fit');
    await sleep(6000); // the smaller size is asked for only then
  });

  await step('the browser’s own “paste” without a common clipboard: this text, not another', async () => {
    const paste = () => page.ev(`(() => { const d = new DataTransfer(); d.setData('text/plain', '这一段'); document.getElementById('stage').dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); })()`);
    await click('r-clip');
    rig.events.length = 0;
    await paste();
    await page.until('the box', `document.getElementById('paste').open`);
    assert.equal(await page.ev(`document.getElementById('paste-text').value`), '这一段');
    await sleep(200);
    assert.deepEqual(events('key'), []);
    await click('paste-close');
    await click('r-clip');
    await paste();
    await rig.next(A, { ev: 'clipboard', text: '这一段' });
  });

  await step('the keyboard of an iPhone covers the page and moves what is seen', async () => {
    // Heights and places as measured on one (Safari 27): the page keeps its size.
    const see = (height, top) => page.ev(`(() => {
      for (const [n, x] of [['height', ${height}], ['offsetTop', ${top}]]) if (x === null) delete visualViewport[n]; else Object.defineProperty(visualViewport, n, { get: () => x, configurable: true });
      visualViewport.dispatchEvent(new Event('resize'));
    })()`);
    const fits = async (height, top) => {
      const r = await page.spot('#row'), a = await page.spot('#area');
      assert.deepEqual([a.y, r.y + r.h], [top, top + height], 'from the top of what is seen, and the row at its end');
      const p = await page.ev(`(() => { const b = document.getElementById('pointer').getBoundingClientRect(); return b.top; })()`);
      assert.ok(p >= top - 24 && p <= r.y, `the pointer at ${p} is not between ${top} and ${r.y}`);
      return r;
    };
    await page.size(402, 714, { deviceScaleFactor: 1, mobile: true });
    await click('r-keyboard');
    await see(383, 289);
    assert.equal((await fits(383, 289)).h > 44, true);
    assert.ok(!(await hidden('row')));
    await see(714, 0);
    assert.ok(await hidden('row'), 'put away by the phone');
    assert.equal((await page.spot('#area')).y, 0);
    // Lying down.
    await see(null, null);
    await page.size(874, 292, { deviceScaleFactor: 1, mobile: true });
    await sleep(300);
    await click('r-keyboard');
    await see(110, 254);
    const r = await fits(110, 254);
    assert.ok(r.h < 40 && await page.ev(`getComputedStyle(document.getElementById('ball')).display`) === 'none', 'all the room for the picture');
    await shot('phone-lying-keys');
    // Turned with the keyboard open.
    await see(null, null);
    await page.size(402, 714, { deviceScaleFactor: 1, mobile: true });
    await sleep(200);
    if (await hidden('row')) await click('r-keyboard');
    await see(383, 0);
    await fits(383, 0);
    await click('row-hide');
    await see(null, null);
    await page.size(390, 844, { deviceScaleFactor: 1, mobile: true });
    await sleep(700);
  });

  await step('no field a phone would magnify the page for', async () => {
    assert.deepEqual(await page.ev(`[...document.querySelectorAll('input:not([type=checkbox], [type=radio], [type=file]), select, textarea')].filter(e => parseFloat(getComputedStyle(e).fontSize) < 16).map(e => e.id)`), []);
  });

  await step('no way to full screen, as on an iPhone: says what to do instead', async () => {
    const full = on => page.ev(`(${on} ? delete document.fullscreenEnabled : Object.defineProperty(document, 'fullscreenEnabled', { value: undefined, configurable: true }), window.dispatchEvent(new Event('resize')), [document.getElementById('r-full').hidden, document.getElementById('p-home').hidden])`);
    assert.deepEqual(await full(false), [true, false]);
    assert.deepEqual(await full(true), [false, true]);
  });

  await step('a keyboard that is connected to the phone', async () => {
    await page.key('keyDown', 'KeyA', 'a');
    await page.key('keyUp', 'KeyA', 'a');
    await rig.next(A, { ev: 'key', key: 0x1e, down: true });
    await rig.next(A, { ev: 'key', key: 0x1e, down: false });
  });

  await step('the panel changes nothing there; the round button moves', async () => {
    await sleep(600);
    rig.events.length = 0;
    for (let i = 0; i < 3; i++) { await page.tapOn('#ball'); await page.until('open', `document.getElementById('panel').open`); await page.tap([200, 60]); await page.until('closed', `!document.getElementById('panel').open`); }
    await sleep(900);
    assert.deepEqual(rig.events.filter(e => !['held', 'refresh'].includes(e.ev)), []);
    // Down by its head.
    await click('ball');
    const h = await page.spot('#p-head');
    await page.slide([[h.x + 180, h.y + 20]], [[h.x + 180, h.y + 140]]);
    await page.touch('touchEnd');
    await page.until('closed', `!document.getElementById('panel').open`);
    const b = await page.spot('#ball');
    await page.slide([[b.x + 24, b.y + 24]], [[70, 100]]);
    await page.touch('touchEnd');
    let to = await page.spot('#ball');
    assert.equal(to.x, 12);
    assert.ok(Math.abs(to.y - 76) < 8, JSON.stringify(to));
    assert.ok(!(await page.ev(`document.getElementById('panel').open`)), 'moving is not a click');
    await page.slide([[36, 100]], [[60, 840]]);
    await page.touch('touchEnd');
    await page.size(844, 390);
    await sleep(200);
    to = await page.spot('#ball');
    assert.ok(to.y + 48 <= 390 - 11 && to.y > 300, JSON.stringify(to));
    await page.size(390, 844);
    await page.until('faded', `document.getElementById('ball').classList.contains('idle')`, 5000);
  });

  await step('settings go at once', async () => {
    await click('ball');
    await pick('quality', 'best');
    await rig.next(A, { ev: 'option', quality: 4 });
    await pick('fps', '60');
    await rig.next(A, { ev: 'option', fps: 60 });
    await pick('slow', 'keep');
    await rig.next(A, { ev: 'option', keep: 2 });
    await page.ev(`document.querySelector('#p-details summary').click()`);
    await page.until('the numbers', `/VP9 · 1920×1080/.test(document.getElementById('p-list').textContent) && /[1-9]\\d* fps/.test(document.getElementById('p-list').textContent)`);
    await click('p-copy-details');
    const text = await page.until('the copy', `clip.texts.at(-1)`);
    assert.ok(text.includes('Windows · QRDesk 1.9.0') && !text.includes(A) && !text.includes('phone') && !text.includes('test-host'), text);
    await shot('phone-details');
    await click('p-close');
  });

  await step('the light: on, given back, taken again', async () => {
    assert.equal(await page.ev('lampsOn()'), 1);
    const hide = on => page.ev(`Object.defineProperty(document, 'hidden', { value: ${on}, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    await page.ev(`lamps.at(-1).release()`); // as the system does when the page goes away
    await hide(true);
    await hide(false);
    await page.until('on again', 'lampsOn() === 1');
    await click('p-awake');
    await page.until('off', 'lampsOn() === 0');
    await click('p-awake');
    await page.until('on', 'lampsOn() === 1');
    // Nobody touched it for long. The session may take that for a long silence and begin anew.
    await page.ev(`skip(600001)`);
    await hide(false);
    await page.until('off', 'lampsOn() === 0');
    await sleep(2000);
    await connected();
    assert.equal(await page.ev('lampsOn()'), 0);
    await page.touch('touchStart', [200, 700]);
    await page.touch('touchEnd');
    await page.until('on', 'lampsOn() === 1');
  });

  await step('watching only: nothing gets out, and a tap ends it', async () => {
    await connected();
    await click('r-watch');
    await rig.next(A, { ev: 'option', no_keyboard: 2 });
    await page.shown('r-tag');
    await shot('phone-watching');
    await nothing('while watching only', async () => {
      await page.tap([200, 700]);
      await page.tap([100, 700], [180, 700]);
      await page.slide([[100, 700]], [[200, 700]]);
      await page.touch('touchEnd');
      await page.key('keyDown', 'KeyA', 'a');
      await page.key('keyUp', 'KeyA', 'a');
      await page.ev(`pasteKey('secret')`);
      await page.ev(`(() => { const s = document.getElementById('r-special'); s.value = 'ctrl_alt_del'; s.dispatchEvent(new Event('change')); })()`);
      await click('t-hold');
      await page.slide([[100, 700]], [[200, 700]]);
      await page.touch('touchEnd');
    });
    // It comes back by itself, still watching.
    rig.tell(A, 'cut');
    const l = await rig.next(A, { ev: 'login' });
    assert.deepEqual([l.no_keyboard, l.fps, l.keep, l.quality], [2, 60, 2, 4]);
    await connected();
    await page.shown('r-tag');
    await page.tapOn('#r-tag');
    await rig.next(A, { ev: 'option', no_keyboard: 1 });
    await page.says('toast', '已恢复操作');
    await sleep(300);
    assert.equal(events('mouse').length, 0, 'the tap was not for the device');
    await page.tap([200, 700]);
    await rig.next(A, { ev: 'mouse', mask: LEFT | 2 });
    // Taken away by the other side looks different and cannot be tapped away.
    await click('r-watch');
    rig.tell(A, 'input', 'off');
    await page.shown('r-denied');
    assert.ok(await hidden('r-tag'));
    assert.ok(await page.ev(`document.getElementById('p-lock').disabled && document.getElementById('p-paste').disabled`));
    rig.tell(A, 'input', 'on');
    await page.shown('r-tag');
    await click('r-tag');
  });

  const put = text => page.ev(`(() => { const e = document.getElementById('paste-text'); e.value = ${JSON.stringify(text)}; e.dispatchEvent(new Event('input')); })()`);
  const off = id => page.ev(`document.getElementById('${id}').disabled`);
  await step('the box for pasting: there, or typed', async () => {
    await click('p-paste');
    await put('一段文字');
    await shot('phone-paste');
    await click('paste-there');
    await rig.next(A, { ev: 'clipboard', text: '一段文字' });
    await rig.next(A, { ev: 'key', key: 0x1d, down: true });
    await rig.next(A, { ev: 'key', key: 0x2f, down: true });
    await sleep(200);
    assert.equal(await page.ev(`document.getElementById('paste-text').value`), '');
    await click('p-paste');
    await put('x'.repeat(2001));
    assert.ok(await off('paste-type') && !(await off('paste-there')));
    await page.says('paste-why', '2,000');
    // Line breaks are asked about first.
    await put('ls\n' + 'y'.repeat(400));
    rig.events.length = 0;
    await click('paste-type');
    await page.says('ask-text', '会按 1 次回车');
    await page.ev(`document.querySelectorAll('#ask-buttons button')[1].click()`);
    await sleep(200);
    assert.equal(events('key').length, 0);
    await click('paste-type');
    await page.ev(`document.querySelector('#ask-buttons button').click()`);
    await rig.next(A, { ev: 'key', key: { text: 'ls' } });
    await rig.next(A, { ev: 'key', key: 0x1c, down: true });
    await page.says('r-typing-text', '/ 403');
    await click('r-typing-stop');
    await page.says('toast', '逐字输入已停止');
    await sleep(300);
    const n = events('key').length;
    await sleep(500);
    assert.equal(events('key').length, n);
    // Without the shared clipboard only typing is left.
    await click('r-clip');
    await click('p-paste');
    await put('text');
    assert.ok(await off('paste-there') && !(await off('paste-type')));
    await click('paste-close');
    await click('r-clip');
    // From the browser's own menu, without a shortcut.
    rig.events.length = 0;
    await page.ev(`(() => { const d = new DataTransfer(); d.setData('text/plain', 'by menu'); document.getElementById('stage').dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); })()`);
    await rig.next(A, { ev: 'clipboard', text: 'by menu' });
    await rig.next(A, { ev: 'key', key: 0x2f, down: false });
  });

  await step('a phone sends a file', async () => {
    await click('r-files');
    await page.says('f-to', '从这台平板 → ' + A); // Chrome says that it is a Mac, with fingers
    assert.equal(await page.ev(`document.querySelector('#ball-mark').textContent`), '');
    await page.ev(`(() => { const d = new DataTransfer(); d.items.add(new File(['photo'], '照片.jpg')); const i = document.getElementById('f-pick'); i.files = d.files; i.dispatchEvent(new Event('change')); })()`);
    await page.tapOn('#f-send');
    assert.equal((await rig.next(A, { ev: 'file' })).name, '照片.jpg');
    await page.until('the word', `document.getElementById('f-queue').textContent.includes('已存到')`);
    assert.ok(await page.ev(`document.getElementById('files').scrollWidth <= document.getElementById('files').clientWidth`));
    await shot('phone-files');
    await click('f-close');
  });

  const note = words => page.says('devices-note', words);
  await step('another app for a while: the picture comes back, the file is not taken for sent', async () => {
    // An iPhone ends the connections 8 s after its share sheet or another app came up, and takes the light.
    await click('r-files');
    rig.tell(A + '/f', 'stall', 'on');
    await sleep(50);
    await page.ev(`(() => { const d = new DataTransfer(); d.items.add(new File([new Uint8Array(5e6)], 'film.mp4')); const i = document.getElementById('f-pick'); i.files = d.files; i.dispatchEvent(new Event('change')); })()`);
    await click('f-send');
    await rig.next(A, { ev: 'offer' });
    const hide = on => page.ev(`Object.defineProperty(document, 'hidden', { value: ${on}, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    await hide(true);
    await page.ev(`lamps.at(-1).release()`);
    rig.events.length = 0;
    rig.tell(A, 'cut');
    rig.tell(A + '/f', 'cut');
    await page.until('noticed', `!document.getElementById('cover').hidden`);
    await hide(false);
    await rig.next(A, { ev: 'login' }, 10000);
    await connected();
    await page.until('the light', 'lampsOn() === 1');
    const says = await page.ev(`document.querySelector('#f-queue > li:last-child').textContent`);
    assert.ok(says.includes('文件没有传完') && says.includes('重试') && !says.includes('已存到'), says);
    await sleep(1000);
    assert.equal(events('ask_files').length, 0);
    await click('f-close');
  });

  await step('leaving and locking: only what the device confirms', async () => {
    rig.tell(A, 'lock', 'open');
    await click('p-lock');
    await page.says('ask-text', '没有锁上');
    await shot('phone-lock');
    rig.tell(A, 'lock', 'unknown');
    await page.ev(`document.querySelector('#ask-buttons button').click()`);
    await page.says('ask-text', '没能确认', 9000);
    // The connection goes in the middle: not a word of "locked", and it does not come back by itself.
    rig.tell(A, 'lock', 'silent');
    rig.events.length = 0;
    await page.ev(`document.querySelector('#ask-buttons button').click()`);
    await rig.next(A, { ev: 'lock' }, 9000);
    rig.tell(A, 'cut');
    await page.says('cover-text', '没能确认那台电脑已锁屏');
    await sleep(2500);
    assert.equal(events('login').length, 0);
    await page.ev(`document.getElementById('cover-ok').click()`);
    await connected();
    // Also while only watching.
    await click('r-watch');
    await click('p-lock');
    assert.equal((await rig.next(A, { ev: 'lock' })).taken, true);
    await page.shown('devices');
    await note('已锁屏并断开');
    await open(OLD);
    assert.ok(await hidden('r-tag'), 'watching only is over');
    await click('p-lock');
    await rig.next(OLD, { ev: 'key', key: 'LockScreen' });
    await page.shown('devices');
    await note('无法确认是否锁上');
    assert.equal(await page.ev('lampsOn()'), 0);
  });

  await step('Android: that letters are no words is learned, and known to the next connection', async () => {
    // Loaded anew, so that nothing is known; the page takes this Chrome for an iPad otherwise.
    await page.go(rig.origin + '/web/');
    await page.shown('devices');
    await page.ev(`Object.defineProperty(navigator, 'userAgent', { value: 'Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Mobile', configurable: true }); Object.defineProperty(navigator, 'maxTouchPoints', { value: 1, configurable: true })`);
    await open();
    const compose = async () => {
      rig.events.length = 0;
      await page.call('Input.imeSetComposition', { text: 'ni', selectionStart: 2, selectionEnd: 2 });
      await sleep(150);
    };
    await click('r-keyboard');
    await sleep(100);
    // Not known yet: English is composed as well, so the letters go before the key.
    await compose();
    await page.tap(await row('Tab'));
    await rig.next(A, { ev: 'key', key: { text: 'ni' } });
    await rig.next(A, { ev: 'key', key: 0x0f, down: false });
    await sleep(600);
    await compose();
    await page.call('Input.insertText', { text: '你' });
    await rig.next(A, { ev: 'key', key: { text: '你' } });
    rig.tell(A, 'cut');
    await rig.next(A, { ev: 'login' }, 10000);
    await connected();
    if (await hidden('row')) await click('r-keyboard');
    await sleep(100);
    await compose();
    await page.tap(await row('Tab'));
    await until('the word about it', () => page.ev(`!document.getElementById('toast').hidden && document.getElementById('toast').textContent.includes('请先选好词')`));
    assert.deepEqual(events('key'), []);
    await page.call('Input.insertText', { text: '你' });
    await rig.next(A, { ev: 'key', key: { text: '你' } });
    await click('row-hide');
    await click('p-leave');
    await page.shown('devices');
    await page.ev(`delete navigator.userAgent; delete navigator.maxTouchPoints`);
  });

  await step('four sizes: a button or one line, and room for the picture', async () => {
    for (const [w, h, small] of [[390, 844, true], [844, 390, true], [768, 1024, false], [1280, 800, false]]) {
      await page.size(w, h, { deviceScaleFactor: 1, mobile: w < 700 });
      await open();
      const s = await page.spot('#stage'), b = await page.spot('#bar');
      assert.equal(await hidden('bar'), small, `${w}x${h}`);
      if (small) assert.deepEqual([s.w, s.h], [w, h]);
      else {
        assert.ok(b.h < 66 && s.h === h - b.h, JSON.stringify(b));
        assert.ok(await page.ev(`[...document.getElementById('bar').children].every(e => e.hidden || e.getBoundingClientRect().right <= ${w})`), 'cut off');
        await shot('large-' + w);
        // Fingers are at home here as well.
        const l = await page.ev(`document.getElementById('r-keyboard').hidden`);
        assert.equal(l, false);
      }
      assert.ok(await page.ev('document.documentElement.scrollWidth') <= w);
      await click('p-leave');
      await page.shown('devices');
    }
  });

  await step('a keyboard and no mouse: in, to the bar, back, out', async () => {
    await page.call('Emulation.setTouchEmulationEnabled', { enabled: false });
    await page.call('Emulation.clearDeviceMetricsOverride');
    await page.go(rig.origin + '/web/');
    await open();
    const l = events('login').at(-1);
    assert.equal(l.pointer, 0, 'nothing about fingers');
    const focus = () => page.ev('document.activeElement.id');
    assert.equal(await focus(), 'keys');
    assert.ok(await hidden('r-keyboard'));
    await page.key('keyDown', 'ShiftLeft', 'Shift', 8, 16);
    await rig.next(A, { ev: 'key', key: 0x2a, down: true });
    const hop = () => page.key('rawKeyDown', 'KeyB', 'B', 11);
    await hop();
    await rig.next(A, { ev: 'key', key: 0x2a, down: false });
    assert.equal(await focus(), 'r-display');
    await page.key('keyUp', 'KeyB', 'B', 11);
    await hop();
    assert.equal(await focus(), 'keys');
    await hop();
    await page.key('keyDown', 'Escape', 'Escape', 0, 27);
    assert.equal(await focus(), 'keys');
    assert.equal(events('key', { key: 0x30 }).length, 0, 'the B stays here');
    // The panel keeps the keys to itself until it is closed.
    await page.ev(`document.getElementById('r-menu').focus()`);
    rig.events.length = 0;
    await page.key('keyDown', 'Enter', 'Enter', 0, 13);
    await page.call('Input.dispatchKeyEvent', { type: 'char', text: '\r' });
    await page.until('open', `document.getElementById('panel').open`);
    await page.key('keyDown', 'Escape', 'Escape', 0, 27);
    await page.until('back at the picture', `!document.getElementById('panel').open && document.activeElement.id === 'keys'`);
    assert.equal(events('key').length, 0);
    await page.ev(`document.getElementById('r-leave').focus()`);
    await page.key('keyDown', 'Enter', 'Enter', 0, 13);
    await page.call('Input.dispatchKeyEvent', { type: 'char', text: '\r' });
    await page.shown('devices');
  });

  assert.deepEqual(page.complaints, [], 'the browser had something to complain about');
  assert.deepEqual(rig.unexpected, [], 'the real device would have refused this');
}

let failed = false;
try {
  await run();
  console.log(`all ${passed} steps of the phone passed`);
} catch (e) {
  failed = true;
  console.error('FAILED', e);
  if (page) console.error('page:', page.complaints, await page.ev(`document.activeElement.id + ' | ' + document.body.innerText.slice(0, 500)`).catch(String));
  console.error('devices:', rig.log('host').slice(-1500), rig.events.slice(-15));
}
rig.stop(failed || has('--keep'));
setTimeout(() => process.exit(failed ? 1 : 0), 700);
