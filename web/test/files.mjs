// Files between the page and a computer (doc 71 §6): real server, real relay, a simulated device
// that is as strict as the real one.
//   node web/test/files.mjs <samples> [--show] [--keep] [--shots <directory>]
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { Rig, STAND_IN, sleep, until } from './rig.mjs';

const args = process.argv.slice(2), has = f => args.includes(f);
const shots = has('--shots') && args[args.indexOf('--shots') + 1];
const rig = new Rig(), A = '100000001', OLD = '100000002', F = A + '/f';
const NASTY = '<img src=x onerror=alert(1)>.txt';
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
const events = (ev, more = {}) => rig.events.filter(e => e.ev === ev && Object.entries(more).every(([k, v]) => e[k] === v));
const connected = () => page.until('connected', `document.getElementById('cover').hidden && document.getElementById('screen').width > 1 && !document.getElementById('remote').hidden`);
async function open(id = A) {
  await page.until('the button', `document.querySelector('#list button[data-id="${id}"]')?.ariaDisabled === 'false'`);
  await page.ev(`document.querySelector('#list button[data-id="${id}"]').click()`);
  await connected();
}
/** Chooses files as the system's dialog would: [name, size] each, content as `made`. */
const choose = (...list) => page.ev(`(() => {
  const d = new DataTransfer();
  for (const [name, n] of ${JSON.stringify(list)}) { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = i * 31 >> 3; d.items.add(new File([b], name)); }
  const i = document.getElementById('f-pick'); i.files = d.files; i.dispatchEvent(new Event('change'));
})()`);
const sum = b => createHash('sha256').update(b).digest('hex');
const made = n => sum(Uint8Array.from({ length: n }, (_, i) => i * 31 >> 3));
const content = n => sum(Uint8Array.from({ length: n }, (_, i) => i ^ (i >> 8) ^ (i >> 16)));
/** The lines of the queue. */
const queue = () => page.ev(`[...document.querySelectorAll('#f-queue > li')].map(l => l.querySelector('small').textContent)`);
const line = (n, words) => until(`line ${n} says ${words}`, async () => (await queue())[n]?.includes(words)).catch(async e => { throw new Error(`${e.message}; it says ${JSON.stringify(await queue())}`); });
const press = (n, word) => page.ev(`[...document.querySelectorAll('#f-queue > li')][${n}].querySelectorAll('button').forEach(b => { if (b.textContent === ${JSON.stringify(word)}) b.click(); })`, true);
const empty = () => page.ev(`(() => { for (let b; b = [...document.querySelectorAll('#f-queue button')].find(b => b.textContent === '移除');) b.click(); })()`);
const answer = i => page.ev(`document.querySelectorAll('#ask-buttons button')[${i}].click()`);

async function run() {
  await rig.start({ [A]: 'open', [OLD]: 'older' }, args[0], { QRD_WEB_CONNECT_PER_MIN: '100', QRD_WEB_FILES_MB_PER_DAY: '60' });
  const code = rig.account('sender', [A, OLD]);
  await rig.browser(has('--show'));
  page = await rig.page();
  await page.call('Page.addScriptToEvaluateOnNewDocument', { source: STAND_IN + `
    window.saved = [];
    { const real = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function () { if (this.download) saved.push([this.href, this.download]); else real.call(this); }; }
    { const real = fetch; window.fetch = async (url, o) => { const r = await real(url, o); if (window.noFiles && url === '/web/api/me') { const j = await r.json(); j.files = false; return new Response(JSON.stringify(j)); } return r; }; }
    { const real = URL.createObjectURL; window.blobs = {}; URL.createObjectURL = b => { const u = real.call(URL, b); blobs[u] = b; return u; }; }` });
  await page.go(rig.origin + '/web/');
  await page.shown('login');
  if (await page.ev('document.documentElement.lang') === 'en') await click('lang');
  await page.enter('sender', code);

  await step('only where the server, the device and the session allow it', async () => {
    await open(OLD);
    assert.ok(await hidden('r-files'), 'an older device');
    rig.tell(OLD, 'allowed', 'on');
    await sleep(300);
    assert.ok(await hidden('r-files'), 'it had to say so at the login');
    await click('r-leave');
    await page.shown('devices');
    await open();
    await page.shown('r-files');
    rig.tell(A, 'allowed', 'off');
    await page.until('gone', `document.getElementById('r-files').hidden`);
    rig.tell(A, 'allowed', 'on');
    await page.shown('r-files');
    rig.tell(A, 'input', 'off');
    await page.until('gone', `document.getElementById('r-files').hidden`);
    rig.tell(A, 'input', 'on');
    await page.shown('r-files');
    await click('r-watch');
    await page.until('gone', `document.getElementById('r-files').hidden`);
    await click('r-watch');
    await page.shown('r-files');
    // The server's switch is off.
    await page.call('Page.addScriptToEvaluateOnNewDocument', { source: 'window.noFiles = sessionStorage.noFiles' });
    await page.ev(`sessionStorage.noFiles = '1'`);
    await page.go(rig.origin + '/web/');
    await open();
    await page.shown('r-special');
    assert.ok(await hidden('r-files'), 'the server does not offer it');
    await page.ev(`delete sessionStorage.noFiles`);
    await page.go(rig.origin + '/web/');
    await open();
    await page.shown('r-files');
    assert.equal(events('ask_files').length, 0);
  });

  await step('files go there: where to is said first', async () => {
    await page.ev(`autos.length = 0`);
    await click('r-files');
    await page.says('f-to', '从这台电脑 → ' + A);
    await choose(['图 1.png', 3_000_000], [NASTY, 100_000], ['empty', 0]);
    await page.says('f-send', '开始发送（3 个，共 3.0 MB）');
    assert.equal(events('ask_files').length, 0, 'nothing goes before that');
    await shot('files-chosen');
    await click('f-send');
    for (const [name, size] of [['图 1.png', 3_000_000], [NASTY, 100_000], ['empty', 0]]) {
      const e = await rig.next(A, { ev: 'file' });
      assert.deepEqual([e.name, e.size, e.sum], [name, size, made(size)]);
    }
    await line(0, `已存到 ${A} 的 Received：图 1 (1).png`);
    await line(1, '<img src=x onerror=alert(1)> (1).txt');
    await line(2, 'empty (1).bin');
    assert.equal(await page.ev(`document.querySelectorAll('#files img').length`), 0);
    assert.deepEqual(await page.ev('autos'), [true], 'one connection for all, and nobody asked for it by hand');
    await shot('files-sent');
    await empty();
  });

  await step('the picture and the input go on meanwhile', async () => {
    await choose(['large', 12_000_000]);
    await page.ev(`document.getElementById('files').close()`);
    // The close button, a click outside and this are the same thing.
    await click('f-send');
    await rig.next(A, { ev: 'offer' });
    await page.key('keyDown', 'KeyA', 'a');
    await page.key('keyUp', 'KeyA', 'a');
    await rig.next(A, { ev: 'key', key: 0x1e, down: false }, 1000);
    assert.equal((await rig.next(A, { ev: 'file' }, 60000)).sum, made(12_000_000));
    assert.equal(await page.ev('document.activeElement.id'), 'keys');
    await click('r-files');
    await empty();
  });

  await step('many small ones, no faster than the device takes them', async () => {
    await choose(...Array.from({ length: 70 }, (_, i) => ['f' + i, 1]));
    await click('f-send');
    await until('all of them', () => events('file').length === 70, 30000);
    await line(69, '已存到');
    await empty();
  });

  await step('refusals have words; another try', async () => {
    for (const [code, words] of [['no_space', '空间不够'], ['locked', '锁着屏幕'], ['paused', '管理员确认窗口'], ['too_many', '这一小时'], ['bad_name', '文件名不能用'], ['<b>x', '没有传成']]) {
      rig.tell(F, 'refuse', code);
      await sleep(50);
      await choose(['a', 5], ['b', 5]);
      await click('f-send');
      await line(0, words);
      await line(1, '已存到');
      assert.equal((await rig.next(A, { ev: 'file' })).name, 'b', 'the others go on');
      if (code === 'no_space') {
        await press(0, '重试');
        await rig.next(A, { ev: 'file', name: 'a' });
        await line(0, '已存到');
      }
      await empty();
    }
  });

  await step('cancelling one; the device ends one', async () => {
    rig.tell(F, 'stall', 'on');
    await sleep(50);
    await choose(['a', 5_000_000], ['b', 5]);
    await click('f-send');
    await rig.next(A, { ev: 'offer' });
    await line(0, '正在发送');
    await press(0, '取消');
    assert.equal((await rig.next(A, { ev: 'cancel' })).known, true);
    await line(0, '已取消');
    rig.tell(F, 'stall', 'off');
    await rig.next(A, { ev: 'file', name: 'b' });
    await empty();
    rig.tell(F, 'stall', 'on');
    await sleep(50);
    await choose(['c', 5_000_000]);
    await click('f-send');
    await rig.next(A, { ev: 'offer' });
    rig.tell(F, 'file_end', 'locked');
    await line(0, '锁着屏幕');
    rig.tell(F, 'stall', 'off');
    await press(0, '重试');
    await line(0, '已存到');
    await empty();
  });

  const start = async () => {
    rig.tell(F, 'stall', 'on');
    await sleep(50);
    rig.events.length = 0;
    await choose(['a', 5_000_000], ['b', 5]);
    await click('f-send');
    await rig.next(A, { ev: 'offer' });
  };
  await step('the connection breaks: said, and nothing starts anew by itself', async () => {
    await start();
    rig.tell(F, 'cut');
    await line(0, '连接断开');
    await line(1, '连接断开');
    await sleep(1500);
    assert.equal(events('ask_files').length, 0);
    await connected();
    await click('f-again');
    await rig.next(A, { ev: 'file', name: 'a' });
    await rig.next(A, { ev: 'file', name: 'b' });
    await line(1, '已存到');
    await empty();
  });

  await step('all of it went out, only the answer is missing: not said to have failed', async () => {
    await choose(['x', 1]);
    await click('f-send');
    await rig.next(A, { ev: 'file' });
    await empty();
    rig.tell(F, 'mute', 'on');
    await sleep(50);
    await choose(['whole', 100_000], ['b', 5]);
    await click('f-send');
    await rig.next(A, { ev: 'file', name: 'whole' });
    await sleep(200);
    rig.tell(F, 'cut');
    await line(0, '可能已经存好');
    await line(1, '连接断开');
    assert.ok(await hidden('f-again'), 'not again with all the others');
    rig.tell(F, 'mute', 'off');
    await press(0, '重试');
    await rig.next(A, { ev: 'file', name: 'whole' });
    await line(0, '已存到');
    await empty();
  });

  await step('a slow read that comes after another try: not one wrong byte', async () => {
    // The fourth block hangs, as a photo that is still in the cloud. No two blocks are alike.
    const size = 1_000_000;
    await page.ev(`(() => {
      const real = Blob.prototype.arrayBuffer;
      window.wait = 4; window.slow = null;
      Blob.prototype.arrayBuffer = async function () { const b = await real.call(this); if (--wait === 0) await new Promise(r => { slow = r; }); return b; };
      const b = new Uint8Array(${size}); for (let i = 0; i < b.length; i++) b[i] = i ^ i >> 8 ^ i >> 16;
      const d = new DataTransfer(); d.items.add(new File([b], 'photo'));
      const i = document.getElementById('f-pick'); i.files = d.files; i.dispatchEvent(new Event('change'));
    })()`);
    for (const how of ['cancel', 'cut']) {
      if (how === 'cancel') await click('f-send'); else { await page.ev(`wait = 4; slow = null`); await press(0, '重试'); }
      await page.until('it hangs', 'slow !== null');
      if (how === 'cancel') { await press(0, '取消'); await line(0, '已取消'); } else { rig.tell(F, 'cut'); await line(0, '连接断开'); }
      rig.events.length = 0;
      // The new try waits for a block of its own when the old one comes.
      await page.ev(`window.old = slow; slow = null; wait = 2`);
      await press(0, '重试');
      await page.until('it hangs again', 'slow !== null');
      await page.ev('old()');
      await sleep(300);
      await page.ev('slow()');
      assert.equal((await rig.next(A, { ev: 'file' })).sum, content(size), how);
      await line(0, '已存到');
      if (how === 'cancel') {
        await empty();
        await page.ev(`(() => { const b = new Uint8Array(${size}); for (let i = 0; i < b.length; i++) b[i] = i ^ i >> 8 ^ i >> 16; const d = new DataTransfer(); d.items.add(new File([b], 'photo')); const i = document.getElementById('f-pick'); i.files = d.files; i.dispatchEvent(new Event('change')); })()`);
        rig.tell(F, 'refuse', 'no_space');
        await sleep(50);
        await click('f-send');
        await line(0, '空间不够');
      }
    }
    await empty();
  });

  await step('interrupted with the panel closed: said when the picture is back, and marked', async () => {
    for (const first of [A, F]) {
      await start();
      await page.ev(`document.getElementById('files').close(); document.getElementById('toast').hidden = true`);
      rig.tell(first, 'cut');
      if (first === A) await rig.next(A, { ev: 'login' }, 20000);
      await connected();
      await page.until('the word', `!document.getElementById('toast').hidden && document.getElementById('toast').textContent.includes('没有传完')`);
      assert.ok(await page.ev(`document.getElementById('r-files').classList.contains('missed')`));
      await click('r-files');
      assert.ok(!(await page.ev(`document.getElementById('r-files').classList.contains('missed')`)));
      await line(0, '没有传完');
      rig.tell(F, 'stall', 'off');
      await empty();
    }
  });

  await step('the session with the screen ends: so do the files, and they stay ended', async () => {
    await start();
    rig.tell(A, 'cut');
    await line(0, '断开，文件没有传完'); // whoever notices first
    await rig.next(A, { ev: 'login' }, 20000);
    await connected();
    await sleep(1000);
    assert.equal(events('ask_files').length, 0);
    await page.shown('r-files');
    await click('f-again');
    await rig.next(A, { ev: 'file', name: 'b' });
    await empty();
  });

  await step('rights taken away in the middle', async () => {
    for (const [on, off, words] of [['input', 'off', '没有操作权限'], ['allowed', 'off', '没有允许从浏览器传文件']]) {
      await choose(['x', 1]);
      await click('f-send');
      await rig.next(A, { ev: 'file' });
      await start();
      rig.tell(A, on, off);
      await line(1, words);
      await rig.next(A, { ev: 'close' });
      await sleep(300);
      assert.ok(await hidden('r-files'));
      rig.events.length = 0;
      await press(1, '重试');
      await line(1, words);
      assert.equal(events('ask_files').length, 0);
      rig.tell(A, on, 'on');
      await page.shown('r-files');
      await empty();
    }
  });

  await step('the device ends it: the same words, whichever connection tells first', async () => {
    const LINK_OVER = 'the session with the screen has ended';
    // What each connection is told, [screen, files], and whether the session with the screen goes on.
    const cases = [
      ['没有允许从浏览器传文件', ['allowed', 'off'], ['close', 'off'], true],
      ['断开了连接，文件没有传完', ['allowed', 'off'], ['close', 'Closed manually by the peer'], true],
      ['管理台断开了连接', ['allowed', 'off'], ['close', 'Closed manually by web console'], true],
      ['没有操作权限', ['allowed', 'off'], ['close', 'view_only'], true],
      ['停止了共享', ['close', 'Sharing was stopped manually on the remote device'], ['close', 'Sharing was stopped manually on the remote device'], false],
      ['停止了共享', ['close', 'Sharing was stopped manually on the remote device'], ['close', LINK_OVER], false],
      ['管理台断开了连接', ['close', 'Closed manually by web console'], ['close', LINK_OVER], false],
      ['关闭了浏览器控制', ['close', 'Browser control is turned off on this device'], ['close', LINK_OVER], false],
    ];
    // One goes first, so that there is a connection to hold up.
    const begin = async () => {
      await choose(['x', 1]);
      await click('f-send');
      await rig.next(A, { ev: 'file' });
      await start();
    };
    const both = async (words, [first, a], [second, b], pause) => {
      await begin();
      rig.tell(first, ...a);
      await sleep(pause);
      // It may be closed already: the page ends the files with the session.
      if (second !== F || await page.ev(`!!document.querySelector('#f-queue progress')`)) rig.tell(second, ...b);
      await line(1, words);
      await line(2, words);
      await page.says('f-note', words);
    };
    for (const [words, a, f, stays] of cases) {
      for (const [x, y] of [[[A, a], [F, f]], [[F, f], [A, a]]]) {
        await both(words, x, y, 300);
        await sleep(1800); // nothing puts other words there afterwards
        await line(1, words);
        await page.says('f-note', words);
        if (stays) rig.tell(A, 'allowed', 'on');
        else {
          await page.ev(`document.getElementById('files').close(); document.getElementById('cover-ok').click()`);
          await rig.next(A, { ev: 'login' }, 20000);
          await connected();
        }
        await page.shown('r-files');
        await empty();
      }
    }
    // Only the session with the screen says so, and the files hear nothing: a little later.
    await begin();
    rig.tell(A, 'allowed', 'off');
    await line(1, '没有允许从浏览器传文件');
    rig.tell(A, 'allowed', 'on');
    await page.shown('r-files');
    // The next files begin without the old word.
    await empty();
    await choose(['x', 1]);
    assert.notEqual(await page.ev(`document.getElementById('f-note').textContent`), '');
    await click('f-send');
    assert.equal(await page.ev(`document.getElementById('f-note').textContent`), '');
    await line(0, '已存到');
    await empty();
  });

  await step('leaving and watching only ask first while files move', async () => {
    await choose(['x', 1]);
    await click('f-send');
    await rig.next(A, { ev: 'file' });
    await start();
    await page.ev(`document.getElementById('files').close()`);
    for (const b of ['r-leave', 'r-watch', 'p-lock']) {
      await click(b);
      await page.says('ask-text', '没有传完');
      await answer(1);
      await sleep(100);
      assert.deepEqual([await hidden('remote'), await hidden('r-files'), events('lock').length], [false, false, 0]);
    }
    assert.equal(await page.ev(`(() => { const e = new Event('beforeunload', { cancelable: true }); dispatchEvent(e); return e.defaultPrevented; })()`), true);
    await click('r-watch');
    await page.until('the question', `document.getElementById('ask').open`);
    await answer(0);
    // Over two connections, so in any order.
    await until('both', () => events('close').length && events('option', { no_keyboard: 2 }).length);
    await click('r-watch');
    await click('r-files');
    await line(1, '没有操作权限');
    await empty();
  });

  await step('the device or the server says no to the connection', async () => {
    await page.ev(`document.getElementById('files').close()`);
    await click('r-leave');
    await page.shown('devices');
    await open();
    await click('r-files');
    rig.tell(A, 'refuse', 'locked');
    await sleep(50);
    await choose(['x', 1]);
    await click('f-send');
    await line(0, '锁着屏幕');
    for (const [code, words] of [['files_off', '服务器没有开启传文件'], ['no_session', '画面连接已断开'], ['rate_limited', '请求太多'], ['anything', '连接断开']]) {
      await page.ev(`{ const real = fetch; window.fetch = (u, o) => { if (!u.endsWith('connect')) return real(u, o); window.fetch = real; return Promise.resolve(new Response('{"error":"${code}"}', { status: 403 })); }; }`);
      await press(0, '重试');
      await line(0, words);
    }
    await press(0, '重试');
    await line(0, '已存到');
    await empty();
  });

  const listed = () => page.ev(`[...document.querySelectorAll('#f-list li')].map(l => l.querySelector('b').textContent)`);
  const fetchIt = name => page.ev(`[...document.querySelectorAll('#f-list li')].find(l => l.querySelector('b').textContent === ${JSON.stringify(name)}).querySelector('button').click()`);
  await step('a device that only takes files: not a word about fetching', async () => {
    // All steps up to here were with such a one.
    await choose(['照片.jpg', 200_000]);
    await click('f-send');
    await line(0, '已存到');
    const seen = await page.ev(`document.getElementById('files').innerText`);
    for (const w of ['取回', 'To browser', '刷新', '打开这个文件夹', '没有列出', '保存位置']) assert.ok(!seen.includes(w), `${w} in ${seen}`);
    for (const w of ['传文件', '发到电脑', 'Received', '选择照片或文件', '传送时请不要']) assert.ok(seen.includes(w), `${w} not in ${seen}`);
    assert.deepEqual(await page.ev(`[...document.querySelectorAll('#files button, #files section')].filter(b => b.offsetParent).map(b => b.id || b.textContent.trim()).filter(x => /f-(get|refresh|folder)/.test(x))`), []);
    assert.deepEqual([events('list'), events('folder'), rig.unexpected], [[], [], []]);
    await shot('files-only-there');
    await empty();
    // One that gives them as well says so at the login.
    rig.tell(A, 'gives', 'on');
    await page.ev(`document.getElementById('files').close()`);
    await click('r-leave');
    await page.shown('devices');
    await open();
    await click('r-files');
    await page.shown('f-get');
  });

  await step('files come from there, and are saved by a click only', async () => {
    await page.says('f-list-note', 'To browser');
    await click('f-folder');
    await rig.next(A, { ev: 'folder', which: 2 });
    await click('f-refresh');
    await rig.next(A, { ev: 'list' });
    await page.says('f-list-note', '把文件放进');
    for (const f of ['9000000 大文件.bin', '40 x.html', '0 empty', '3000 ../../' + NASTY, '300000000 huge']) rig.tell(A, 'put', f);
    await sleep(100);
    await click('f-refresh');
    await until('the list', async () => (await listed()).length === 5);
    assert.deepEqual(await listed(), ['大文件.bin', 'x.html', 'empty', NASTY, 'huge']);
    await page.says('f-list-note', '有 2 个没有列出');
    await shot('files-list');
    for (const n of ['大文件.bin', 'x.html', 'empty', NASTY, 'huge']) await fetchIt(n);
    await line(3, '已取回，还没有保存');
    await line(4, '文件太大');
    assert.deepEqual(await page.ev('saved'), []);
    for (const i of [0, 1, 2, 3]) await press(i, '保存到这台设备');
    const all = await page.ev(`Promise.all(saved.map(async ([u, name]) => [name, blobs[u].type, blobs[u].size, [...new Uint8Array(await crypto.subtle.digest('SHA-256', await blobs[u].arrayBuffer()))].map(x => x.toString(16).padStart(2, '0')).join('')]))`);
    assert.deepEqual(all, [['大文件.bin', 9_000_000], ['x.html', 40], ['empty', 0], [NASTY, 3000]].map(([n, size]) => [n, 'application/octet-stream', size, content(size)]));
    assert.equal(await page.ev(`document.querySelectorAll('#files img').length`), 0);
    await shot('files-fetched');
    await empty();
  });

  await step('one that is gone meanwhile; a stop; what is not saved is asked about', async () => {
    rig.tell(A, 'take_away', 'empty');
    await sleep(50);
    await fetchIt('empty');
    await line(0, '文件已变化');
    rig.tell(F, 'stall', 'on');
    await sleep(50);
    await fetchIt('大文件.bin');
    await line(1, '正在取回');
    rig.tell(F, 'cut');
    await line(1, '连接断开');
    // Its number is no longer good, so it is looked for in a new list.
    await press(1, '重试');
    await line(1, '已取回');
    await page.ev(`document.getElementById('files').close()`);
    await click('r-leave');
    await page.says('ask-text', '还没有保存');
    await answer(1);
    await click('r-files');
    await empty();
  });

  await step('the day’s limit of the server', async () => {
    await choose(['much', 70_000_000]);
    await click('f-send');
    await until('the limit', async () => (await queue())[0]?.includes('今天的传送量已用完'), 60000);
    await connected();
    await empty();
  });

  assert.deepEqual(page.complaints, [], 'the browser had something to complain about');
  assert.deepEqual(rig.unexpected, [], 'the real device would have refused this');
}

let failed = false;
try {
  await run();
  console.log(`all ${passed} steps about files passed`);
} catch (e) {
  failed = true;
  console.error('FAILED', e);
  if (page) console.error('page:', page.complaints, await page.ev(`document.activeElement.id + ' | ' + document.getElementById('files').innerText + document.getElementById('cover-text').innerText`).catch(String));
  console.error('devices:', rig.log('host').slice(-1500), rig.events.slice(-15));
}
rig.stop(failed || has('--keep'));
setTimeout(() => process.exit(failed ? 1 : 0), 700);
