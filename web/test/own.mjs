// An ordinary account replaces its own phone and recovery codes in the page (doc 86a §4). Apart from
// page.mjs because the server takes 20 passwords in five minutes from one address.
//   node web/test/own.mjs <samples> [--shots <directory>]
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { PASS, Rig, totp } from './rig.mjs';

const args = process.argv.slice(2), shots = args.includes('--shots') && args[args.indexOf('--shots') + 1];
const rig = new Rig();
let page;

async function shot(name) {
  if (shots) writeFileSync(`${shots}/${name}.png`, Buffer.from((await page.call('Page.captureScreenshot')).data, 'base64'));
}

/** Two-step verification for a new account, without the page. */
async function enrol(name) {
  const post = (path, body) => page.ev(`fetch('/web/api/${path}', { method: 'POST', headers: { 'content-type': 'application/json' }, body: ${JSON.stringify(JSON.stringify(body))} }).then(r => r.json())`);
  const who = { username: name, password: PASS, bind_code: rig.account(name, []) };
  const { secret } = await post('totp/bind', who);
  return (await post('totp/confirm', { ...who, code: totp(secret) })).recovery;
}

async function signIn(name, recovery) {
  await page.shown('login');
  await page.fill({ user: name, pass: PASS }, 'login-form');
  await page.shown('second');
  await page.ev(`document.getElementById('use-recovery').click()`);
  await page.fill({ code: recovery.shift() }, 'login-form');
  await page.shown('devices');
}

try {
  await rig.start({}, args[0]);
  await rig.browser();
  page = await rig.page();
  await page.call('Emulation.setLocaleOverride', { locale: 'zh-CN' });
  await page.call('Page.addScriptToEvaluateOnNewDocument', { source: `Object.defineProperty(navigator, 'language', { get: () => 'zh-CN' });` });
  await page.go(rig.origin + '/web/');
  await page.shown('login');
  const name = 'moving', codes = await enrol(name);
  await signIn(name, codes);
  const own = async (what, code) => {
    await page.ev(`document.getElementById('to-own').click()`);
    await page.shown('own');
    await page.ev(`document.querySelector('[name=own-what][value=${what}]').click(); document.getElementById('own-other').click()`);
    await page.fill({ 'own-pass': PASS, 'own-code': code }, 'own-form');
  };
  await page.size(360, 780);
  await own('begin', 'AAAA-BBBB');
  await page.says('own-error', '验证码不对');
  await shot('own');
  const fits = () => page.ev(`document.documentElement.scrollWidth <= innerWidth`);
  assert.ok(await fits());
  // Begun and left: nothing has changed, and the sign-in is still there.
  await page.fill({ 'own-pass': PASS, 'own-code': codes.shift() }, 'own-form');
  await page.shown('secret-box');
  assert.ok(await fits() && await page.ev(`document.getElementById('bind-who').hidden`));
  await shot('own-scan');
  await page.ev(`document.getElementById('to-login').click()`);
  await page.shown('devices');
  await own('begin', codes.shift());
  await page.shown('secret-box');
  const key = await page.text('secret');
  await page.fill({ 'bind-totp': '000000' }, 'bind-form');
  await page.says('bind-error', '验证码不对');
  await page.fill({ 'bind-totp': totp(key) }, 'bind-form');
  await page.shown('recovery-box');
  const fresh = (await page.text('recovery')).split('\n');
  // Every sign-in ended with the old phone.
  assert.ok(await page.ev(`document.getElementById('logout').hidden`));
  await page.ev(`document.getElementById('to-login').click()`);
  await page.fill({ user: name, pass: PASS }, 'login-form');
  await page.shown('second');
  await page.fill({ code: totp(key, 1) }, 'login-form');
  await page.shown('devices');
  await own('recovery', fresh[0]);
  await page.shown('own-done');
  assert.equal((await page.text('own-codes')).split('\n').length, 10);
  await shot('own-codes');
  await page.ev(`document.getElementById('own-back').click()`);
  await page.shown('devices');
  assert.equal(await page.text('own-codes'), '');
  await page.ev(`document.getElementById('logout').click()`);
  await page.shown('login');
  // A sign-in code from an admin has its own field, under its own name.
  await page.fill({ user: name, pass: PASS }, 'login-form');
  await page.shown('second');
  await page.ev(`window.real = fetch; window.sent = ''; window.fetch = (u, o) => { sent = o.body; return real(u, o); }; document.getElementById('use-temp').click()`);
  await page.fill({ code: 'AAAA-BBBB' }, 'login-form');
  await page.says('login-error', '验证码不对');
  assert.equal(JSON.parse(await page.ev('sent')).temp, 'AAAA-BBBB');
  await page.ev(`window.fetch = real; location.reload()`);
  await page.shown('login');
  assert.deepEqual(page.complaints, []);
  console.log('own: ok');
} catch (e) {
  console.error('FAILED', e, page && await page.ev(`document.body.innerText`).catch(() => ''));
  process.exitCode = 1;
} finally {
  rig.stop();
}
