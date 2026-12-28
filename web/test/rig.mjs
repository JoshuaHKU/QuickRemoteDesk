// What the browser test stands on: the real server and relay on loopback, simulated devices, and
// a Chrome of its own with a throw-away profile, driven over its debugging port. Everything lives
// in one temporary directory. Nothing here touches the clipboard or the browser of the user.
import { execFileSync, spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CHROME = process.env.CHROME || (process.platform === 'darwin' ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' : 'google-chrome');
export const HOST = 'control.example.test';
export const PASS = 'correct horse battery';
export const sleep = ms => new Promise(r => setTimeout(r, ms));

export async function until(what, f, ms = 15000) {
  for (const end = Date.now() + ms; ;) {
    const x = await f();
    if (x) return x;
    if (Date.now() > end) throw new Error('timed out: ' + what);
    await sleep(30);
  }
}

const isFree = p => new Promise(r => { const s = createServer().once('error', () => r(false)); s.listen(p, '127.0.0.1', () => s.close(() => r(true))); });

const answers = p => new Promise(r => { const s = connect(p, '127.0.0.1', () => { s.destroy(); r(true); }).once('error', () => r(false)); });

export function totp(secret, ahead = 0) {
  let bits = '';
  for (const c of secret.replace(/[\s=]/g, '')) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const m = Buffer.alloc(8);
  m.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + ahead));
  const h = createHmac('sha1', key).update(m).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

/** Between the browser and the server: `paused` lets nothing through, `rate` is bytes per second towards the browser. */
class Link {
  paused = false;
  rate = 0;

  async listen(port, to) {
    this.server = createServer(c => {
      const s = connect(to, '127.0.0.1');
      this.pass(c, s, false);
      this.pass(s, c, true);
    });
    await new Promise(r => this.server.listen(port, '127.0.0.1', r));
  }

  async pass(from, to, down) {
    from.on('error', () => {});
    try {
      for await (const all of from) {
        for (let i = 0; i < all.length;) {
          const n = down && this.rate ? Math.max(1, Math.round(this.rate / 20)) : all.length;
          while (this.paused) await sleep(20);
          if (!to.write(all.subarray(i, i + n))) await new Promise(r => { to.once('drain', r); to.once('close', r); });
          i += n;
          if (down && this.rate) await sleep(50);
        }
      }
      to.end();
    } catch { to.destroy(); }
  }
}

/** The clipboard of this computer is left alone: a stand-in takes the page's writes. */
export const STAND_IN = `
  window.clip = { fail: false, texts: [] };
  { const every = setInterval; window.setInterval = (f, ms) => { if (ms === 15000) window.pollNow = f; return every(f, ms); }; }
  { const real = performance.now.bind(performance); let more = 0; performance.now = () => real() + more; window.skip = ms => { more += ms; }; }
  { const real = fetch; window.autos = []; window.fetch = (url, o) => { if (url === '/web/api/connect') autos.push(JSON.parse(o.body).auto === true); return real(url, o); }; }
  // Decoders that stop without an error: 'queue' keeps the frames waiting, 'swallow' takes them; neither gives a picture.
  window.stop = ''; window.stopped = [];
  if (window.VideoDecoder) window.VideoDecoder = new Proxy(VideoDecoder, { construct(T, a) {
    if (!stop) return new T(...a);
    const mode = stop, d = { state: 'configured', decodeQueueSize: 0, configure() {}, close() { d.state = 'closed'; },
      decode() { if (mode === 'queue') d.decodeQueueSize++; else setTimeout(() => d.ondequeue?.()); } };
    stopped.push(d);
    return d;
  } });
  if (navigator.clipboard) Object.defineProperty(navigator.clipboard, 'writeText', { value: async t => { if (clip.fail) throw new DOMException('no', 'NotAllowedError'); clip.texts.push(t); } });
  addEventListener('securitypolicyviolation', e => console.error('policy: ' + e.violatedDirective + ' ' + e.blockedURI));
  window.pasteKey = (text, init = { code: 'KeyV', key: 'v', metaKey: ${process.platform === 'darwin'}, ctrlKey: ${process.platform !== 'darwin'} }) => {
    const k = document.getElementById('keys'), d = new DataTransfer();
    d.setData('text/plain', text);
    k.dispatchEvent(new KeyboardEvent('keydown', { ...init, bubbles: true, cancelable: true }));
    k.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true }));
    k.dispatchEvent(new KeyboardEvent('keyup', { ...init, bubbles: true }));
  };`;

export class Rig {
  link = new Link();
  children = [];
  /** What the real device would have refused; must stay empty. */
  unexpected = [];
  /** Frame rates the page asked for, with the time. */
  rates = [];
  dir = mkdtempSync(join(tmpdir(), 'qrd-web-'));

  run(cmd, args, name, more = {}) {
    const out = openSync(join(this.dir, name + '.log'), 'a');
    const c = spawn(cmd, args, { cwd: this.dir, stdio: ['ignore', out, out], ...more });
    closeSync(out);
    this.children.push(c);
    return c;
  }

  log(name) { try { return readFileSync(join(this.dir, name + '.log'), 'utf8'); } catch { return ''; } }

  /** `devices`: { id: kind }, `samples`: directory made by samples.sh, `more`: settings of the server. */
  async start(devices, samples, more = {}) {
    let base;
    do base = 20000 + Math.floor(Math.random() * 2900) * 10; while (!(await Promise.all([0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(i => isFree(base + i)))).every(Boolean));
    const port = this.port = base + 2, bin = join(ROOT, 'server/target/debug/');
    this.web = port + 6;
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=' + HOST,
      '-addext', 'subjectAltName=DNS:' + HOST, '-keyout', 'web.key', '-out', 'web.pem'], { cwd: this.dir, stdio: 'ignore' });
    this.env = {
      ...process.env, QRD_SECRET_KEY: join(this.dir, 'secret.key'), QRD_PLAIN_API: 'full', QRD_TLS_DIR: join(this.dir, 'tls'), QRD_BACKUP_DIR: join(this.dir, 'backup'),
      QRD_WEB: 'Y', QRD_WEB_FILES: 'Y', QRD_WEB_HOST: HOST, QRD_WEB_PORT: String(this.web), QRD_WEB_TLS_CERT: join(this.dir, 'web.pem'), QRD_WEB_TLS_KEY: join(this.dir, 'web.key'), ...more,
    };
    this.serve = () => { this.server = this.run(bin + 'QRDeskServer', ['-p', String(port), '-b', '127.0.0.1', '-r', `127.0.0.1:${port + 1}`], 'server', { env: this.env }); };
    this.serve();
    const file = join(this.dir, 'id_ed25519.pub');
    await until('the key of the server', () => existsSync(file) && readFileSync(file, 'utf8').length >= 44);
    this.key = readFileSync(file, 'utf8').trim();
    this.run(bin + 'QRDeskRelay', ['-p', String(port + 1), '-b', '127.0.0.1', '-k', this.key], 'relay', { env: this.env });
    for (const p of [port, port + 1, port - 2, this.web]) await until('port ' + p, () => answers(p));

    this.events = [];
    const h = this.host = spawn(join(ROOT, 'web/native/target/debug/testhost'), [String(port), this.key, samples, ...Object.entries(devices).map(([i, k]) => `${i}=${k}`)],
      { stdio: ['pipe', 'pipe', openSync(join(this.dir, 'host.log'), 'a')] });
    this.children.push(h);
    let rest = '';
    h.stdout.on('data', d => { const l = (rest + d).split('\n'); rest = l.pop(); for (const x of l) { const e = JSON.parse(x); this.events.push(e); if (e.ev === 'unexpected') this.unexpected.push(e); if (e.ev === 'option' && e.fps) this.rates.push([Date.now(), e.fps]); } });
    await until('the devices', () => this.events.some(e => e.ev === 'ready'));
    this.origin = `https://${HOST}:${this.web}`;
    await this.link.listen(base + 9, this.web);
  }

  /** The server stops as systemd stops it, is away for `ms`, and starts again. */
  async restart(ms) {
    const gone = new Promise(r => this.server.once('exit', r));
    this.server.kill();
    await gone;
    this.children.splice(this.children.indexOf(this.server), 1);
    await sleep(ms);
    this.serve();
    for (const p of [this.port, this.port - 2, this.web]) await until('port ' + p, () => answers(p));
  }

  utils(...args) { return execFileSync(join(ROOT, 'server/target/debug/QRDesk-utils'), args, { cwd: this.dir, env: this.env, encoding: 'utf8', stdio: 'pipe' }); }

  /** An account with these devices. Returns the code that starts two-step verification. */
  account(name, devices) {
    this.utils('user', 'add', name, PASS);
    for (const d of devices) this.utils('user', 'bind', name, d);
    return this.utils('user', 'totp', 'bind', name).match(/bind code for '.*': (\S+)/)[1];
  }

  tell(id, ...words) { this.host.stdin.write(`${id} ${words.join(' ')}\n`); }

  /** The next event of a device that fits; earlier ones are gone then. */
  async next(id, want, ms) {
    const fits = e => e.id === id && Object.entries(want).every(([k, v]) => JSON.stringify(e[k]) === JSON.stringify(v));
    const i = await until(`${id}: ${JSON.stringify(want)}`, () => this.events.findIndex(fits) + 1, ms).catch(e => {
      throw new Error(e.message + '\n  had: ' + this.events.filter(x => x.id === id).slice(-12).map(x => JSON.stringify(x)).join('\n       '));
    });
    const e = this.events[i - 1];
    this.events.splice(0, i);
    return e;
  }

  async browser(show) {
    const dir = join(this.dir, 'chrome');
    this.run(CHROME, ['--user-data-dir=' + dir, '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-sync', '--use-mock-keychain',
      '--window-size=1280,860', `--host-resolver-rules=MAP ${HOST} 127.0.0.1:${this.port + 7}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, '--no-proxy-server', '--ignore-certificate-errors', ...(show ? [] : ['--headless=new']), 'about:blank'], 'chrome');
    const f = join(dir, 'DevToolsActivePort');
    await until('Chrome', () => existsSync(f) && readFileSync(f, 'utf8').includes('\n'), 30000);
    const [port, path] = readFileSync(f, 'utf8').split('\n');
    const ws = new WebSocket(`ws://127.0.0.1:${port}${path}`);
    await new Promise((r, x) => { ws.onopen = r; ws.onerror = x; });
    let id = 0;
    const wait = new Map();
    this.pages = new Map();
    ws.onmessage = ({ data }) => { const m = JSON.parse(data); if (m.id) { wait.get(m.id)?.(m); wait.delete(m.id); } else this.pages.get(m.sessionId)?.event(m); };
    this.call = (method, params = {}, sessionId) => new Promise((r, x) => { wait.set(++id, m => m.error ? x(new Error(`${method}: ${m.error.message}`)) : r(m.result)); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  }

  async page() {
    const { targetId } = await this.call('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await this.call('Target.attachToTarget', { targetId, flatten: true });
    const p = new Page(this, sessionId, targetId);
    this.pages.set(sessionId, p);
    for (const d of ['Page', 'Runtime', 'Log', 'Network']) await p.call(d + '.enable');
    return p;
  }

  stop(keep) {
    for (const c of this.children) c.kill();
    this.link.server?.close();
    if (keep) console.log('logs are in ' + this.dir);
    else setTimeout(() => rmSync(this.dir, { recursive: true, force: true, maxRetries: 5 }), 500);
  }
}

class Page {
  complaints = [];
  constructor(rig, session, target) { Object.assign(this, { rig, session, target }); }
  call(m, p) { return this.rig.call(m, p, this.session); }

  event({ method, params: p }) {
    if (method === 'Runtime.exceptionThrown') this.complaints.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
    if (method === 'Runtime.consoleAPICalled' && p.type === 'error') this.complaints.push(p.args.map(a => a.description || a.value).join(' '));
    // Answers like 401 are logged by the browser itself; they are part of the test.
    if (method === 'Log.entryAdded' && p.entry.level === 'error' && p.entry.source !== 'network') this.complaints.push(p.entry.text);
    if (method === 'Network.requestWillBeSent' && !p.request.url.startsWith(this.rig.origin) && !/^(data|about|blob):/.test(p.request.url)) this.complaints.push('foreign request: ' + p.request.url);
  }

  async ev(expression, userGesture = false) {
    const r = await this.call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture });
    if (r.exceptionDetails) throw new Error(`${expression.slice(0, 100)}: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    return r.result.value;
  }

  async go(url) { await this.call('Page.navigate', { url }); }
  until(what, js, ms) { return until(what, () => this.ev(js).catch(() => false), ms); }
  text(id) { return this.ev(`document.getElementById('${id}').textContent.trim()`); }
  shown(id, ms) { return this.until(id + ' shown', `!document.getElementById('${id}').hidden`, ms); }
  says(id, words, ms) {
    return this.until(`${id} says ${words}`, `document.getElementById('${id}').textContent.includes(${JSON.stringify(words)})`, ms)
      .catch(async e => { throw new Error(`${e.message}; it says: ${await this.text(id)}`); });
  }

  async fill(fields, form) {
    for (const [id, v] of Object.entries(fields)) await this.ev(`document.getElementById('${id}').value = ${JSON.stringify(v)}`);
    await this.ev(`document.querySelector('#${form} .main').click()`);
  }

  /** Signs in for the first time, `bind_code` as `Rig.account` gave it. */
  async enter(name, bind_code) {
    const post = (path, body) => this.ev(`fetch('/web/api/${path}', { method: 'POST', headers: { 'content-type': 'application/json' }, body: ${JSON.stringify(JSON.stringify(body))} }).then(r => r.json())`);
    const who = { username: name, password: PASS, bind_code };
    const { secret } = await post('totp/bind', who);
    const { recovery } = await post('totp/confirm', { ...who, code: totp(secret) });
    await this.fill({ user: name, pass: PASS }, 'login-form');
    await this.shown('second');
    await this.ev(`document.getElementById('use-recovery').click()`);
    await this.fill({ code: recovery[0] }, 'login-form');
    await this.shown('devices');
  }

  size(width, height, more = {}) { return this.call('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 3, mobile: true, ...more }); }

  /** Fingers: a list of [x, y]; none ends it. */
  touch(type, ...at) { return this.call('Input.dispatchTouchEvent', { type, touchPoints: at.map(([x, y], id) => ({ x, y, id })) }); }
  async tap(...at) { await this.touch('touchStart', ...at); await this.touch('touchEnd'); }
  async slide(from, to, steps = 6) {
    await this.touch('touchStart', ...from);
    for (let i = 1; i <= steps; i++) {
      await this.touch('touchMove', ...from.map(([x, y], j) => [x + (to[j][0] - x) * i / steps, y + (to[j][1] - y) * i / steps]));
      await sleep(20);
    }
  }
  async tapOn(selector) { const r = await this.spot(selector); await this.tap([r.x + r.w / 2, r.y + r.h / 2]); }

  async spot(selector) {
    return this.ev(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`);
  }

  mouse(type, x, y, more = {}) { return this.call('Input.dispatchMouseEvent', { type, x, y, button: 'none', ...more }); }
  async click(x, y, button = 'left') {
    const buttons = { left: 1, right: 2, middle: 4 }[button];
    await this.mouse('mouseMoved', x, y);
    await this.mouse('mousePressed', x, y, { button, buttons, clickCount: 1 });
    await this.mouse('mouseReleased', x, y, { button, buttons: 0, clickCount: 1 });
  }
  async clickOn(selector) { const r = await this.spot(selector); await this.click(r.x + r.w / 2, r.y + r.h / 2); }

  key(type, code, key, modifiers = 0, vk = key.toUpperCase().charCodeAt(0)) {
    const text = type === 'keyDown' && key.length === 1 && !(modifiers & 6) ? { text: key } : {};
    return this.call('Input.dispatchKeyEvent', { type: text.text ? type : type === 'keyDown' ? 'rawKeyDown' : type, code, key, modifiers, windowsVirtualKeyCode: vk, ...text });
  }

  /** Colour of the remote picture, `x` and `y` from 0 to 1. */
  colour(x, y) { return this.ev(`(() => { const c = document.getElementById('screen'); return [...c.getContext('2d').getImageData(c.width * ${x} | 0, c.height * ${y} | 0, 1, 1).data.slice(0, 3)]; })()`); }
}
