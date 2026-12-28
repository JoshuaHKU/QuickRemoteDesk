// Checks the built modules under Node, without a browser.
//   node web/test/unit.mjs <module directory made with the feature `vectors`> <digest of the native run>
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [dir, digest] = process.argv.slice(2);
let wasm;
const load = async d => { const m = await import(pathToFileURL(`${d}/qrd_web.js`)); wasm = m.initSync({ module: readFileSync(`${d}/qrd_web_bg.wasm`) }); return m; };
const root = new URL('..', import.meta.url).pathname;

const test = await load(dir);
assert.equal(test.vectors(readFileSync(root + 'vectors/e2e-v2.json', 'utf8')), digest, 'WebAssembly and native differ');

const page = await load(root + '../server/src/web/page');
assert.equal(page.vectors, undefined, 'the test entry must not be in the page');
const a = new page.PageKey(), b = new page.PageKey();
assert.equal(Buffer.from(a.public(), 'base64').length, 32);
assert.notEqual(a.public(), b.public());
const q = page.qr('otpauth://totp/x?secret=ABC');
assert.equal(q.length, q[0] ** 2 + 1);
assert.equal(page.retry_after('refused', 0, true), undefined);
// Without a server signature that holds, the first and only thing to do is to close.
const s = new page.Session(0, a, Buffer.alloc(32, 1).toString('base64'), '1', Buffer.alloc(120).toString('base64'), Buffer.alloc(16).toString('base64'), { local: 'mac', codecs: 'vp9', quality: 'best', clipboard: true });
assert.deepEqual(s.take().map(x => x.slice(0, 2)), [['close', 'bad_identity']]);
assert.equal(page.route('', 'Backspace', 8, false, false, true), 'leave');
assert.equal(page.route('', 'Enter', 13, false, false, true), 'Enter');
assert.deepEqual([...page.typing_plan('a\r\nb')], [3, 1, 2000]);
console.log('WebAssembly: the vectors give the same as natively, ' + digest.slice(0, 16));

// The device's first message comes in the clear, so anybody on the way can change it. 16 MiB of
// empty displays took 900 MB to parse; memory of WebAssembly never shrinks.
{
  const { generateKeyPairSync, sign } = await import('node:crypto');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const field = (n, b) => { const h = []; for (let v of [n << 3 | 2, b.length]) { for (; v > 127; v >>>= 7) h.push(v & 127 | 128); h.push(v); } return Buffer.concat([Buffer.from(h), b]); };
  const idPk = Buffer.concat([field(1, Buffer.from('1')), field(2, Buffer.alloc(32, 9))]);
  const peer = Buffer.concat([sign(null, idPk, privateKey), idPk]).toString('base64');
  const server = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  const s = new page.Session(0, b, server, '1', peer, Buffer.alloc(16).toString('base64'), { local: 'mac', codecs: 'vp9', quality: 'best', clipboard: true });
  assert.deepEqual(s.take(), [], 'the key of the device is accepted');
  s.on_frame(1, field(25, Buffer.from('2200'.repeat(8_000_000), 'hex')));
  assert.deepEqual(s.take().map(x => x.slice(0, 2)), [['close', 'protocol']]);
  const mb = wasm.memory.buffer.byteLength / 1048576;
  assert.ok(mb < 40, `${mb} MB`);
  console.log(`WebAssembly: a forged first message of 15 MiB leaves it at ${mb.toFixed(0)} MB`);
}

// Messages are numbered when they are encrypted, so they have to leave in that order, also when doing
// one thing makes the session want more.
{
  const { drain } = await import('../page/order.js');
  let n = 0, out = [];
  const sent = [], send = () => out.push(['send', n++]), of = { todo: [], s: { take() { const l = out; out = []; return l; } } };
  let deep = 3;
  const go = ([what, i]) => {
    if (what === 'send') return void sent.push(i);
    if (deep-- > 0) { send(); out.push(['over']); send(); drain(of, go); }
  };
  send(); out.push(['over']); send(); send();
  drain(of, go);
  assert.deepEqual(sent, [...Array(9).keys()]);
  // Nothing more once the session is gone.
  out.push(['end'], ['send', 99]);
  drain(of, ([what]) => { assert.equal(what, 'end'); of.s = null; of.todo = []; });
}
