// Serves `probe.html` to a phone on the same network, over HTTPS with a certificate made on the
// spot, together with sample videos and a WebSocket that echoes (design 71 §1).
//   node web/test/probe.mjs [port]
// Results sent from the phone land in web/out/probe/. Nothing leaves the local network.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';

const port = +(process.argv[2] || 8443);
const here = import.meta.dirname, out = join(here, '../out/probe');
mkdirSync(out, { recursive: true });

const own = Object.values(networkInterfaces()).flat().filter(a => a.family === 'IPv4' && !a.internal).map(a => a.address);
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '30', '-subj', '/CN=qrdesk-probe',
  '-addext', 'subjectAltName=' + ['DNS:localhost', 'IP:127.0.0.1', ...own.map(a => 'IP:' + a)].join(), '-keyout', join(out, 'key.pem'), '-out', join(out, 'cert.pem')], { stdio: 'ignore' });

// Moving test pictures, 120 frames, only the first a key frame.
const CODECS = {
  h264: ['-c:v', 'libx264', '-preset', 'veryfast', '-tune', 'zerolatency', '-x264-params', 'keyint=999:bframes=0:aud=1:repeat-headers=1', '-f', 'h264'],
  h265: ['-c:v', 'libx265', '-preset', 'ultrafast', '-x265-params', 'keyint=999:bframes=0:aud=1:repeat-headers=1:log-level=none', '-f', 'hevc'],
  vp9: ['-c:v', 'libvpx-vp9', '-deadline', 'realtime', '-cpu-used', '8', '-lag-in-frames', '0', '-g', '999', '-auto-alt-ref', '0', '-b:v', '6M', '-f', 'ivf'],
  av1: ['-c:v', 'libsvtav1', '-preset', '12', '-g', '999', '-svtav1-params', 'pred-struct=1', '-f', 'ivf'],
};
for (const [h, size] of [[1080, '1920x1080'], [2160, '3840x2160']]) for (const [codec, how] of Object.entries(CODECS)) {
  const f = join(out, `${h}.${codec}`);
  if (existsSync(f)) continue;
  console.log(`样片 ${h}p ${codec} …`);
  try { execFileSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', `testsrc2=s=${size}:r=30`, '-frames:v', '120', '-pix_fmt', 'yuv420p', ...how, f], { stdio: 'ignore' }); } catch { console.log('  做不出，这一项手机上会写“没有样片”'); }
}

/** The policy of `server/src/web/page.rs`, with this page's own script and styles by their hash. */
function policy(html, host) {
  const sum = tag => `'sha256-${createHash('sha256').update(html.match(new RegExp(`<${tag}>([^]*?)</${tag}>`))[1]).digest('base64')}'`;
  return `default-src 'none'; script-src 'self' 'wasm-unsafe-eval' ${sum('script')}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss://${host}; `
    + "manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
}

const server = createServer({ key: readFileSync(join(out, 'key.pem')), cert: readFileSync(join(out, 'cert.pem')) }, (q, r) => {
  const path = new URL(q.url, 'https://x').pathname, sample = path.match(/^\/sample\/(\d+\.\w+)$/);
  if (q.method === 'POST' && path === '/report') {
    let all = '';
    q.on('data', d => { if (all.length < 1e6) all += d; });
    q.on('end', () => {
      const f = join(out, `result-${new Date().toISOString().replace(/[:.]/g, '-')}.txt`);
      writeFileSync(f, all);
      console.log('收到结果：' + f);
      r.end('ok');
    });
  } else if (path === '/') {
    const html = readFileSync(join(here, 'probe.html'), 'utf8');
    r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': policy(html, q.headers.host) });
    r.end(html);
  } else if (path === '/probe.webmanifest') {
    r.setHeader('content-type', 'application/manifest+json');
    r.end(JSON.stringify({ name: 'QRDesk 探测', short_name: '探测', start_url: '/', scope: '/', display: 'standalone' }));
  } else if (sample && existsSync(join(out, sample[1]))) r.end(readFileSync(join(out, sample[1])));
  else r.writeHead(404).end();
});
// Just enough of the protocol: short frames of the phone are answered with one short frame.
server.on('upgrade', (q, s) => {
  s.on('error', () => {});
  const key = createHash('sha1').update(q.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  s.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${key}\r\n\r\n`);
  s.on('data', d => { if ((d[0] & 15) === 8) s.end(); else s.write(Buffer.from([0x81, 1, 0x78])); });
});
server.listen(port, () => {
  console.log('手机与这台电脑连同一个网络，用手机浏览器打开下面任一地址（证书是临时的，选择“继续访问”）：');
  for (const a of own) console.log(`  https://${a}:${port}/`);
  console.log('结束按 Ctrl+C。');
});
