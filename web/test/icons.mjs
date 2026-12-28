// Draws the PNG icons of the page from page/icon.svg, with Chrome. Only when the icon changes; the
// results are committed.
//   node web/test/icons.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { Rig } from './rig.mjs';

const dir = new URL('../page/', import.meta.url), rig = new Rig();
await rig.browser(false);
const page = await rig.page(), svg = 'data:image/svg+xml;base64,' + readFileSync(new URL('icon.svg', dir)).toString('base64');
// An iPhone puts black behind what is transparent and rounds the corners itself.
for (const [name, size, edge, back] of [['icon-192', 192, 6, ''], ['icon-512', 512, 16, ''], ['apple-touch-icon', 180, 22, '#fff']]) {
  const png = await page.ev(`new Promise(r => { const i = new Image(); i.onload = () => {
    const c = document.createElement('canvas'), g = c.getContext('2d'); c.width = c.height = ${size};
    if ('${back}') { g.fillStyle = '${back}'; g.fillRect(0, 0, ${size}, ${size}); }
    g.drawImage(i, ${edge}, ${edge}, ${size - 2 * edge}, ${size - 2 * edge}); r(c.toDataURL('image/png').split(',')[1]); }; i.src = '${svg}'; })`);
  writeFileSync(new URL(name + '.png', dir), Buffer.from(png, 'base64'));
}
rig.stop();
setTimeout(() => process.exit(0), 700);
