// The words of the page: both languages have the same ones, and every one that is asked for exists.
// Where a word is missing the page shows its key or a general sentence, so nobody would notice.
//   node web/test/words.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { WORDS, why } from '../page/words.js';

const read = f => readFileSync(new URL('../../' + f, import.meta.url), 'utf8');
const zh = Object.keys(WORDS.zh), en = Object.keys(WORDS.en);
assert.deepEqual(zh.filter(k => !en.includes(k)), [], 'missing in English');
assert.deepEqual(en.filter(k => !zh.includes(k)), [], 'missing in Chinese');
// A key given twice would silently lose the first.
const twice = [...read('web/page/words.js').matchAll(/(?<=[{,\n]\s*)([a-z]\w*): (?=['"`])/g)].map(m => m[1]);
for (const k of zh) assert.equal(twice.filter(x => x === k).length, 2, `${k}: once for each language`);
const blanks = s => (s.match(/\{\w+\}/g) || []).sort().join();
for (const k of zh) assert.equal(blanks(WORDS.zh[k]), blanks(WORDS.en[k]), `${k}: what is filled in`);

const used = new Set();
/** Every match of `re` in `file`, with `prefix`; none at all means that the code looks different now. */
const from = (file, re, prefix = '') => {
  const all = [...read(file).matchAll(re)].map(m => m[1]);
  assert.ok(all.length, `${file}: nothing fits ${re}`);
  for (const k of all) used.add(prefix + k);
};
const [app, remote, panel, touch, files, html] = ['app.js', 'remote.js', 'panel.js', 'touch.js', 'files.js', 'index.html'].map(f => 'web/page/' + f);
from(html, /data-(?:t|title|label|hint)="(\w+)"/g);
for (const f of [app, remote, panel, touch, files]) from(f, /\bt\('(\w+)'\)/g);
for (const f of [app, remote]) {
  from(f, /\btc\('\w+', [^)]*, '(\w+)'\)/g);
}
for (const f of [app, panel]) {
  from(f, /\bt\([\w.]+ \? '(\w+)'/g);
  from(f, /\bt\([\w.]+ \? '\w+' : '(\w+)'/g);
}
from(panel, /\['(\w+)', (?:true|false)\]/g);
from('web/page/words.js', /\?\? words\.(\w+);/g);
from(files, /'(this_\w+)'/g);
from(files, /\bfill\('(\w+)'\)/g);
from(files, /\bbutton\('(\w+)'/g);
from(files, /\['(\w+)', (?:true|false)\]/g);
from(files, /\bt\([\w.]+ \? '(\w+)'/g);
from(files, /\bt\([\w.]+ \? '\w+' : '(\w+)'/g);
from(files, /\? '(full)' : ''/g, 'f_');
from(files, /\? '(unsure)' : code/g, 'f_');
from(remote, /\['(\w+)', '(?:again|leave)'\]/g);
from(panel, /\['(d_\w+)', /g);
from(panel, /\bfill\('(\w+)'\)/g);
from(panel, /\? \['.', '(\w+)'\]/g);
from(app, /'(dev_\w+|online|offline)'/g);
for (const k of ['offline', 'dev_off', 'dev_old']) used.add(k + '_how');
from(remote, /\bcover\('(\w+)'\)/g);
from(remote, /\bok: '(\w+)'/g);
from(remote, /\bend\('(\w+)'/g, 'c_');
// What the session and the server give a code for. The page itself never says `left`.
const core = 'web/crates/qrd-web-core/src/session.rs', relay = 'server/src/web/relay.rs';
from(core, /\bclose\("(\w+)"/g, 'c_');
from(core, /^        (?:Error::|")[^\n]* => "(\w+)",$/gm, 'c_');
from(relay, /Code::\w+ => "(\w+)"/g, 'c_');
from(relay, /say_state\(ws, "(\w+)"\)/g, 's_');
from(core, /Notice\("(\w+)"\)/g, 'n_');
from(core, /Lock\("(\w+)"\)/g, 'lock_');
from(core, /lock_failed\("(\w+)"\)/g, 'lock_');
from(core, /^            _ if [^\n]* => "(\w+)",$/gm, 'b_');
from('web/crates/qrd-web/src/lib.rs', /core::Status::\w+(?:\(n\))? => \("(\w+)", /g, 'w_');
// About files, with words of their own; `replaced` is the page's own doing.
const own = 'web/crates/qrd-web-core/src/files.rs';
for (const k of read(own).match(/KNOWN: [^;]*; \d+\] = \[([^\]]*)\]/)[1].matchAll(/"(\w+)"/g)) used.add('f_' + k[1]);
for (const k of ['failed', 'stopped', 'web_off', 'host_closed']) used.add('f_' + k);
for (const k of ['files_off', 'files_refused', 'no_session', 'quota', 'console']) { assert.ok(used.delete('c_' + k), k); used.add('f_' + k); }
used.delete('c_replaced');
// Whatever ends a connection for files has words that say more than "connection lost".
const ends = [...read(relay).matchAll(/Code::\w+ => "(\w+)"/g), ...read(core).matchAll(/\bclose\("(\w+)"/g), ...read(core).matchAll(/^        "[^\n]* => "(\w+)",$/gm)].map(m => m[1]);
assert.ok(ends.length > 20);
for (const k of [...ends, 'web_refused', 'web_id_list', 'web_kind', 'network', 'not_signed_in', 'rate_limited', 'server_busy', 'not_found', 'unavailable']) {
  if (k !== 'left') assert.notEqual(why(k), why('lost'), `${k}: files say nothing about it`);
}
// Also given by the server, with the temporary limits (doc 66 §4).
used.add('c_not_allowed');
used.delete('c_left');
for (const k of ['password', 'two_factor']) used.add('ask_' + k).add(`ask_${k}_again`);

assert.deepEqual([...used].filter(k => !(k in WORDS.zh)), [], 'asked for, but there is no such word');
// The other way round, which also tells when something above no longer finds what it should.
// Answers of the server (`e_`) are many and have a general one to fall back on.
assert.deepEqual(zh.filter(k => !used.has(k) && !k.startsWith('e_')), [], 'never asked for');
console.log(`words: ${zh.length} in both languages, ${used.size} asked for by name`);
