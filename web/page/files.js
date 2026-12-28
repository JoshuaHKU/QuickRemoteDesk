// Files to and from the other computer, over a connection of their own (doc 71 §6). The queue and the
// contents are kept here; what may be sent when, and whether what comes fits, is up to the session in
// WebAssembly. Names and codes of the other side are only ever shown as text.
import { PageKey, Pace, Session, file_limits } from './qrd_web.js';
import { drain } from './order.js';
import { isCoarse } from './touch.js';
import { t, why } from './words.js';

const $ = id => document.getElementById(id);
const now = () => performance.now();
const TICK_MS = 50;
/** What was fetched goes into the browser's own storage in pieces of this size. */
const PIECE = 4 << 20;
/** The connection is given back after so long without a file. */
const IDLE_MS = 30000;
const ASK_MS = 600;
/** Types a phone's share sheet may know. Anything else is only bytes: it must not open here. */
const SAFE = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', heic: 'image/heic', pdf: 'application/pdf', mp4: 'video/mp4', txt: 'text/plain', zip: 'application/zip' };
const BYTES = 'application/octet-stream';
/** The other computer says on both connections that files are over. How long to wait for the reason on
 *  this one, which is the exact one; and how long the other may still tell why the session ended.
 *  被控端会在两条连接上都通知；准确的原因在文件连接上，先等它一下。 */
const REASON_MS = 1500, LATER_MS = 3000;
/** Say only that a connection is gone, not why. */
const VAGUE = ['lost', 'no_session'];
/** Trying again would end the same way. */
const FINAL = ['too_big', 'bad_name'];

const size = n => n < 1024 ? `${n} B` : n < 1 << 20 ? `${Math.ceil(n / 1024)} KB` : n < 1 << 30 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${(n / (1 << 30)).toFixed(2)} GB`;
const total = list => size(list.reduce((n, f) => n + f.size, 0));

function here() {
  const u = navigator.userAgent;
  if (/iPhone|iPod|Android.*Mobile/.test(u)) return 'this_phone';
  return /iPad|Android/.test(u) || (/Mac/.test(u) && navigator.maxTouchPoints > 1) ? 'this_tablet' : 'this_computer';
}

export class Files {
  /** In their order; `state`: wait, moving, done, failed. Those to fetch have `get`. */
  items = [];
  /** What the session wants done, see `drain`. */
  todo = [];
  chosen = [];
  /** The other computer can do it and allows it now. */
  allowed = false;
  pace = new Pace();

  constructor(remote, on) {
    this.r = remote;
    this.name = remote.device.name || remote.device.id;
    const fill = k => t(k).replace('{d}', () => this.name).replace('{p}', t(here()));
    $('f-to').textContent = fill('f_to');
    $('f-from').textContent = fill('f_from');
    this.choose([]);
    this.showList(null);
    $('f-queue').replaceChildren();
    this.say('');

    const d = $('files');
    on($('r-files'), 'click', () => this.open());
    on($('f-close'), 'click', () => d.close());
    on(d, 'close', () => remote.focus());
    on($('f-choose'), 'click', () => $('f-pick').click());
    on($('f-pick'), 'change', e => { this.choose([...e.target.files]); e.target.value = ''; });
    on($('f-send'), 'click', () => {
      for (const file of this.chosen) this.add({ file, name: file.name, size: file.size });
      this.choose([]);
      this.say(''); // of the time before
      this.run();
    });
    on($('f-refresh'), 'click', () => { this.needList = true; this.say(''); this.run(); });
    on($('f-folder'), 'click', () => { remote.do(s => s.open_folder(true)); this.say(t('f_folder_asked')); });
    on($('f-again'), 'click', () => { for (const i of this.items) if (this.againAll(i)) this.set(i, 'wait'); this.say(''); this.run(); });
    on(window, 'beforeunload', e => { if (this.precious) e.preventDefault(); });
    remote.off.signal.addEventListener('abort', () => {
      this.close();
      this.items = [];
      d.close();
      this.pace.free();
      this.pace = null;
    });
  }

  /** Whether the way to it is shown. */
  get may() { const { r } = this; return !!(r.mayFiles && this.allowed && r.active && !r.denied && !r.viewOnly); }
  get busy() { return this.items.some(i => i.state === 'wait' || i.state === 'moving'); }
  /** Something would be lost with the page. */
  get precious() { return this.busy || this.items.some(i => i.blob && !i.saved); }

  /** The picture is back. */
  remind() {
    if (this.unsaid) this.r.toast(t('f_missed'), 12000);
    this.unsaid = false;
  }

  open() {
    this.missed = this.unsaid = false;
    this.r.panel.mark();
    this.r.panel.close();
    this.r.do(s => s.release());
    this.r.touch.close(false);
    $('files').showModal();
  }

  /** Before something that ends it. */
  async sure() {
    return !this.precious || !!(await this.r.panel.ask(t('f_leave'), [['f_leave_go', true], ['cancel', false]]));
  }

  // -------------------------------------------------------------- the session with the screen

  /** The other computer allows it, or not any more. */
  allow(on, fetch = false, cause = 'lost') {
    this.allowed = on;
    // Without it there is no word about fetching anywhere.
    this.mayFetch = fetch;
    $('f-get').hidden = !fetch;
    this.check(cause);
  }

  /** Call when the rights may have changed, or the session with the screen ended for `cause`. */
  check(cause = 'lost') {
    clearTimeout(this.waiting);
    if (this.may) return;
    const { active, viewOnly } = this.r;
    if (!active) { this.explain(cause); return this.close(cause); }
    const end = () => this.close(this.r.denied || this.r.viewOnly ? 'view_only' : 'off');
    // Watching only is our own choice and holds at once.
    if (!this.ready || viewOnly) return end();
    this.waiting = setTimeout(end, REASON_MS);
  }

  /** The files ended first and could not say why; the session with the screen can. */
  explain(cause) {
    const { last } = this;
    if (!last || VAGUE.includes(cause) || !VAGUE.includes(last.code) || now() - last.at > LATER_MS) return;
    for (const i of last.items) if (i.state === 'failed' && i.error === last.code) this.set(i, 'failed', cause);
    if ($('f-note').textContent === why(last.code)) this.say(why(cause), true);
  }

  rtt(ms) { this.pace?.on_rtt(now(), ms); }

  // -------------------------------------------------------------- the queue

  add(item) {
    Object.assign(item, { state: 'wait', at: 0, li: document.createElement('li') });
    this.items.push(item);
    $('f-queue').append(item.li);
    this.set(item, 'wait');
  }

  set(item, state, error = '') {
    Object.assign(item, { state, error }, state === 'wait' && { at: 0 });
    this.paint(item);
    this.tell();
  }

  remove(item) {
    this.items = this.items.filter(i => i !== item);
    item.li.remove();
    this.tell();
    this.run();
  }

  /** Whether another try makes sense. */
  again(i) { return i.state === 'failed' && !FINAL.includes(i.error); }
  /** Not all at once with what somebody should look for first. */
  againAll(i) { return this.again(i) && i.error !== 'unsure'; }

  tell() {
    $('f-again').hidden = this.items.filter(i => this.againAll(i)).length < 2;
    const { busy } = this;
    if (busy === this.wasBusy) return;
    this.wasBusy = busy;
    this.pace?.set_moving(now(), busy);
    this.r.do(s => s.set_moving(busy));
    this.r.panel.mark();
    this.r.panel.light();
  }

  /** Goes on with whatever is next. */
  run() {
    if (this.item || this.listing) return;
    const next = this.items.find(i => i.state === 'wait');
    if (!next && !this.needList) return;
    if (!this.may) return this.check();
    if (next?.get && !this.mayFetch) { this.set(next, 'failed', 'off'); return this.run(); }
    if (!this.ready) return this.connect();
    this.used = now();
    // A number is good for one list only.
    if (this.needList || (next.get && next.list !== this.list)) {
      this.needList = false;
      this.listing = true;
      return this.do(s => s.list_files(now()));
    }
    const why = next.get && this.room(next);
    if (why) { this.set(next, 'failed', why); return this.run(); }
    this.item = next;
    next.parts = [];
    next.run = {}; // This try, and no other.
    this.set(next, 'moving');
    this.do(s => { if (next.get) s.fetch(now(), next.key); else s.upload(now(), next.name, next.size); });
  }

  /** Why it cannot be kept here. What was fetched stays until it is removed; what was saved makes way. */
  room(next) {
    const most = file_limits()[1], kept = this.items.filter(i => i.blob);
    if (next.size > most) return 'too_big';
    let n = kept.reduce((n, i) => n + i.size, next.size);
    for (const i of kept) if (n > most && i.saved) { n -= i.size; i.blob = null; this.paint(i); }
    return n > most ? 'full' : '';
  }

  // -------------------------------------------------------------- the connection

  async connect() {
    if (this.turn) return;
    const mine = this.turn = {};
    let key;
    try {
      // The other computer does not answer the second of two requests that follow at once.
      const early = (this.asked ?? -ASK_MS) + ASK_MS - now();
      if (early > 0) await new Promise(r => setTimeout(r, early));
      if (this.turn !== mine) return;
      this.asked = now();
      const token = await new Promise((yes, no) => { this.granted = (token, error) => (error ? no(new Error(error)) : yes(token)); this.r.do(s => s.ask_files(now())); });
      if (this.turn !== mine) return;
      key = new PageKey();
      // Nobody at the keyboard asked for this one, as far as the sign-in is concerned.
      const { cid } = await this.r.api('connect', { target: this.r.device.id, page_pk: key.public(), kind: 'files', auto: true });
      if (this.turn !== mine) return key.free();
      this.dial(cid, key, token);
    } catch (e) {
      key?.free();
      if (this.turn === mine) this.close(e.message);
    }
  }

  dial(cid, key, token) {
    const ws = this.ws = new WebSocket(`wss://${location.host}/web/ws`);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => ws.send(JSON.stringify({ t: 'open', cid }));
    ws.onmessage = ({ data }) => {
      if (this.ws !== ws) return;
      if (typeof data !== 'string') return this.do(s => s.on_frame(now(), new Uint8Array(data)));
      let m;
      try { m = JSON.parse(data); } catch { return this.close('lost'); }
      if (m.t === 'error') this.close(String(m.code));
      else if (m.t === 'peer' && key) {
        const k = key;
        key = null;
        try { this.s = new Session(now(), k, this.r.serverPk, this.r.device.id, m.pk, m.nonce, { name: this.r.browser, token }); } catch { return this.close('lost'); }
        this.do(() => {});
      }
    };
    ws.onclose = e => { key?.free(); key = null; if (this.ws === ws) this.close(e.code === 1008 && e.reason ? e.reason : 'lost'); };
    this.timer = setInterval(() => {
      this.do(s => s.on_tick(now()));
      this.pace?.on_tick(now(), document.hidden);
      this.tick();
      if (this.ready && !this.item && !this.listing && now() - this.used > IDLE_MS) this.close();
    }, TICK_MS);
  }

  tick() { this.do(s => s.on_files_tick(now(), this.ws.bufferedAmount, this.pace.window())); }

  do(f) {
    if (!this.s) return;
    try {
      f(this.s);
      drain(this, ([what, ...a]) => {
        if (what === 'send') { if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(a[0]); }
        else if (what === 'file') this['on_' + a[0]](...a.slice(1));
        else if (what === 'close') this.close(a[0]);
      });
    } catch (e) {
      console.error(e);
      this.close('lost');
      this.r.end('broken');
    }
  }

  /** The connection goes, and with it whatever was not finished. It never comes back by itself. */
  close(code = '') {
    clearTimeout(this.waiting);
    const { ws, s } = this;
    this.ws = this.s = this.turn = this.item = this.list = this.granted = null;
    this.ready = this.listing = this.needList = false;
    clearInterval(this.timer);
    const { todo } = this;
    this.todo = [];
    try { if (ws && s) { s.leave(); for (const a of [...todo, ...s.take()]) if (a[0] === 'send' && ws.readyState === WebSocket.OPEN) ws.send(a[1]); } s?.free(); } catch (e) { console.warn(e); }
    if (ws) { ws.onclose = null; ws.close(); }
    this.showList(null);
    const open = this.items.filter(i => i.state === 'wait' || i.state === 'moving');
    // All of it went out and only the answer is missing: it may well be there.
    // 内容已全部发出，只差对方确认：可能已经存好，不能说失败。
    const sent = i => i.state === 'moving' && !i.get && i.at === i.size;
    const word = why(open.length && open.every(sent) ? 'unsure' : code);
    for (const i of open) { i.parts = null; this.set(i, 'failed', sent(i) ? 'unsure' : code || 'lost'); }
    if (open.length) this.last = { code, at: now(), items: open };
    // What ended them stays; the session with the screen may tell of it a little later, less exactly.
    const told = $('f-note').className === 'error' && $('f-note').textContent;
    if (code && (open.length || ($('files').open && !told))) this.say(word, true);
    // The panel may be closed: then this is the only word about it. If the picture is gone as well, it
    // is said when that is back, and there is a mark until somebody looks.
    // 文件窗口可能关着：画面也断了时，等画面回来再提示，并留一个标记，直到用户打开文件窗口。
    if (open.length && !$('files').open) {
      this.missed = true;
      if (this.r.active) this.r.toast(word); else this.unsaid = true;
      this.r.panel.mark();
    }
  }

  // -------------------------------------------------------------- what the session wants

  on_ready() { this.ready = true; this.used = now(); this.run(); }

  async on_read(offset, len) {
    const { item, s } = this, { run } = item;
    let data = new Uint8Array();
    try { data = new Uint8Array(await item.file.slice(offset, offset + len).arrayBuffer()); } catch { /* gone or changed: too few bytes say so */ }
    // A slow one may come after the file was cancelled and begun anew: its bytes belong to the old try
    // and would be taken for others of the same length.
    // 很慢的读取可能在取消、重试之后才返回：那是上一次传送的内容，长度相同也不能当作这一次的。
    if (this.item !== item || item.run !== run || this.s !== s) return;
    this.do(s => s.file_data(now(), data));
    if (this.s) this.tick();
  }

  on_moved(n) {
    const { item } = this;
    item.at = n;
    this.used = now();
    this.raf ??= requestAnimationFrame(() => { this.raf = null; if (this.item) this.progress(this.item); });
  }

  on_begin(name, size) { Object.assign(this.item, { name, size }); this.paint(this.item); }

  on_data(data) {
    const { parts } = this.item;
    parts.push(data);
    this.item.loose = (this.item.loose || 0) + data.length;
    if (this.item.loose >= PIECE) this.gather(this.item);
  }

  /** The loose pieces become a blob, which the browser may keep on the disk. */
  gather(item) {
    item.parts = [new Blob(item.parts, { type: BYTES })];
    item.loose = 0;
  }

  on_over(error, name) {
    const { item } = this;
    this.item = null;
    this.used = now();
    if (!item) return;
    if (!error && item.get) { this.gather(item); item.blob = item.parts[0]; }
    if (!error && !item.get) item.name = name;
    item.parts = null;
    this.set(item, error ? 'failed' : 'done', error);
    this.run();
  }

  on_list(entries, skipped, error) {
    this.listing = false;
    this.used = now();
    this.list = { entries, skipped, error };
    this.showList(this.list);
    for (const i of this.items) {
      if (!i.get || i.state !== 'wait' || i.list === this.list) continue;
      const same = entries.find(([, name, size]) => name === i.name && size === i.size);
      if (same) Object.assign(i, { key: same[0], list: this.list });
      else this.set(i, 'failed', error || 'changed');
    }
    this.run();
  }

  // -------------------------------------------------------------- on screen

  say(text, bad = false) {
    $('f-note').textContent = text;
    $('f-note').className = bad ? 'error' : 'muted';
  }

  choose(list) {
    this.chosen = list;
    const b = $('f-send');
    b.hidden = !list.length;
    b.textContent = t('f_start').replace('{n}', list.length).replace('{size}', total(list));
    $('f-chosen').replaceChildren(...list.map(f => line(f.name, size(f.size))));
  }

  showList(list) {
    $('f-list').replaceChildren(...(list?.entries ?? []).map(([key, name, n]) => {
      const li = line(name, size(n)), b = button('f_fetch', () => { this.add({ get: true, key, list, name, size: n }); this.run(); });
      li.append(b);
      return li;
    }));
    $('f-list-note').textContent = list?.error ? (list.error === 'off' ? t('f_list_off') : why(list.error))
      : [!list?.entries.length && t('f_empty'), list?.skipped && t('f_skipped').replace('{n}', list.skipped)].filter(Boolean).join(' ');
  }

  paint(i) {
    const bar = document.createElement('progress'), state = document.createElement('small');
    const head = document.createElement('div');
    head.className = 'f-line';
    head.append(...line(i.name, size(i.size)).children);
    i.li.replaceChildren(head, state);
    i.bar = i.state === 'moving' ? bar : null;
    if (i.bar) { i.li.append(bar); this.progress(i); }
    state.className = i.state === 'failed' ? 'error' : 'muted';
    state.textContent = i.state === 'wait' ? t('f_wait') : i.state === 'failed' ? why(i.error)
      : i.state === 'moving' ? t(i.get ? 'f_getting' : 'f_sending') : i.get ? t(i.blob ? 'f_got' : 'f_gone') : t('f_saved').replace('{d}', () => this.name).replace('{name}', () => i.name);
    const row = document.createElement('div');
    row.className = 'row wrap';
    if (i.blob) row.append(button('f_save', () => this.save(i), 'main'));
    if (this.again(i)) row.append(button('f_retry', () => { this.set(i, 'wait'); this.say(''); this.run(); }));
    row.append(i.state === 'moving' ? button('cancel', () => this.do(s => s.cancel_file(now()))) : button('f_remove', () => this.remove(i)));
    i.li.append(row);
  }

  progress(i) { if (i.bar) { i.bar.max = i.size || 1; i.bar.value = i.at; } }

  /** By the user's own click, as browsers want it. Never opened in this page, whatever it is. */
  async save(i) {
    const type = SAFE[i.name.split('.').pop().toLowerCase()] ?? BYTES;
    if (isCoarse() && navigator.canShare) {
      const files = [new File([i.blob], i.name, { type })];
      if (navigator.canShare({ files })) {
        try { await navigator.share({ files }); i.saved = true; return; } catch (e) { if (e.name === 'AbortError') return; }
      }
    }
    const a = document.createElement('a'), url = URL.createObjectURL(i.blob);
    a.href = url;
    a.download = i.name || 'file';
    a.click();
    i.saved = true;
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
}

function line(name, more) {
  const li = document.createElement('li'), b = document.createElement('b'), s = document.createElement('span');
  b.textContent = name;
  s.textContent = more;
  s.className = 'muted';
  li.className = 'f-line';
  li.append(b, s);
  return li;
}

function button(word, go, cls = '') {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = t(word);
  b.className = cls;
  b.onclick = go;
  return b;
}
