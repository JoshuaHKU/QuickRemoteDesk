// One remote session on screen: moves bytes, pictures and events between the browser and the
// session in WebAssembly, which makes the decisions.
import { Files } from './files.js';
import { drain } from './order.js';
import { Panel, setting } from './panel.js';
import { PageKey, Session, retry_after, route } from './qrd_web.js';
import { Touch, isCoarse } from './touch.js';
import { prefs, t, tc } from './words.js';

const $ = id => document.getElementById(id);
const now = () => performance.now();
const TICK_MS = 250;
/** A session that held this long starts counting its retries anew. */
const STEADY_MS = 30000;
/** How often to look whether the computer slept, and the gap that says so. */
const WAKE_MS = 5000, SLEPT_MS = 20000;
/** A larger canvas shows nothing on phones, without an error. */
const CANVAS_MAX = 16e6;
const PROBE = { vp8: 'vp8', vp9: 'vp09.00.40.08', av1: 'av01.0.08M.08', h264: 'avc1.640033', h265: 'hev1.1.6.L153.B0' };

const system = navigator.userAgentData?.platform || navigator.platform || '';
// A keyboard at an iPhone or iPad has the keys of a Mac and reports them like one.
const local = /mac|iphone|ipad|ipod/i.test(system) ? 'mac' : /win/i.test(system) ? 'windows' : 'other';

function browserName() {
  const u = navigator.userAgent;
  const b = /Edg(A|iOS)?\//.test(u) ? 'Edge' : /(Firefox|FxiOS)\//.test(u) ? 'Firefox' : /(Chrome|CriOS)\//.test(u) ? 'Chrome' : /Safari\//.test(u) ? 'Safari' : 'Browser';
  // An iPad says that it is a Mac; no Mac has a touch screen.
  const on = /iPhone|iPod/.test(u) ? 'iPhone' : /iPad/.test(u) || (local === 'mac' && navigator.maxTouchPoints > 1) ? 'iPad' : /Android/.test(u) ? 'Android' : { mac: 'macOS', windows: 'Windows', other: system }[local];
  return `${b} · ${on}`;
}

/** Whether the phone's input method converts letters, learned by a session and true for the next. */
let converts = false;
let probed;
async function codecs() {
  if (!('VideoDecoder' in window)) return '';
  probed ??= Promise.all(Object.entries(PROBE).map(async ([name, codec]) => {
    try { return (await VideoDecoder.isConfigSupported({ codec, optimizeForLatency: true })).supported ? name : ''; } catch { return ''; }
  }));
  return (await probed).filter(Boolean).join();
}

export class Remote {
  constructor({ device, api, serverPk, mayFiles, done }) {
    Object.assign(this, { device, api, serverPk, mayFiles, done, browser: browserName(), attempt: 0, todo: [], display: 0, wasActive: false, cursors: new Map(), off: new AbortController() });
    this.canvas = $('screen');
    this.g = this.canvas.getContext('2d', { alpha: false });
    this.keys = $('keys');
    $('r-name').textContent = device.name || device.id;
    $('r-clip').checked = prefs.get('clipboard', '1') === '1';
    this.clear();
    const on = (e, names, f, more) => { for (const n of names.split(' ')) e.addEventListener(n, f, { signal: this.off.signal, ...more }); };
    this.panel = new Panel(this, on);
    this.touch = new Touch(this, on);
    this.files = new Files(this, on);
    this.wire(on);
    this.panel.refresh();
    this.connect();
  }

  /** Where the keys go. With fingers not into the text field, or the phone's keyboard comes up. */
  focus() {
    if ($('panel').open || $('paste').open || $('ask').open || $('files').open) return;
    (this.touch.mode && !this.touch.soft ? $('stage') : this.keys).focus({ preventScroll: true });
  }

  // -------------------------------------------------------------- connection

  /** `auto`: nobody asked for it here, so the server need not take it for somebody at the keyboard. */
  async connect(auto = false) {
    const mine = this.turn = {};
    this.lost = this.final = false;
    this.cover('s_asking');
    let key;
    try {
      const names = await codecs();
      if (!names) return this.end('no_decoder');
      key = new PageKey();
      const { cid } = await this.api('connect', { target: this.device.id, page_pk: key.public(), ...(auto && { auto }) });
      if (this.turn !== mine) return key.free();
      this.open(cid, key, names);
    } catch (e) {
      key?.free();
      if (this.turn !== mine) return;
      const c = { not_signed_in: 'expired', rate_limited: 'busy', server_busy: 'busy' }[e.message] || e.message;
      this.end(c, '', tc('e_', e.message, 'e_other'));
    }
  }

  open(cid, key, names) {
    const ws = this.ws = new WebSocket(`wss://${location.host}/web/ws`);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => ws.send(JSON.stringify({ t: 'open', cid }));
    ws.onmessage = ({ data }) => {
      if (this.ws !== ws) return;
      if (typeof data !== 'string') {
        if (this.s) this.do(s => s.on_frame(now(), new Uint8Array(data)));
        return;
      }
      let m;
      try { m = JSON.parse(data); } catch { return this.end('protocol'); }
      if (m.t === 'error') this.end(String(m.code));
      else if (m.t === 'state') this.cover('s_' + m.s);
      else if (m.t === 'peer' && key) {
        const [w, h] = this.view();
        const k = key;
        key = null; // Used up by the session.
        try {
          this.s = new Session(now(), k, this.serverPk, this.device.id, m.pk, m.nonce, {
            name: this.browser, local, codecs: names, kept: this.kept, width: w, height: h, display: this.display, touch: this.touch.mode, view_only: this.viewOnly,
            quality: setting('quality'), fps: +setting('fps'), keep: setting('slow') === 'keep', swap: $('r-swap').checked, clipboard: $('r-clip').checked,
          });
        } catch { return this.end('protocol'); }
        // There only an input method that converts composes, not English.
        if (/iPhone|iPad/.test(this.browser)) this.do(s => s.soft_converts());
        else this.do(s => s.soft_learn(converts));
        this.do(s => { if (this.touch.soft) s.soft_open(now(), true); });
        this.touch.area();
      }
    };
    // The reason may be the only thing that says why.
    ws.onclose = e => { key?.free(); key = null; if (this.ws === ws) this.end(e.code === 1008 && e.reason ? e.reason : 'network'); };
    // The size as well: no event says that the window went to a screen of another density.
    this.timer = setInterval(() => this.do(s => {
      // Not while the soft keyboard is there: some browsers make the page smaller for it, and a
      // Mac would start its encoder anew each time.
      if (!this.touch.soft) s.set_view(now(), ...this.view());
      // Not every browser says when a frame leaves the queue.
      if (this.decoder?.state === 'configured') s.on_decoder(now(), this.decoder.decodeQueueSize, false);
      s.on_tick(now());
    }), TICK_MS);
  }

  /** Something for the session to do, and then what it wants done. */
  do(f) {
    if (!this.s) return;
    try {
      f(this.s);
      drain(this, a => this['on_' + a[0]](...a.slice(1)));
    } catch (e) {
      console.error(e);
      this.end('broken');
    }
  }

  /** Lets go of everything the connection holds; of the connection itself first. */
  drop(cause) {
    const { ws, s } = this;
    this.ws = this.s = this.turn = null;
    this.todo = [];
    if (ws) { ws.onclose = null; ws.close(); }
    clearInterval(this.timer);
    clearTimeout(this.retry);
    this.on_reset();
    this.frame?.close();
    this.frame = null;
    this.cursors.clear(); // Their numbers begin anew with the next session.
    // After a failure inside it, the module does not let go of the session either.
    try { if (this.active) [this.kept, converts] = [s.view_state(), s.soft_learned()]; s?.free(); } catch (e) { console.warn(e); }
    this.active = this.denied = this.noClip = false;
    this.files.allow(false, false, cause);
    this.on_view(1, 0, 0);
    this.on_hold_off();
    this.on_right_off();
    this.touch.reset();
    $('r-typing').hidden = true;
    if ($('ask').open) $('ask').close();
    this.on_blocked('');
    this.on_status('');
    $('r-rtt').textContent = '';
  }

  end(code, more = '', words = tc('c_', code, 'c_network'), said = '') {
    if (this.active && now() - this.since > STEADY_MS) this.attempt = 0;
    let locking = false;
    try { locking = code !== 'broken' && !!this.s?.is_locking(); } catch { /* it ends anyway */ }
    // For the files, which end with it. The console is told apart by the fixed words of the other side.
    const console_ = code === 'host_closed' && said === 'Closed manually by web console';
    this.drop(console_ ? 'console' : ['stopped', 'web_off', 'host_closed'].includes(code) ? code : undefined);
    this.canvas.style.cursor = 'default';
    if (code === 'expired') return this.close(true);
    // The module may be in any state now, so nothing more is done with it.
    this.broken ||= code === 'broken';
    if (this.broken) return this.cover(null, { text: t('c_broken'), ok: 'reload', go: () => location.reload() });
    // Nobody knows now whether it is locked, and coming back by itself would hide that.
    // 现在无法知道是否已锁屏；自动重连会把这件事盖过去。
    if (locking) {
      this.lost = false;
      this.final = true;
      return this.cover(null, { text: t('lock_unsure'), more: words, ok: 'again', go: () => { this.attempt = 0; this.connect(); } });
    }
    // What may be over once the network is back; not a server that asks for patience.
    this.lost = code !== 'busy' && retry_after(code, 0, this.wasActive) !== undefined;
    const ms = retry_after(code, this.attempt, this.wasActive);
    this.final = ms === undefined && !this.lost;
    if (ms === undefined) return this.cover(null, { text: words, more, ok: 'again', go: () => { this.attempt = 0; this.connect(); } });
    this.attempt++;
    const at = now() + ms;
    const count = () => {
      const left = at - now();
      if (left <= 0) return this.connect(true);
      this.cover(null, { text: words, more: t('s_retry').replace('{n}', Math.ceil(left / 1000)), ok: 'again', go: () => { clearTimeout(this.retry); this.connect(); } });
      this.retry = setTimeout(count, 250);
    };
    count();
  }

  /**
   * The network, the computer or the page is back: try once, now, also after giving up. The server
   * decides as for any connection; when the sign-in has run out, the page says so and stops.
   */
  revive(back = false) {
    if (document.hidden) return;
    // It may be there still, or only look like it. Coming back, the session asks by itself.
    if (!this.lost) { if (!back) this.do(s => s.check(now())); return; }
    clearTimeout(this.retry);
    this.connect(true);
  }

  /** Back to the list. */
  close(expired = false, note = '') {
    if (this.broken) return location.reload();
    this.do(s => s.leave());
    this.drop();
    this.off.abort();
    this.clear();
    if (document.fullscreenElement) document.exitFullscreen();
    this.done(expired, note);
  }

  clear() {
    this.canvas.width = this.canvas.height = 1;
    this.canvas.style.cursor = 'default';
    this.keys.value = '';
    this.text = null;
    for (const i of ['r-display', 'r-copy', 'r-denied', 'r-tag', 'r-swap-box', 'r-blocked', 'r-typing', 'row', 'pointer', 'toast']) $(i).hidden = true;
  }

  // -------------------------------------------------------------- what the session wants

  on_send(data) { if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(data); }

  on_active(host, platform) {
    this.active = this.wasActive = true;
    this.since = now();
    // Which key does what differs only where one end is a Mac.
    const mixed = this.mixed = (local === 'mac') !== (platform === 'Mac OS');
    $('r-swap').checked = mixed && prefs.get('swap', '1') === '1';
    this.s.set_swap($('r-swap').checked);
    this.s.set_hidden(now(), document.hidden);
    this.cover(null);
    this.touch.row(platform);
    this.touch.area();
    this.panel.refresh();
    this.panel.light();
    this.touch.help();
    this.files.remind();
    this.focus();
  }

  on_displays(list, current) {
    this.display = current;
    this.size = list[current];
    const sel = $('r-display');
    sel.replaceChildren(...list.map(([name, w, h], i) => new Option(`${t('display')} ${i + 1} (${w}×${h})`, i, false, i === current)));
    sel.hidden = list.length < 2;
    this.panel.refresh();
  }

  on_configure(codec) {
    this.on_reset();
    this.stamp = 0;
    const d = this.decoder = new VideoDecoder({
      output: f => {
        if (this.decoder !== d) return f.close();
        this.frame?.close();
        this.frame = f;
        this.raf ??= requestAnimationFrame(() => this.draw());
        this.do(s => s.on_decoder(now(), d.decodeQueueSize, true));
      },
      error: () => { if (this.decoder === d) this.do(s => s.on_decoder_error(now())); },
    });
    d.ondequeue = () => { if (this.decoder === d) this.do(s => s.on_decoder(now(), d.decodeQueueSize, false)); };
    try { d.configure({ codec, optimizeForLatency: true }); } catch { this.s.on_decoder_error(now()); }
  }

  on_decode(key, data) {
    const d = this.decoder;
    if (d?.state !== 'configured') return;
    try { d.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp: this.stamp++ * 1000, data })); } catch { this.s.on_decoder_error(now()); }
  }

  on_reset() {
    const d = this.decoder;
    this.decoder = null;
    if (d && d.state !== 'closed') d.close();
  }

  on_cursor(id, hx, hy, w, h, rgba) {
    const old = this.cursors.get(id);
    // Nothing visible in it: the other side hides the cursor.
    const c = old ?? (rgba.some((x, i) => i % 4 === 3 && x) ? cursor(hx, hy, w, h, rgba) : { css: 'none', none: true });
    if (this.cursors.size > 64) this.cursors.clear();
    this.cursors.set(id, c); // Each picture has a number of its own.
    this.canvas.style.cursor = c.css;
    this.touch.draw(c);
  }

  on_clipboard(text) {
    this.text = text;
    // Without a click or the permission this fails; then there is the button.
    navigator.clipboard.writeText(text).then(() => { if (this.text === text) { $('r-copy').hidden = true; this.toast(t('clip_in'), 2500); } }, () => { if (this.text === text) $('r-copy').hidden = false; });
  }

  on_ask(what, again) {
    if (what === 'accept') return this.cover('ask_accept');
    this.cover(null, {
      text: t(`ask_${what}${again ? '_again' : ''}`).replace('{d}', () => this.device.name || this.device.id), input: what, ok: 'ok',
      go: v => { this.cover('s_open'); this.do(s => s[what](now(), v)); },
    });
  }

  on_permission(what, on) {
    if (what === 'input') { this.denied = !on; this.files.check(); } else this.noClip = !on;
    this.panel.refresh();
  }

  on_rtt(ms) { this.files.rtt(ms); $('r-rtt').textContent = $('p-rtt').textContent = ms + ' ms'; }
  on_blocked(code) { $('r-blocked').textContent = code && t('b_' + code); $('r-blocked').hidden = !code; this.panel.mark(); }

  on_view(scale, x, y) { this.canvas.style.transform = scale === 1 && !x && !y ? '' : `translate(${x}px, ${y}px) scale(${scale})`; }
  on_pointer(x, y) { this.touch.place(x, y); }
  on_feedback(what) { this.touch.feedback(what); }
  on_hold_off() { this.hold = false; this.panel.refresh(); }
  on_right_off() { this.right = false; this.panel.refresh(); }
  on_field(text) { if (this.touch.soft) this.touch.field(text); }
  on_modifiers(all) { this.touch.modifiers(all); }
  on_typing(sent, all, over) { this.panel.typing(sent, all, over); }

  on_files(on) { this.files.allow(on, on && this.s.may_fetch()); this.panel.refresh(); }
  on_grant(token, error) { this.files.granted?.(token, error); }

  /** Leaves only when the other computer says that it is locked, or cannot say. */
  async on_lock(code) {
    if (code === 'done' || code === 'sent') return this.close(false, t('lock_' + code));
    this.cover(null);
    const mine = this.s;
    const next = await this.panel.ask(t('lock_' + code), [['lock_retry', 'again'], ['leave_anyway', 'leave']]);
    if (this.s !== mine) return;
    if (next === 'again') this.leaveLocked();
    if (next === 'leave') this.close();
  }

  /** How the connection and the picture are doing. Read aloud once, not with every second. */
  on_status(code, secs = 0) {
    const text = code && t('w_' + code).replace('{n}', secs);
    $('r-notice').hidden = !code;
    $('r-notice-text').textContent = text;
    $('r-now').hidden = !['slow', 'stalled', 'picture_long'].includes(code);
    $('stage').classList.toggle('paused', code === 'stalled');
    if (code !== this.status) $('r-notice-said').textContent = text;
    if (code !== this.status) { this.status = code; this.panel.mark(); }
  }

  on_notice(code) { this.toast(t('n_' + code)); }
  // Its words are marked as its own; they could claim anything.
  on_say(text) { this.toast(t('they_say') + text); }
  on_close(code, text) { if (code !== 'left') this.end(code, text && t('they_say') + text, undefined, text); }

  // -------------------------------------------------------------- what the panel wants

  /** Only look, or not any more. Never kept: coming in from the list always begins with control. */
  async watch(on) {
    if (on && !(await this.files.sure())) return;
    this.viewOnly = on;
    this.files.check();
    this.pressed = false;
    this.do(s => s.set_view_only(on));
    if (!on) this.toast(t('control_back'), 2500);
    this.panel.refresh();
    this.focus();
  }

  /** `hold`: a slide of the finger drags. `right`: the next tap is a right click. */
  arm(what, on) {
    this[what] = on;
    this.do(s => s['set_' + what](on));
    this.panel.refresh();
  }

  async leave() { if (await this.files.sure()) this.close(); }

  async leaveLocked() {
    if (!(await this.files.sure()) || !this.active) return;
    this.cover('lock_wait');
    this.do(s => s.lock_and_leave(now()));
  }

  stats() { return this.active && this.s ? this.s.stats() : null; }

  // -------------------------------------------------------------- on screen

  draw() {
    this.raf = null;
    const f = this.frame;
    if (!f) return;
    const c = this.canvas;
    const k = isCoarse() ? Math.min(1, Math.sqrt(CANVAS_MAX / (f.displayWidth * f.displayHeight))) : 1;
    const w = Math.floor(f.displayWidth * k), h = Math.floor(f.displayHeight * k);
    if (c.width !== w || c.height !== h) {
      c.width = w;
      c.height = h;
      this.shape = `${f.displayWidth}×${f.displayHeight}`;
      this.fit();
    }
    this.g.drawImage(f, 0, 0, w, h);
    f.close();
    this.frame = null;
  }

  /** As large as the space allows, in the picture's own shape. */
  fit() {
    const { width, height, style } = this.canvas, box = $('stage');
    const k = Math.min(box.clientWidth / width, box.clientHeight / height);
    style.width = width * k + 'px';
    style.height = height * k + 'px';
    this.touch?.area();
  }

  view() {
    const b = $('stage'), k = window.devicePixelRatio || 1;
    return [Math.max(1, Math.round(b.clientWidth * k)), Math.max(1, Math.round(b.clientHeight * k))];
  }

  /** The panel over the picture: a word of `state`, or a text with a button; `null` alone hides it. */
  cover(state, { text = state && t(state), more = '', input, ok, go } = {}) {
    $('cover').hidden = !text;
    $('cover-text').textContent = text || '';
    $('cover-more').textContent = more;
    const i = $('cover-input');
    i.hidden = !input;
    i.value = '';
    i.type = input === 'password' ? 'password' : 'text';
    // Browsers fill in the account's password in spite of `off`, and a password manager its code.
    // Neither is for the device.
    i.autocomplete = input === 'password' ? 'new-password' : 'off';
    const b = $('cover-ok');
    b.hidden = !ok;
    if (ok) b.textContent = t(ok);
    this.go = go;
    if (input) i.focus();
  }

  toast(text, ms = 6000) {
    const e = $('toast');
    e.textContent = text;
    e.hidden = false;
    clearTimeout(this.toasting);
    this.toasting = setTimeout(() => { e.hidden = true; }, ms);
  }

  // -------------------------------------------------------------- events

  wire(on) {
    const { keys } = this, stage = $('stage');

    on($('cover-box'), 'submit', e => { e.preventDefault(); this.go?.($('cover-input').value); });
    on($('cover-back'), 'click', () => this.close());
    on($('r-leave'), 'click', () => this.leave());
    on($('r-now'), 'click', () => {
      // The device ends the old session at once, if this gets there; nothing waits for it.
      this.do(s => s.leave());
      if (this.broken) return;
      this.drop();
      this.attempt = 0;
      this.connect();
    });
    on($('r-display'), 'change', e => { this.do(s => s.switch_display(now(), +e.target.value)); this.focus(); });
    on($('r-special'), 'change', e => { const v = e.target.value; e.target.value = ''; this.panel.close(); this.do(s => s.special(now(), v)); this.focus(); });
    on($('r-swap'), 'change', e => { prefs.set('swap', e.target.checked ? '1' : '0'); this.do(s => s.set_swap(e.target.checked)); this.focus(); });
    on($('r-clip'), 'change', e => {
      prefs.set('clipboard', e.target.checked ? '1' : '0');
      if (!e.target.checked) { this.text = null; $('r-copy').hidden = true; }
      this.do(s => s.set_clipboard(e.target.checked));
      this.focus();
    });
    on($('r-copy'), 'click', async () => {
      try { await navigator.clipboard.writeText(this.text); $('r-copy').hidden = true; this.toast(t('copied')); } catch { /* the button stays */ }
      this.focus();
    });
    on($('r-full'), 'click', async () => {
      if (document.fullscreenElement) return document.exitFullscreen();
      try { await $('remote').requestFullscreen(); await navigator.keyboard?.lock?.(); } catch { /* the browser refused; nothing lost */ }
      this.focus();
    });
    on(document, 'fullscreenchange', () => { if (!document.fullscreenElement) navigator.keyboard?.unlock?.(); this.panel.refresh(); });

    // The mouse. Moves are sent once per picture, buttons at once and after the move before them.
    const move = e => { this.at = [e.clientX, e.clientY]; this.moving ??= requestAnimationFrame(() => this.sendMove()); };
    on(stage, 'mousemove', e => { if (!e.buttons) move(e); });
    on(window, 'mousemove', e => { if (e.buttons && this.pressed) move(e); });
    on(stage, 'mousedown', e => {
      if (!$('cover').hidden || !this.s) return;
      e.preventDefault();
      this.panel.stir();
      // The input method's window opens where the click was.
      keys.style.left = e.clientX + 'px';
      keys.style.top = Math.min(e.clientY - stage.getBoundingClientRect().top, stage.clientHeight - 20) + 'px';
      keys.focus({ preventScroll: true });
      this.pressed = true;
      move(e);
      this.sendMove();
      this.do(s => s.button(now(), e.button, true));
    });
    on(window, 'mouseup', e => {
      if (!this.pressed) return;
      e.preventDefault();
      this.pressed = e.buttons !== 0;
      move(e);
      this.sendMove();
      this.do(s => s.button(now(), e.button, false));
    });
    on(stage, 'contextmenu auxclick dragstart', e => e.preventDefault());
    on(stage, 'wheel', e => {
      if (!$('cover').hidden) return;
      e.preventDefault();
      const k = [1, 16, 400][e.deltaMode];
      move(e);
      this.sendMove();
      this.do(s => s.wheel(now(), e.deltaX * k, e.deltaY * k));
    }, { passive: false });

    // The keyboard, into a hidden text field, so that input methods work. With fingers the field
    // is not used until the soft keyboard is asked for; then the keys come to the picture itself.
    const key = (e, down) => this.do(s => s.key(now(), e.code, down, e.getModifierState('CapsLock'), e.getModifierState('NumLock'), e.getModifierState('AltGraph')));
    const mine = e => e.target === keys || e.target === stage;
    on(stage, 'keydown', e => {
      if (!mine(e)) return;
      this.composed();
      const what = route(e.code, e.key, e.keyCode, e.isComposing, e.ctrlKey || e.metaKey, this.touch.soft);
      const shift = e.shiftKey && !['Enter', 'Backspace', 'Delete'].includes(what);
      if (what === 'leave') return; // the input method's, or the text field's
      this.panel.stir();
      const paste = (e.code === 'KeyV' && !e.altKey && (local === 'mac' ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey))
        || (e.code === 'Insert' && e.shiftKey && local !== 'mac');
      if (paste) {
        // The text comes with the `paste` event, before the timer.
        this.pasting = e.code;
        setTimeout(() => this.paste(''));
        return;
      }
      e.preventDefault();
      if (what !== 'keys') return this.do(s => s.soft_key(now(), what, shift));
      if (!this.realKeys) { this.realKeys = true; this.panel.refresh(); }
      key(e, true);
    });
    on(stage, 'keyup', e => { if (mine(e)) { e.preventDefault(); key(e, false); } });
    on(stage, 'paste', e => { if (mine(e)) { e.preventDefault(); this.paste(e.clipboardData?.getData('text/plain') ?? ''); } });
    on(keys, 'copy cut drop', e => e.preventDefault());
    // One that began with the soft keyboard belongs to it to its end, also when it has gone by then.
    let softly = false;
    on(keys, 'compositionstart', () => { this.composed(); softly = this.touch.soft; if (softly) this.do(s => s.soft_compose()); });
    on(keys, 'compositionend', e => {
      if (softly || this.touch.soft) {
        softly = false;
        if (!this.touch.soft) return void (keys.value = '');
        // Chrome ends it with the bare letters just before `blur`, and nothing tells that from
        // letters that were meant. If the field loses the focus, `blur` comes before the timer.
        // Chrome 在 blur 之前先用原始字母结束组字，此刻分不清是不是用户要的；稍等一下，失去焦点时 blur 先到。
        this.over = [keys.value, setTimeout(() => this.composed())];
        return;
      }
      keys.value = '';
      if (e.data) this.do(s => s.text(e.data));
    });
    on(keys, 'input', e => {
      this.composed();
      if (this.touch.soft) return this.do(s => s.soft_input(now(), keys.value, e.isComposing));
      if (softly) return;
      if (e.isComposing || /composition/i.test(e.inputType || '')) return;
      const v = keys.value;
      keys.value = '';
      if (v) this.do(s => s.text(v)); // the emoji panel, dictation
    });

    // Out of the picture and back, for those who use no mouse. The other computer never gets it.
    // 不用鼠标时离开画面、回到画面的按键；不会发给远端。
    on(window, 'keydown', e => {
      const back = $('bar').contains(e.target) || e.target === $('ball');
      const hop = e.code === 'KeyB' && e.ctrlKey && e.altKey && e.shiftKey && !e.metaKey;
      if (!(hop || (e.key === 'Escape' && back)) || document.querySelector('dialog[open]')) return;
      e.preventDefault();
      e.stopPropagation();
      this.do(s => s.release());
      if (back) return this.focus();
      (this.panel.small ? $('ball') : [...$('bar').querySelectorAll('button, select')].find(b => !b.hidden && !b.disabled)).focus();
    }, { capture: true });

    const release = () => { this.pressed = false; this.do(s => s.release()); };
    on(keys, 'blur', release);
    on(stage, 'blur', release);
    on(window, 'blur', release);
    on(document, 'visibilitychange', () => { this.do(s => s.set_hidden(now(), document.hidden)); this.revive(true); });
    on(window, 'online', () => this.revive());
    // Nothing says that the computer woke up, except that no timer ran for a while.
    let seen = Date.now();
    const wake = setInterval(() => {
      const slept = Date.now() - seen > SLEPT_MS;
      seen = Date.now();
      if (slept) this.revive();
    }, WAKE_MS);
    this.off.signal.addEventListener('abort', () => clearInterval(wake));
    on(window, 'pagehide', () => { this.do(s => s.leave()); this.drop(); });
    // Kept by the browser and shown again: the connection is gone. What had ended for good stays so.
    on(window, 'pageshow', e => { if (e.persisted && !this.final) this.end('network'); });

    const sizes = new ResizeObserver(() => this.fit());
    sizes.observe(stage);
    this.off.signal.addEventListener('abort', () => sizes.disconnect());
  }

  /** An input method is done, see `compositionend`. Before anything else that the user does. */
  composed() {
    if (!this.over) return;
    const [text, timer] = this.over;
    this.over = null;
    clearTimeout(timer);
    if (this.touch.soft) this.do(s => s.soft_composed(now(), text));
  }

  sendMove() {
    cancelAnimationFrame(this.moving);
    this.moving = null;
    if (!this.at || !this.active) return;
    const r = this.canvas.getBoundingClientRect();
    this.do(s => s.mouse_move((this.at[0] - r.left) / r.width, (this.at[1] - r.top) / r.height));
  }

  paste(text) {
    const code = this.pasting;
    this.pasting = null;
    // From the browser's menu, or a suggestion of the phone's keyboard.
    if (!code) {
      if (!text) return;
      // Without a common clipboard Ctrl+V there would bring something else than this text.
      if (!$('r-clip').checked || this.noClip) return this.panel.paste(text);
      return this.do(s => s.paste_text(now(), text));
    }
    this.do(s => s.paste(now(), text, code));
  }
}

/** `css`: no larger than browsers take without trouble near the window's edge. `image`: as it came. */
function cursor(hx, hy, w, h, rgba) {
  const k = Math.min(1, 32 / Math.max(w, h)), c = document.createElement('canvas'), big = document.createElement('canvas');
  big.width = w; big.height = h;
  big.getContext('2d').putImageData(new ImageData(new Uint8ClampedArray(rgba), w, h), 0, 0);
  c.width = Math.max(1, Math.round(w * k)); c.height = Math.max(1, Math.round(h * k));
  const g = c.getContext('2d');
  g.imageSmoothingQuality = 'high';
  g.drawImage(big, 0, 0, c.width, c.height);
  return { css: `url(${c.toDataURL()}) ${hx * k | 0} ${hy * k | 0}, default`, image: big, x: hx, y: hy };
}
