// Fingers, the drawn pointer, the soft keyboard and its row of keys. Only collects and shows: what
// anything means is decided in WebAssembly (gesture.rs, viewport.rs, soft.rs).
import { prefs, t } from './words.js';

const $ = id => document.getElementById(id);
const now = () => performance.now();
const QUICK_MS = 50;
/** A key held down on the row: the first repeat, and those after it. */
const HOLD_MS = 400, AGAIN_MS = 100;
/** The keyboard covers at least this much; coming back below it means that it went away. */
const KEYBOARD_PX = 100;
/** With less to see above the keyboard than this (a phone lying down) only the row stays. */
const LOW_PX = 200;
/** The pointer is never drawn smaller, however small the other computer's is on this screen. */
const POINTER_PX = 24;
const REPEATS = ['ArrowLeft', 'ArrowUp', 'ArrowDown', 'ArrowRight', 'Backspace', 'Delete'];
/** Their places in the core: Control, Meta, Alt, Shift. */
const MODS = { mac: [[1, '⌘'], [0, '⌃'], [2, '⌥'], [3, '⇧']], other: [[0, 'Ctrl'], [1, 'Win'], [2, 'Alt'], [3, 'Shift']] };

export const hasTouch = () => navigator.maxTouchPoints > 0;
/** Used with fingers first of all: phones and tablets. */
export const isCoarse = () => matchMedia('(pointer: coarse)').matches;

export class Touch {
  /** '' while no fingers are used, else `pad` or `direct`. */
  mode = '';
  /** The soft keyboard is wanted. */
  soft = false;

  constructor(remote, on) {
    this.r = remote;
    this.arrow = drawArrow();
    // The login already says that fingers are used, where nothing else is there.
    if (isCoarse() && hasTouch()) this.mode = this.wanted();
    this.show();
    const stage = $('stage'), keys = $('keys');

    let latest = null, frame = null;
    const points = e => [...e.touches].filter(x => stage.contains(x.target));
    const send = (phase, list) => {
      const b = stage.getBoundingClientRect();
      remote.do(s => s.touch(now(), phase, list.flatMap(x => [x.identifier, x.clientX - b.left, x.clientY - b.top])));
      this.quick(list.length > 0);
    };
    const flush = () => { cancelAnimationFrame(frame); frame = null; if (latest) { const l = latest; latest = null; send(1, l); } };
    const touch = phase => e => {
      // What lies over the picture has touches of its own.
      if (e.target.closest?.('#cover')) return;
      remote.panel.stir();
      if (!this.mode) {
        if (phase || this.wanted() === '') return;
        this.set(this.wanted());
      }
      if (e.cancelable) e.preventDefault(); // else the browser sends a mouse as well, or moves the page
      if (phase === 1) { latest = points(e); frame ??= requestAnimationFrame(flush); return; }
      flush();
      if (phase === 0 && !this.soft) stage.focus({ preventScroll: true });
      send(phase, points(e));
    };
    ['touchstart', 'touchmove', 'touchend', 'touchcancel'].forEach((n, i) => on(stage, n, touch(i), { passive: false }));

    // The row. `touchstart` stays with the browser, or it would neither slide nor click; the
    // `mousedown` after it would take the focus away from the text field.
    // 快捷键行：不拦 touchstart，否则不能滑动也没有 click；只拦 mousedown，避免输入框失去焦点。
    const row = $('row-keys');
    let timer, repeated = null;
    const stop = () => { clearInterval(timer); clearTimeout(timer); };
    on($('row'), 'mousedown', e => e.preventDefault());
    on(row, 'pointerdown', e => {
      stop();
      repeated = null;
      const b = e.target.closest('button');
      if (!b || !REPEATS.includes(b.dataset.code)) return;
      timer = setTimeout(() => {
        repeated = b;
        this.press(b.dataset);
        timer = setInterval(() => this.press(b.dataset), AGAIN_MS);
      }, HOLD_MS);
    });
    on(row, 'pointerup pointercancel pointerleave', stop);
    on(window, 'blur', stop);
    on(row, 'contextmenu', e => e.preventDefault());
    on(row, 'click', e => {
      stop();
      const b = e.target.closest('button');
      if (b && b !== repeated) this.press(b.dataset);
      repeated = null;
    });
    on($('row-hide'), 'click', () => this.close());

    on($('r-keyboard'), 'click', () => { remote.panel.close(); this.open(); });
    on(keys, 'blur', () => { if (this.soft) this.close(false); });
    if (window.visualViewport) on(visualViewport, 'resize scroll', () => this.area());
  }

  /** The way of touching this browser was set to; '' if it is off. */
  wanted() {
    const p = prefs.get('touch', 'pad');
    return p === 'off' ? '' : p === 'direct' ? p : 'pad';
  }

  set(mode) {
    this.mode = mode;
    if (!mode) this.close();
    this.show();
    this.r.do(s => s.set_touch(mode));
    this.help();
    this.r.panel.refresh();
  }

  /** Said once in this browser. */
  help() {
    if (this.mode && this.r.active && prefs.get('touch_help', '') !== '1') {
      prefs.set('touch_help', '1');
      this.r.toast(t('t_help'), 12000);
    }
  }

  show() { $('pointer').hidden = !this.mode || !this.at || this.cursor?.none; }

  /** Runs what goes by time: a long press, and a text being typed. */
  quick(on, why = 'touch') {
    this.why = { ...this.why, [why]: on };
    const run = this.why.touch || this.why.typing;
    if (!run) { clearInterval(this.timer); this.timer = null; } else this.timer ??= setInterval(() => this.r.do(s => s.on_quick_tick(now())), QUICK_MS);
  }

  // -------------------------------------------------------------- the pointer

  /** `cursor`: { image, x, y } with the hot spot, { none: true }, or nothing for our own arrow. */
  draw(cursor = this.cursor) {
    this.cursor = cursor;
    const { image, x = 0, y = 0 } = cursor?.image ? cursor : { image: this.arrow }, c = $('pointer');
    const k = window.devicePixelRatio || 1, big = Math.max(image.width, image.height);
    const css = Math.min(48, Math.max(POINTER_PX, big / k)) / big;
    c.width = Math.max(1, Math.round(image.width * css * k));
    c.height = Math.max(1, Math.round(image.height * css * k));
    c.style.width = image.width * css + 'px';
    c.style.height = image.height * css + 'px';
    const g = c.getContext('2d');
    g.imageSmoothingQuality = 'high';
    g.drawImage(image, 0, 0, c.width, c.height);
    this.hot = [x * css, y * css];
    this.place();
    this.show();
  }

  place(x = this.at?.[0], y = this.at?.[1]) {
    if (x === undefined) return;
    this.at = [x, y];
    if (!this.hot) this.draw();
    $('pointer').style.transform = `translate(${x - this.hot[0]}px, ${y - this.hot[1]}px)`;
  }

  feedback(what) {
    $('pointer').className = what;
    if (what === 'long') navigator.vibrate?.(20);
  }

  // -------------------------------------------------------------- the soft keyboard

  /** Only for a click of the user, or a phone shows no keyboard. */
  open() {
    const keys = $('keys');
    this.soft = true;
    this.raised = false;
    keys.style.left = keys.style.top = '0';
    $('row').hidden = false;
    keys.focus({ preventScroll: true });
    this.r.do(s => s.soft_open(now(), true));
    this.area();
    this.r.panel.refresh();
  }

  close(focus = true) {
    if (!this.soft) return;
    this.soft = false;
    $('row').hidden = true;
    $('keys').value = '';
    this.r.do(s => s.soft_open(now(), false));
    if (focus) this.r.focus();
    this.area();
    this.r.panel.refresh();
  }

  /**
   * Puts the row on top of the keyboard and tells the core how much of the picture is covered.
   *
   * Safari on an iPhone leaves the page as it is, makes only the visible part smaller, and may move
   * that part down as well (measured: 383 of 714 upright, 110 of 292 lying, up to 289 further
   * down). So its height says whether there is a keyboard, and everything follows its place.
   * iPhone 弹出键盘时布局不变，只有可见部分变矮，还可能下移：用高度判断有没有键盘，位置跟着它走。
   */
  area() {
    const v = window.visualViewport, stage = $('stage'), all = $('remote').style;
    // Magnified by the browser itself, these numbers say nothing about a keyboard.
    const sure = v && v.scale < 1.05;
    if (this.soft && sure) {
      if (document.documentElement.clientHeight - v.height > KEYBOARD_PX) this.raised = true;
      else if (this.raised) return this.close(); // by the key of the phone itself
    }
    const down = this.soft && sure ? Math.max(0, v.offsetTop) : 0;
    all.top = down + 'px';
    all.bottom = -down + 'px';
    const b = $('area').getBoundingClientRect().bottom;
    $('row').style.bottom = (sure ? Math.max(0, b - v.offsetTop - v.height) : 0) + 'px';
    $('remote').classList.toggle('low', this.soft && this.raised && sure && v.height < LOW_PX);
    const covered = this.soft ? Math.max(0, stage.getBoundingClientRect().bottom - $('row').getBoundingClientRect().top) : 0;
    this.r.do(s => s.set_area(stage.clientWidth, stage.clientHeight, covered));
    this.r.panel.placeBall();
  }

  row(platform) {
    const key = (code, label, aria = code) => ({ code, label, aria });
    const list = [
      key('Escape', 'Esc'), key('Tab', 'Tab'),
      ...MODS[platform === 'Mac OS' ? 'mac' : 'other'].map(([mod, label]) => ({ mod, label, aria: ['Control', 'Meta', 'Alt', 'Shift'][mod] })),
      key('ArrowLeft', '←', t('k_left')), key('ArrowUp', '↑', t('k_up')), key('ArrowDown', '↓', t('k_down')), key('ArrowRight', '→', t('k_right')),
      key('Backspace', '⌫', t('k_back')), { act: 'paste', label: t('k_paste') },
      { line: true },
      key('Delete', 'Del'), key('Home', 'Home'), key('End', 'End'), key('PageUp', 'PgUp'), key('PageDown', 'PgDn'),
      ...Array.from({ length: 12 }, (_, i) => key(`F${i + 1}`, `F${i + 1}`)),
    ];
    $('row-keys').replaceChildren(...list.map(k => {
      const b = document.createElement(k.line ? 'span' : 'button');
      if (k.line) return b;
      b.type = 'button';
      b.tabIndex = -1;
      b.textContent = k.label;
      if (k.aria) b.ariaLabel = k.aria;
      for (const n of ['code', 'mod', 'act']) if (k[n] !== undefined) b.dataset[n] = k[n];
      return b;
    }));
  }

  press({ code, mod, act }) {
    this.r.composed();
    if (code) this.r.do(s => s.soft_key(now(), code, false));
    if (mod) this.r.do(s => s.soft_modifier(now(), +mod));
    if (!act) return;
    let ok = true;
    this.r.do(s => { ok = s.soft_ready(now()); });
    if (ok) this.r.panel.paste();
  }

  modifiers(all) {
    for (const b of $('row-keys').querySelectorAll('[data-mod]')) {
      const m = all[+b.dataset.mod];
      b.ariaPressed = String(m > 0);
      b.className = ['', 'once', 'locked'][m];
    }
  }

  field(text) {
    const keys = $('keys');
    keys.value = text;
    keys.setSelectionRange(text.length, text.length);
  }

  /** The connection is gone; the keyboard stays for the next one. */
  reset() {
    this.quick(false);
    this.quick(false, 'typing');
    this.at = this.cursor = this.hot = undefined;
    this.feedback('');
    this.modifiers([0, 0, 0, 0]);
    this.show();
  }
}

/** For as long as the other computer has not said what its pointer looks like. */
function drawArrow() {
  const c = document.createElement('canvas'), g = c.getContext('2d');
  c.width = c.height = 48;
  g.scale(2, 2);
  g.beginPath();
  [[1, 1], [1, 18], [5, 14], [8, 21], [11, 20], [8, 13], [14, 13]].forEach(([x, y]) => g.lineTo(x, y));
  g.closePath();
  g.fillStyle = '#fff';
  g.strokeStyle = '#000';
  g.lineWidth = 1.5;
  g.fill();
  g.stroke();
  return c;
}
