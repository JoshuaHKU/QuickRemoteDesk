// What is around the picture: the bar on large screens, the round button on small ones, and the
// panel both open. Every control exists once and moves to where there is room for it.
import { typing_plan } from './qrd_web.js';
import { hasTouch, isCoarse } from './touch.js';
import { prefs, t } from './words.js';

const $ = id => document.getElementById(id);
const now = () => performance.now();
/** Below either, there is no bar: phones, upright and lying. */
const SMALL = { width: 700, height: 500 };
const BALL = 48, EDGE = 12;
/** Moved further than this, it is not a click. */
const SLOP = 10;
const FADE_MS = 3000;
/** The screen may go dark again when nothing was touched for so long. */
const ASLEEP_MS = 600000;
/** In their order. Those with a `data-slot` may move into that part of the panel. */
const BAR = [...$('bar').children];
/** They leave the bar in this order when it is full. Watching only, the menu and leaving stay. */
const LEAVE_FIRST = ['r-full', 'r-files', 'r-keyboard', 'r-special', 'r-display'];
/** What a setting is when nobody chose. */
const DEFAULT = { quality: 'balanced', fps: '30', slow: 'scale' };

export const setting = n => prefs.get(n, DEFAULT[n]);

export class Panel {
  small = false;
  touched = now();

  constructor(remote, on) {
    this.r = remote;
    const panel = $('panel');
    for (const n in DEFAULT) check(n, setting(n));
    $('p-name').textContent = $('r-name').textContent;
    for (const d of ['p-help', 'p-details']) $(d).open = false;
    const k = navigator.platform.startsWith('Mac') ? '⌃⌥⇧B' : 'Ctrl+Alt+Shift+B';
    $('p-help-keys').textContent = t('to_toolbar').replace('{k}', k);
    $('stage').ariaLabel = $('r-name').textContent + '. ' + $('p-help-keys').textContent;
    $('p-touch-mode').hidden = $('p-help-touch').hidden = $('p-help-words').hidden = !hasTouch();

    on($('r-menu'), 'click', () => this.open());
    on($('p-close'), 'click', () => this.close());
    for (const d of [panel, $('paste'), $('ask'), $('files')]) {
      on(d, 'click', e => {
        const b = d.getBoundingClientRect();
        if (e.target === d && (e.clientX < b.left || e.clientX > b.right || e.clientY < b.top || e.clientY > b.bottom)) d.close();
      });
    }
    on(panel, 'close', () => { clearInterval(this.counting); this.r.focus(); });
    // Pulled down by its head, as sheets on phones are.
    const head = $('p-head');
    let from = null;
    on(head, 'pointerdown', e => { if (this.small && !e.target.closest('button')) { from = e.clientY; head.setPointerCapture(e.pointerId); } });
    on(head, 'pointermove', e => { if (from !== null) panel.style.transform = `translateY(${Math.max(0, e.clientY - from)}px)`; });
    on(head, 'pointerup pointercancel', e => {
      if (from === null) return;
      const far = e.type === 'pointerup' && e.clientY - from > 60;
      from = null;
      panel.style.transform = '';
      if (far) this.close();
    });

    const choice = (n, go) => { for (const i of radios(n)) on(i, 'change', () => { prefs.set(n, i.value); go(i.value); }); };
    choice('quality', v => remote.do(s => s.set_quality(v)));
    choice('fps', v => remote.do(s => s.set_fps(now(), +v)));
    choice('slow', v => remote.do(s => s.set_keep(v === 'keep')));
    choice('touch', v => remote.touch.set(v === 'off' ? '' : v));

    on($('r-watch'), 'click', () => { this.close(); remote.watch(!remote.viewOnly); });
    on($('r-tag'), 'click', () => remote.watch(false));
    on($('t-right'), 'click', () => { this.close(); remote.arm('right', !remote.right); });
    on($('t-hold'), 'click', () => { this.close(); remote.arm('hold', !remote.hold); });
    on($('t-fit'), 'click', () => { this.close(); remote.do(s => s.fit(now())); });
    on($('p-paste'), 'click', () => { this.close(); this.paste(); });
    on($('p-leave'), 'click', () => { this.close(); remote.leave(); });
    on($('p-lock'), 'click', () => { this.close(); remote.leaveLocked(); });
    on($('r-leave-more'), 'change', e => { e.target.value = ''; remote.leaveLocked(); });
    on($('p-details'), 'toggle', () => this.details());
    on($('p-copy-details'), 'click', async () => { try { await navigator.clipboard.writeText(this.text); remote.toast(t('copied'), 2500); } catch { /* it can still be read */ } });

    this.wireBall(on);
    this.wirePaste(on);

    // Leaving the light on.
    this.wake = prefs.get('awake', isCoarse() ? '1' : '0') === '1';
    const can = !!navigator.wakeLock;
    $('p-awake').checked = this.wake && can;
    $('p-awake').disabled = !can;
    $('p-awake-help').textContent = t(can ? 'awake_help' : 'awake_no');
    on($('p-awake'), 'change', e => { this.wake = e.target.checked; prefs.set('awake', this.wake ? '1' : '0'); this.light(); });
    on(document, 'visibilitychange', () => this.light());
    const every = setInterval(() => this.light(), 30000);

    on(window, 'resize', () => this.refresh());
    remote.off.signal.addEventListener('abort', () => {
      clearInterval(every);
      clearTimeout(this.fading);
      for (const d of [panel, $('paste'), $('ask')]) d.close();
      this.light();
    });
    this.refresh();
  }

  // -------------------------------------------------------------- where things are

  /** Call after anything that shows, hides or enables a control. */
  refresh() {
    const r = this.r, { mode, soft } = r.touch ?? {}, html = document.documentElement;
    const may = r.active && !r.denied && !r.viewOnly;
    // A soft keyboard takes room, in some browsers from the page itself. That is no other screen.
    if (!soft) this.small = html.clientWidth < SMALL.width || html.clientHeight < SMALL.height;
    $('remote').classList.toggle('small', this.small);
    $('bar').hidden = this.small;
    $('ball').hidden = !this.small;

    $('r-keyboard').hidden = $('p-touch').hidden = !mode;
    $('r-denied').hidden = !r.denied;
    $('r-watch').hidden = r.denied;
    $('r-watch').ariaPressed = String(!!r.viewOnly);
    $('r-files').hidden = !r.files?.may;
    $('r-tag').hidden = !r.viewOnly || r.denied || !this.small;
    for (const i of ['r-keyboard', 't-right', 't-hold', 'r-special', 'p-paste']) $(i).disabled = !may;
    $('t-right').ariaPressed = String(!!r.right);
    $('t-hold').ariaPressed = String(!!r.hold);
    $('p-lock').disabled = $('r-lock').disabled = !r.active || r.denied;
    $('p-lock-help').textContent = t(r.denied ? 'input_denied' : 'leave_lock_help');
    // Swapping is for a real keyboard only.
    $('r-swap-box').hidden = !r.mixed || (isCoarse() && !r.realKeys);
    $('r-full').hidden = !document.fullscreenEnabled;
    $('p-home').hidden = document.fullscreenEnabled || matchMedia('(display-mode: standalone)').matches || !!navigator.standalone;
    check('touch', mode || 'off');

    const is = [this.small, html.clientWidth, !!document.fullscreenElement, ...BAR.map(e => e.hidden + (e.id === 'r-rtt' ? '' : e.textContent.length))].join();
    if (is !== this.was) { this.was = is; this.arrange(); }
    this.placeBall();
    this.mark();
  }

  arrange() {
    const bar = $('bar'), top = $('r-top');
    const focus = document.activeElement;
    const last = b => b.id === 'r-leave' || b.id === 'r-leave-more';
    for (const e of BAR) {
      if (!this.small || last(e) || !(e.dataset.slot || e.id === 'r-copy' || e.id === 'r-denied')) bar.append(e);
      else if (e.id === 'r-keyboard') $(e.dataset.slot).prepend(e);
      else (e.dataset.slot ? $(e.dataset.slot) : top).append(e);
    }
    if (!this.small) {
      for (const id of LEAVE_FIRST) {
        if (bar.scrollWidth <= bar.clientWidth) break;
        const e = $(id);
        if (e && !e.hidden) $(e.dataset.slot)[id === 'r-keyboard' ? 'prepend' : 'append'](e);
      }
    }
    if (focus !== document.activeElement && focus?.isConnected) focus.focus?.({ preventScroll: true });
  }

  // -------------------------------------------------------------- the round button

  wireBall(on) {
    const ball = $('ball');
    let from = null, moved = false;
    on(ball, 'pointerdown', e => {
      const b = ball.getBoundingClientRect();
      from = [e.clientX, e.clientY, b.left, b.top];
      moved = false;
      ball.setPointerCapture(e.pointerId);
      this.fade();
    });
    on(ball, 'pointermove', e => {
      if (!from) return;
      const [dx, dy] = [e.clientX - from[0], e.clientY - from[1]];
      if (!moved && Math.hypot(dx, dy) <= SLOP) return;
      moved = true;
      const a = $('area').getBoundingClientRect();
      ball.style.left = from[2] + dx - a.left + 'px';
      ball.style.top = from[3] + dy - a.top + 'px';
    });
    on(ball, 'pointerup pointercancel', () => {
      from = null;
      if (!moved) return;
      const b = ball.getBoundingClientRect(), a = $('area').getBoundingClientRect(), room = this.room();
      const side = b.left + b.width / 2 < a.left + a.width / 2 ? 'left' : 'right';
      const part = Math.round(100 * (b.top - a.top - room.top) / Math.max(1, room.bottom - room.top));
      prefs.set('ball', `${side}:${Math.min(100, Math.max(0, part))}`);
      this.placeBall();
      // The click of this very drag, if there is one, comes before the timer.
      setTimeout(() => { moved = false; });
    });
    on(ball, 'click', () => { if (!moved) this.open(); });
    on(ball, 'focus', () => this.fade());
  }

  /** Between which edges its corner may be: off the notch, and above the row of keys. */
  room() {
    const a = $('area'), row = $('row'), css = getComputedStyle($('ball'));
    // The margins hold the safe areas, which only CSS knows. 用外边距属性读出安全区。
    const safe = side => parseFloat(css['scrollMargin' + side]) || 0;
    const low = row.hidden ? a.clientHeight - safe('Bottom') : row.offsetTop;
    const top = EDGE + safe('Top');
    return { left: EDGE + safe('Left'), right: a.clientWidth - EDGE - safe('Right') - BALL, top, bottom: Math.max(top, low - EDGE - BALL) };
  }

  placeBall() {
    if (!this.small) return;
    const [side, part] = prefs.get('ball', 'right:50').split(':'), room = this.room();
    const p = Math.min(100, Math.max(0, +part || 0)) / 100, { style } = $('ball');
    style.left = room[side === 'left' ? 'left' : 'right'] + 'px';
    style.top = room.top + p * (room.bottom - room.top) + 'px';
  }

  fade() {
    clearTimeout(this.fading);
    $('ball').classList.remove('idle');
    if ($('ball-mark').hidden) this.fading = setTimeout(() => $('ball').classList.add('idle'), FADE_MS);
  }

  /** One sign for what somebody has to know while there is no bar. */
  mark() {
    const r = this.r, sign = $('ball-mark');
    $('r-files').classList.toggle('missed', !!r.files?.missed);
    const [mark, word] = !$('r-notice').hidden || !$('r-blocked').hidden ? ['!', ''] : r.files?.missed && r.files.may ? ['!', 'f_missed'] : r.files?.busy ? ['⇅', 'files'] : r.hold ? ['↔', 't_hold'] : r.right ? ['▐', 't_right'] : ['', ''];
    if (sign.textContent !== mark || sign.hidden !== !mark) {
      sign.textContent = mark;
      sign.hidden = !mark;
      $('ball').ariaLabel = t('menu') + (word ? `. ${t(word)}` : '');
      this.fade();
    }
  }

  // -------------------------------------------------------------- the panel

  open() {
    this.r.do(s => s.release());
    this.r.touch.close(false);
    this.refresh();
    $('panel').showModal();
    $('p-body').scrollTop = 0;
    this.details();
  }

  close() { if ($('panel').open) $('panel').close(); }

  details() {
    clearInterval(this.counting);
    if (!$('panel').open || !$('p-details').open) return;
    let last;
    const count = () => {
      const s = this.r.stats();
      if (!s) return;
      const [codec, pictures, bytes, queue, restarts, platform, version] = s, at = now();
      const rate = last && at > last.at ? `${((pictures - last.pictures) / (at - last.at) * 1000).toFixed(0)} fps · ${((bytes - last.bytes) * 8 / (at - last.at) / 1000).toFixed(2)} Mbps` : '…';
      if (!last || at - last.at > 900) last = { at, pictures, bytes };
      const sec = (at - this.r.since) / 1000 | 0, two = n => String(n).padStart(2, '0');
      const lines = [
        ['d_rtt', $('r-rtt').textContent || '…'], ['d_picture', [codec, this.r.shape].filter(Boolean).join(' · ') || '…'], ['d_rate', rate],
        ['d_queue', queue], ['d_restarts', restarts], ['d_peer', `${platform} · QRDesk ${version}`], ['d_path', t('d_path_is')],
        ['d_time', `${sec / 3600 | 0}:${two((sec / 60 | 0) % 60)}:${two(sec % 60)}`],
      ].map(([k, v]) => [t(k), String(v)]);
      this.text = lines.map(l => l.join(': ')).join('\n');
      $('p-list').replaceChildren(...lines.flatMap(([k, v]) => { const a = document.createElement('dt'), b = document.createElement('dd'); a.textContent = k; b.textContent = v; return [a, b]; }));
    };
    count();
    this.counting = setInterval(count, 1000);
  }

  /** A question with buttons: [word, value] each. `undefined`: closed without an answer. */
  ask(text, buttons) {
    const d = $('ask');
    if (d.open) d.close();
    $('ask-text').textContent = text;
    return new Promise(done => {
      let answer;
      $('ask-buttons').replaceChildren(...buttons.map(([word, value], i) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = t(word);
        if (!i) b.className = 'main';
        b.onclick = () => { answer = value; d.close(); };
        return b;
      }));
      d.addEventListener('close', () => { this.r.focus(); done(answer); }, { once: true });
      d.showModal();
    });
  }

  // -------------------------------------------------------------- pasting and typing a text

  wirePaste(on) {
    const d = $('paste'), text = $('paste-text');
    const check = () => {
      const may = this.r.active && !this.r.denied && !this.r.viewOnly, clip = $('r-clip').checked && !this.r.noClip;
      const [n, , most] = typing_plan(text.value);
      $('paste-there').disabled = !may || !clip || !text.value;
      $('paste-type').disabled = !may || !n || n > most;
      $('paste-why').textContent = !may ? t(this.r.denied ? 'input_denied' : 'watch_only') : n > most ? t('type_too_long') : clip ? '' : t('paste_no_clip');
    };
    this.checkPaste = check;
    on(text, 'input', check);
    on($('paste-close'), 'click', () => d.close());
    on(d, 'close', () => {
      text.value = '';
      if (this.wasSoft) this.r.touch.open(); else this.r.focus();
    });
    on($('paste-there'), 'click', () => { const v = text.value; d.close(); this.r.do(s => s.paste_text(now(), v)); });
    on($('paste-type'), 'click', async () => {
      const v = text.value, enters = typing_plan(v)[1];
      // In a terminal a line break runs what was typed.
      if (enters && !(await this.ask(t('type_enter_warn').replace('{n}', enters), [['type_go', true], ['cancel', false]]))) return;
      d.close();
      this.r.do(s => s.type_text(now(), v));
    });
    on($('r-typing-stop'), 'click', () => { this.r.do(s => s.stop_typing()); this.r.focus(); });
  }

  paste(text = '') {
    if ($('paste').open) return;
    this.wasSoft = this.r.touch.soft;
    this.r.do(s => s.release());
    this.r.touch.close(false);
    $('paste').showModal();
    $('paste-text').value = text;
    $('paste-text').focus();
    this.checkPaste();
  }

  typing(sent, all, over) {
    this.r.touch.quick(!over, 'typing');
    $('r-typing').hidden = over;
    const fill = k => t(k).replace('{n}', sent).replace('{m}', all);
    $('r-typing-text').textContent = over ? '' : fill('type_progress');
    if (over && sent < all) this.r.toast(fill('type_stopped'));
  }

  // -------------------------------------------------------------- the light

  /** Somebody touched something. */
  stir() {
    const long = now() - this.touched > ASLEEP_MS;
    this.touched = now();
    if (long) this.light();
  }

  async light() {
    const on = this.wake && this.r.active && !document.hidden && !this.r.off.signal.aborted
      && (now() - this.touched < ASLEEP_MS || !!this.r.files?.busy);
    if (!on) { const l = this.lamp; this.lamp = null; l?.release?.().catch(() => {}); return; }
    if (this.lamp || !navigator.wakeLock) return;
    const mine = this.lamp = {};
    try {
      const l = await navigator.wakeLock.request('screen');
      // Not wanted any more by now.
      if (this.lamp !== mine) return void l.release().catch(() => {});
      this.lamp = l;
      l.addEventListener('release', () => { if (this.lamp === l) this.lamp = null; });
    } catch { if (this.lamp === mine) this.lamp = null; } // a low battery, for one
  }
}

const radios = n => document.querySelectorAll(`#panel input[name="${n}"]`);
function check(n, v) { for (const i of radios(n)) i.checked = i.value === v; }
