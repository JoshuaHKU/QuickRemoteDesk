//! The session as the page sees it: numbers, strings and byte arrays in, a list of actions out.
//! Nothing is decided here. The page's key and the session keys never leave this module.
//!
//! 给网页用的薄层，不做任何判断。页面私钥和会话密钥都不会离开本模块。

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use js_sys::{Array, Float64Array, Reflect, Uint8Array};
use qrd_web_core as core;
use rand_core::OsRng;
use wasm_bindgen::prelude::*;

/// One connection's key: made before the server is asked for a ticket, used up by [`Session`].
#[wasm_bindgen]
pub struct PageKey(qrd_e2e::PageKey);

#[wasm_bindgen]
impl PageKey {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(qrd_e2e::PageKey::new(&mut OsRng))
    }

    /// For `page_pk` of `/web/api/connect`.
    pub fn public(&self) -> String {
        B64.encode(self.0.public())
    }
}

#[wasm_bindgen]
pub struct Session(core::Session<OsRng>);

fn bytes<const N: usize>(b64: &str) -> Result<[u8; N], JsError> {
    B64.decode(b64)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| JsError::new("bad key"))
}

fn fps(n: u32) -> u32 {
    if n == core::FPS_HIGH {
        n
    } else {
        core::FPS_FULL
    }
}

fn quality(s: &str) -> core::Quality {
    match s {
        "low" => core::Quality::Low,
        "best" => core::Quality::Best,
        _ => core::Quality::Balanced,
    }
}

/// Fields of the object the page gives to [`Session::new`]. What is not there is false, nothing or
/// empty.
struct Options(JsValue);

impl Options {
    fn get(&self, name: &str) -> JsValue {
        Reflect::get(&self.0, &name.into()).unwrap_or(JsValue::UNDEFINED)
    }

    fn text(&self, name: &str) -> String {
        self.get(name).as_string().unwrap_or_default()
    }

    fn number(&self, name: &str) -> u32 {
        self.get(name).as_f64().unwrap_or_default() as u32
    }

    fn is(&self, name: &str) -> bool {
        self.get(name).as_bool().unwrap_or_default()
    }
}

impl Options {
    fn token(&self) -> Option<Vec<u8>> {
        let t = self.get("token");
        t.is_object().then(|| Uint8Array::new(&t).to_vec())
    }

    fn kept(&self) -> Option<core::ViewState> {
        let v = self.get("kept");
        let v = v.is_object().then(|| Float64Array::new(&v).to_vec())?;
        let v: [f64; 8] = v.try_into().ok()?;
        Some(core::ViewState {
            display: (v[0] as usize, v[1] as i32, v[2] as i32),
            view: [v[3], v[4], v[5], v[6], v[7]],
        })
    }
}

fn touch_mode(s: &str) -> Option<core::Mode> {
    match s {
        "pad" => Some(core::Mode::Pad),
        "direct" => Some(core::Mode::Direct),
        _ => None,
    }
}

fn list<const N: usize>(items: [JsValue; N]) -> JsValue {
    items.into_iter().collect::<Array>().into()
}

fn file(e: core::FileEvent) -> Array {
    use core::FileEvent::*;
    let number = |n: u64| JsValue::from(n as f64);
    let all: Vec<JsValue> = match e {
        Ready => vec!["ready".into()],
        Read { offset, len } => vec!["read".into(), number(offset), number(len)],
        Moved(n) => vec!["moved".into(), number(n)],
        Begin { name, size } => vec!["begin".into(), name.into(), number(size)],
        Data(d) => vec!["data".into(), Uint8Array::from(&d[..]).into()],
        Over { error, name } => vec!["over".into(), error.into(), name.into()],
        List {
            entries,
            skipped,
            error,
        } => {
            let entries: Array = entries
                .into_iter()
                .map(|e| list([e.key.into(), e.name.into(), number(e.size)]))
                .collect();
            vec!["list".into(), entries.into(), skipped.into(), error.into()]
        }
    };
    all.into_iter().collect()
}

fn act(a: core::Action) -> JsValue {
    use core::{Action::*, Ask, Permit};
    let data = |b: &[u8]| JsValue::from(Uint8Array::from(b));
    match a {
        Send(b) => list(["send".into(), data(&b)]),
        Active { host, platform } => list(["active".into(), host.into(), platform.into()]),
        Displays { list: l, current } => {
            let all: Array = l
                .into_iter()
                .map(|d| list([d.name.into(), d.width.into(), d.height.into()]))
                .collect();
            list(["displays".into(), all.into(), (current as u32).into()])
        }
        Configure(c) => list(["configure".into(), c.into()]),
        Decode { key, data: d } => list(["decode".into(), key.into(), data(&d)]),
        ResetDecoder => list(["reset".into()]),
        Cursor(c) => list([
            "cursor".into(),
            c.serial.into(),
            c.hot.0.into(),
            c.hot.1.into(),
            c.size.0.into(),
            c.size.1.into(),
            data(&c.rgba),
        ]),
        Clipboard(t) => list(["clipboard".into(), t.into()]),
        Ask(a) => {
            let (what, again) = match a {
                Ask::Password { again } => ("password", again),
                Ask::TwoFactor { again } => ("two_factor", again),
                Ask::Accept => ("accept", false),
            };
            list(["ask".into(), what.into(), again.into()])
        }
        Permission(p, on) => {
            let p = match p {
                Permit::Input => "input",
                Permit::Clipboard => "clipboard",
            };
            list(["permission".into(), p.into(), on.into()])
        }
        Rtt(ms) => list(["rtt".into(), ms.into()]),
        Notice(c) => list(["notice".into(), c.into()]),
        Blocked(c) => list(["blocked".into(), c.into()]),
        Status(s) => {
            let (code, secs) = match s {
                core::Status::Fine => ("", 0),
                core::Status::Slow(n) => ("slow", n),
                core::Status::Stalled(n) => ("stalled", n),
                core::Status::Picture => ("picture", 0),
                core::Status::PictureLong => ("picture_long", 0),
                core::Status::Decoder => ("decoder", 0),
            };
            list(["status".into(), code.into(), secs.into()])
        }
        View { scale, x, y } => list(["view".into(), scale.into(), x.into(), y.into()]),
        Pointer { x, y } => list(["pointer".into(), x.into(), y.into()]),
        Feedback(f) => {
            let f = match f {
                core::Feedback::None => "",
                core::Feedback::Long => "long",
                core::Feedback::Drag => "drag",
            };
            list(["feedback".into(), f.into()])
        }
        HoldOff => list(["hold_off".into()]),
        RightOff => list(["right_off".into()]),
        Field(t) => list(["field".into(), t.into()]),
        Modifiers(m) => {
            let all: Array = m.into_iter().map(|m| JsValue::from(m as u32)).collect();
            list(["modifiers".into(), all.into()])
        }
        Typing { sent, all, over } => list([
            "typing".into(),
            (sent as u32).into(),
            (all as u32).into(),
            over.into(),
        ]),
        Lock(c) => list(["lock".into(), c.into()]),
        FilesAllowed(on) => list(["files".into(), on.into()]),
        Grant { token, error } => list(["grant".into(), data(&token), error.into()]),
        File(e) => {
            let all = file(e);
            all.unshift(&"file".into());
            all.into()
        }
        Say(t) => list(["say".into(), t.into()]),
        Close { code, text } => list(["close".into(), code.into(), text.into()]),
    }
}

/// Times are `performance.now()`. After any call, `take` gives what is to be done.
#[wasm_bindgen]
impl Session {
    /// `peer`, `nonce`: from the server's `peer` message. `options`, all of them optional:
    /// `name`, `local` (`mac`, `windows`), `codecs` (names this browser decodes, separated by
    /// commas), `quality`, `fps`, `keep`, `view_only`, `touch` (`pad`, `direct`), `width`,
    /// `height`, `display`, `swap`, `clipboard`, `kept` (`view_state` of the last one). With `token` it is a connection for files, and only
    /// `name` counts.
    #[wasm_bindgen(constructor)]
    pub fn new(
        now: f64,
        key: PageKey,
        server_pk: &str,
        target: &str,
        peer: &str,
        nonce: &str,
        options: JsValue,
    ) -> Result<Session, JsError> {
        let o = Options(options);
        let codecs = o.text("codecs");
        let has = |c| codecs.split(',').any(|x| x == c);
        let cfg = core::Config {
            server_pk: bytes(server_pk)?,
            target: target.to_owned(),
            signed_device: B64.decode(peer).map_err(|_| JsError::new("bad key"))?,
            nonce: bytes(nonce)?,
            name: o.text("name"),
            local: match o.text("local").as_str() {
                "mac" => core::Local::Mac,
                "windows" => core::Local::Windows,
                _ => core::Local::Other,
            },
            codecs: core::Codecs {
                vp8: has("vp8"),
                vp9: has("vp9"),
                av1: has("av1"),
                h264: has("h264"),
                h265: has("h265"),
            },
            quality: quality(&o.text("quality")),
            fps: fps(o.number("fps")),
            keep_resolution: o.is("keep"),
            view_only: o.is("view_only"),
            touch: touch_mode(&o.text("touch")),
            view: (o.number("width").max(1), o.number("height").max(1)),
            kept: o.kept(),
            display: o.number("display") as usize,
            swap: o.is("swap"),
            clipboard: o.is("clipboard"),
            files: o.token(),
        };
        Ok(Self(core::Session::new(now as u64, cfg, key.0, OsRng)))
    }

    /// Actions as arrays: the name, then its values.
    pub fn take(&mut self) -> Array {
        self.0.take().into_iter().map(act).collect()
    }

    pub fn on_frame(&mut self, now: f64, frame: &[u8]) {
        self.0.on_frame(now as u64, frame);
    }

    pub fn on_tick(&mut self, now: f64) {
        self.0.on_tick(now as u64);
    }

    pub fn on_decoder(&mut self, now: f64, queue: u32, decoded: bool) {
        self.0.on_decoder(now as u64, queue, decoded);
    }

    pub fn on_decoder_error(&mut self, now: f64) {
        self.0.on_decoder_error(now as u64);
    }

    pub fn password(&mut self, now: f64, password: &str) {
        self.0.password(now as u64, password);
    }

    pub fn two_factor(&mut self, now: f64, code: &str) {
        self.0.two_factor(now as u64, code);
    }

    #[allow(clippy::fn_params_excessive_bools)]
    pub fn key(&mut self, now: f64, code: &str, down: bool, caps: bool, num: bool, altgr: bool) {
        let k = core::Key {
            code,
            down,
            caps,
            num,
            altgr,
        };
        self.0.key(now as u64, k);
    }

    pub fn paste(&mut self, now: f64, text: &str, code: &str) {
        self.0.paste(now as u64, text, code);
    }

    pub fn paste_text(&mut self, now: f64, text: &str) {
        self.0.paste_text(now as u64, text);
    }

    pub fn type_text(&mut self, now: f64, text: &str) {
        self.0.type_text(now as u64, text);
    }

    pub fn stop_typing(&mut self) {
        self.0.stop_typing();
    }

    pub fn text(&mut self, t: &str) {
        self.0.text(t);
    }

    pub fn special(&mut self, now: f64, what: &str) {
        match what {
            "ctrl_alt_del" => self.0.ctrl_alt_del(now as u64),
            "lock_screen" => self.0.lock_screen(),
            "switch_window" => self.0.switch_window(now as u64),
            _ => {}
        }
    }

    pub fn mouse_move(&mut self, x: f64, y: f64) {
        self.0.mouse_move(x, y);
    }

    pub fn button(&mut self, now: f64, button: u32, down: bool) {
        self.0.button(now as u64, button, down);
    }

    pub fn wheel(&mut self, now: f64, dx: f64, dy: f64) {
        self.0.wheel(now as u64, dx, dy);
    }

    /// `phase`: 0 start, 1 move, 2 end, 3 cancel. `points`: number, x and y of every finger that
    /// is down now.
    pub fn touch(&mut self, now: f64, phase: u32, points: &[f64]) {
        let phase = match phase {
            0 => core::Phase::Start,
            1 => core::Phase::Move,
            2 => core::Phase::End,
            _ => core::Phase::Cancel,
        };
        let points: Vec<core::Point> = points
            .chunks_exact(3)
            .map(|p| (p[0] as i64, p[1], p[2]))
            .collect();
        self.0.touch(now as u64, phase, &points);
    }

    pub fn on_quick_tick(&mut self, now: f64) {
        self.0.on_quick_tick(now as u64);
    }

    pub fn set_touch(&mut self, mode: &str) {
        self.0.set_touch(touch_mode(mode));
    }

    pub fn set_hold(&mut self, on: bool) {
        self.0.set_hold(on);
    }

    pub fn set_right(&mut self, on: bool) {
        self.0.set_right(on);
    }

    pub fn set_area(&mut self, width: f64, height: f64, covered: f64) {
        self.0.set_area(width, height, covered);
    }

    pub fn fit(&mut self, now: f64) {
        self.0.fit(now as u64);
    }

    pub fn soft_open(&mut self, now: f64, open: bool) {
        self.0.soft_open(now as u64, open);
    }

    pub fn soft_compose(&mut self) {
        self.0.soft_compose();
    }

    pub fn soft_composed(&mut self, now: f64, value: &str) {
        self.0.soft_composed(now as u64, value);
    }

    pub fn soft_converts(&mut self) {
        self.0.soft_converts();
    }

    pub fn soft_learned(&self) -> bool {
        self.0.soft_learned()
    }

    pub fn soft_learn(&mut self, converts: bool) {
        self.0.soft_learn(converts);
    }

    pub fn soft_finish(&mut self, now: f64) {
        self.0.soft_finish(now as u64);
    }

    pub fn soft_ready(&mut self, now: f64) -> bool {
        self.0.soft_ready(now as u64)
    }

    /// Is the connection still there, now that the network or the computer is back?
    pub fn check(&mut self, now: f64) {
        self.0.check(now as u64, core::CHECK_BUSY);
    }

    pub fn soft_input(&mut self, now: f64, value: &str, composing: bool) {
        self.0.soft_input(now as u64, value, composing);
    }

    /// `shift`: of a real keyboard.
    pub fn soft_key(&mut self, now: f64, code: &str, shift: bool) {
        self.0.soft_key(now as u64, code, shift);
    }

    /// 0 Ctrl, 1 Meta, 2 Alt, 3 Shift.
    pub fn soft_modifier(&mut self, now: f64, i: u32) {
        self.0.soft_modifier(now as u64, i as usize);
    }

    pub fn release(&mut self) {
        self.0.release();
    }

    pub fn switch_display(&mut self, now: f64, i: u32) {
        self.0.switch_display(now as u64, i as usize);
    }

    pub fn set_quality(&mut self, q: &str) {
        self.0.set_quality(quality(q));
    }

    pub fn set_fps(&mut self, now: f64, n: u32) {
        self.0.set_fps(now as u64, fps(n));
    }

    pub fn set_keep(&mut self, on: bool) {
        self.0.set_keep_resolution(on);
    }

    /// For `kept`; empty if there was no picture.
    pub fn view_state(&self) -> Vec<f64> {
        let Some(s) = self.0.view_state() else {
            return vec![];
        };
        let (i, w, h) = s.display;
        let mut v = vec![i as f64, w.into(), h.into()];
        v.extend(s.view);
        v
    }

    pub fn set_view_only(&mut self, on: bool) {
        self.0.set_view_only(on);
    }

    pub fn lock_and_leave(&mut self, now: f64) {
        self.0.lock_and_leave(now as u64);
    }

    pub fn is_locking(&self) -> bool {
        self.0.is_locking()
    }

    pub fn ask_files(&mut self, now: f64) {
        self.0.ask_files(now as u64);
    }

    pub fn may_fetch(&self) -> bool {
        self.0.may_fetch()
    }

    pub fn open_folder(&mut self, to_browser: bool) {
        self.0.open_folder(to_browser);
    }

    pub fn set_moving(&mut self, on: bool) {
        self.0.set_moving(on);
    }

    pub fn upload(&mut self, now: f64, name: &str, size: f64) {
        self.0.upload(now as u64, name, size as u64);
    }

    pub fn fetch(&mut self, now: f64, key: u32) {
        self.0.fetch(now as u64, key);
    }

    pub fn list_files(&mut self, now: f64) {
        self.0.list_files(now as u64);
    }

    pub fn cancel_file(&mut self, now: f64) {
        self.0.cancel_file(now as u64);
    }

    pub fn file_data(&mut self, now: f64, data: Vec<u8>) {
        self.0.file_data(now as u64, data);
    }

    pub fn on_files_tick(&mut self, now: f64, buffered: f64, window: f64) {
        self.0
            .on_files_tick(now as u64, buffered as u64, window as u64);
    }

    /// Codec, pictures and bytes since the beginning, frames waiting, decoders thrown away, the
    /// device's system and version.
    pub fn stats(&self) -> Array {
        let s = self.0.stats();
        let all: [JsValue; 7] = [
            s.codec.into(),
            (s.pictures as f64).into(),
            (s.bytes as f64).into(),
            s.queue.into(),
            s.restarts.into(),
            s.platform.into(),
            s.version.into(),
        ];
        all.into_iter().collect()
    }

    pub fn set_swap(&mut self, swap: bool) {
        self.0.set_swap(swap);
    }

    pub fn set_clipboard(&mut self, on: bool) {
        self.0.set_clipboard(on);
    }

    pub fn set_view(&mut self, now: f64, width: u32, height: u32) {
        self.0.set_view(now as u64, (width, height));
    }

    pub fn set_hidden(&mut self, now: f64, hidden: bool) {
        self.0.set_hidden(now as u64, hidden);
    }

    pub fn leave(&mut self) {
        self.0.leave();
    }
}

/// See [`core::Pace`].
#[wasm_bindgen]
#[derive(Default)]
pub struct Pace(core::Pace);

#[wasm_bindgen]
impl Pace {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn window(&self) -> f64 {
        self.0.window() as f64
    }

    pub fn set_moving(&mut self, now: f64, on: bool) {
        self.0.set_moving(now as u64, on);
    }

    pub fn on_rtt(&mut self, now: f64, ms: f64) {
        self.0.on_rtt(now as u64, ms as u64);
    }

    pub fn on_tick(&mut self, now: f64, hidden: bool) {
        self.0.on_tick(now as u64, hidden);
    }
}

/// The largest file that goes there, and the largest that is fetched.
#[wasm_bindgen]
pub fn file_limits() -> Vec<f64> {
    vec![core::UPLOAD_MAX as f64, core::FETCH_MAX as f64]
}

/// Milliseconds until the next try, or `undefined`: do not try by yourself.
#[wasm_bindgen]
pub fn retry_after(code: &str, attempt: u32, again: bool) -> Option<u32> {
    core::retry_after(code, attempt, again)
}

/// What to do with a `keydown`: `keys`, `leave`, or the key to press at once.
#[wasm_bindgen]
pub fn route(
    code: &str,
    key: &str,
    key_code: u32,
    composing: bool,
    chord: bool,
    open: bool,
) -> String {
    match core::route(code, key, key_code, composing, chord, open) {
        core::Route::Keys => "keys",
        core::Route::Direct(k) => k,
        core::Route::Leave => "leave",
    }
    .into()
}

/// How many characters typing this would be, how often Enter is pressed, and the most there may
/// be.
#[wasm_bindgen]
pub fn typing_plan(text: &str) -> Vec<u32> {
    let (n, enters) = core::plan(text);
    vec![n as u32, enters as u32, core::TYPING_LONGEST as u32]
}

/// A QR code for the authenticator app: the side, then the modules row by row, 1 = dark. Made
/// here, so the secret goes nowhere else.
///
/// 给验证器应用扫的二维码，在本地生成，密钥不经过任何别处。
#[wasm_bindgen]
pub fn qr(text: &str) -> Option<Vec<u8>> {
    let q = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).ok()?;
    let n = q.size();
    let dots = (0..n * n).map(|i| u8::from(q.get_module(i % n, i / n)));
    Some(std::iter::once(n as u8).chain(dots).collect())
}

/// For `test/unit.mjs`: the same line as `cargo test -p qrd-e2e` prints.
#[cfg(feature = "vectors")]
#[wasm_bindgen]
pub fn vectors(json: &str) -> String {
    qrd_e2e::vectors::run(json)
}
