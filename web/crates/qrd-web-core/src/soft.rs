//! The soft keyboard of a phone, and the row of keys above it (doc 71 §2.6).
//!
//! A soft keyboard tells little about keys; what counts is how the hidden text field changes. This
//! compares its text before and after, and makes of the difference what a keyboard would send.
//! While an input method is composing nothing is sent. Every rule that depends on what real phones
//! do is here: [`route`], [`FILLER`], [`FILLERS`], [`IDLE`].
//!
//! 手机软键盘，以及它上方的一行快捷键。软键盘几乎不报告按键，要看隐藏输入框的文字怎样变化：比较前后
//! 的差别，换成键盘会发出的内容。输入法组字期间什么都不发。取决于真机表现的规则都集中在本文件：
//! [`route`]、[`FILLER`]、[`FILLERS`]、[`IDLE`]。

use qrd_keymap::{position, Platform};

/// The field always holds a few of these, so that deleting in an "empty" one can be seen. Real
/// phones decide which character disturbs input methods least (doc 71 §1, item 21).
/// 输入框里始终留几个占位字符，空框时按退格才看得出来。用哪个字符对输入法影响最小，以真机实测为准。
pub const FILLER: char = '\u{200b}';
///
/// Backspace is left to the browser, and every one takes a filler away. A phone repeats it while it is
/// held only as long as there is something to delete, and perhaps not when the field is written to
/// meanwhile. So there are enough of them for a long press; they are put back when it rests.
/// 退格交给浏览器，每次删掉一个占位字符。手机按住退格时，要有东西可删才会继续重复，中途改写输入框也
/// 可能打断它，所以占位要够长按用，停手后才补。
pub const FILLERS: usize = 400;
/// The field is emptied after this long without a change, never at once: some input methods lose
/// their way when it changes under them.
pub const IDLE: u64 = 1000;
/// Or when it holds more characters than this.
const LONGEST: usize = 200;
/// A modifier tapped twice within this time stays on.
const TWICE: u64 = 400;
/// What the browser says about a composition that ended here may come so much later.
const LATE: u64 = 500;

/// What goes to the other computer, or into the text field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Do {
    /// Keys pressed in this order and let go of again.
    Chord(Vec<&'static str>),
    Text(String),
    Field(String),
    /// The word has to be chosen first; the key did nothing.
    Choose,
    /// What was not chosen is gone, not sent.
    Dropped,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sticky {
    #[default]
    Off,
    /// For the next key or click only.
    Once,
    Locked,
}

/// In the order they are pressed.
pub const MODIFIERS: [&str; 4] = ["ControlLeft", "MetaLeft", "AltLeft", "ShiftLeft"];

/// Who deals with a `keydown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// An ordinary key, by its position.
    Keys,
    /// This one, pressed and let go of at once.
    Direct(&'static str),
    /// The browser: the text field changes, and that is looked at.
    Leave,
}

/// `code`, `key`, `key_code` as in `KeyboardEvent`. `open`: the soft keyboard was asked for.
/// `chord`: Ctrl or Cmd is down.
///
/// Backspace of an open soft keyboard goes to the field: what it deletes is what counts.
///
/// Phones leave `code` empty and often give 229 for everything; keyboards connected to them, and
/// all desktop browsers, name the position.
///
/// 决定一次 `keydown` 由谁处理。手机软键盘的 `code` 常为空，`keyCode` 多为 229；外接键盘和桌面浏览器会
/// 给出键位。
pub fn route(
    code: &str,
    key: &str,
    key_code: u32,
    composing: bool,
    chord: bool,
    open: bool,
) -> Route {
    const PLAIN: [&str; 13] = [
        "Enter",
        "Backspace",
        "Tab",
        "Escape",
        "Delete",
        "ArrowLeft",
        "ArrowUp",
        "ArrowRight",
        "ArrowDown",
        "Home",
        "End",
        "PageUp",
        "PageDown",
    ];
    if composing || key_code == 229 {
        return Route::Leave;
    }
    let plain = PLAIN.into_iter().find(|n| *n == key);
    if !open && !code.is_empty() {
        return Route::Keys;
    }
    let known = position(code, Platform::Linux).is_some();
    if known && chord {
        return Route::Keys;
    }
    if open && key == "Backspace" {
        return Route::Leave;
    }
    if let Some(n) = plain {
        return Route::Direct(n);
    }
    // Keys that write nothing. Shift is part of what the soft keyboard writes.
    let writes = key.chars().count() == 1;
    let other = ["Shift", "CapsLock", "Dead", "Process", "Unidentified"].contains(&key);
    if known && !writes && !other {
        Route::Keys
    } else {
        Route::Leave
    }
}

/// The key that writes this character on an American keyboard, and whether with Shift.
pub fn us_key(c: char) -> Option<(&'static str, bool)> {
    const LETTERS: [&str; 26] = [
        "KeyA", "KeyB", "KeyC", "KeyD", "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ", "KeyK",
        "KeyL", "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR", "KeyS", "KeyT", "KeyU", "KeyV",
        "KeyW", "KeyX", "KeyY", "KeyZ",
    ];
    /// Without Shift, with Shift, the key.
    const REST: [(char, char, &str); 22] = [
        ('0', ')', "Digit0"),
        ('1', '!', "Digit1"),
        ('2', '@', "Digit2"),
        ('3', '#', "Digit3"),
        ('4', '$', "Digit4"),
        ('5', '%', "Digit5"),
        ('6', '^', "Digit6"),
        ('7', '&', "Digit7"),
        ('8', '*', "Digit8"),
        ('9', '(', "Digit9"),
        ('-', '_', "Minus"),
        ('=', '+', "Equal"),
        ('[', '{', "BracketLeft"),
        (']', '}', "BracketRight"),
        ('\\', '|', "Backslash"),
        (';', ':', "Semicolon"),
        ('\'', '"', "Quote"),
        ('`', '~', "Backquote"),
        (',', '<', "Comma"),
        ('.', '>', "Period"),
        ('/', '?', "Slash"),
        (' ', ' ', "Space"),
    ];
    if c.is_ascii_alphabetic() {
        let i = c.to_ascii_lowercase() as usize - 'a' as usize;
        return Some((LETTERS[i], c.is_ascii_uppercase()));
    }
    REST.iter()
        .find(|(a, b, _)| *a == c || *b == c)
        .map(|(a, _, k)| (*k, *a != c))
}

/// The keys of the row that write nothing by themselves, and those of [`route`].
pub fn row_key(code: &str) -> Option<&'static str> {
    const ROW: [&str; 26] = [
        "Enter",
        "Backspace",
        "Tab",
        "Escape",
        "Delete",
        "ArrowLeft",
        "ArrowUp",
        "ArrowRight",
        "ArrowDown",
        "Home",
        "End",
        "PageUp",
        "PageDown",
        "F1",
        "F2",
        "F3",
        "F4",
        "F5",
        "F6",
        "F7",
        "F8",
        "F9",
        "F10",
        "F11",
        "F12",
        "Insert",
    ];
    ROW.into_iter().find(|c| *c == code)
}

/// Splits into what one press of Backspace takes away: marks, skin tones and joined emoji belong
/// to the character before them.
fn letters(s: &str) -> Vec<&str> {
    let (mut cuts, mut joined, mut flag) = (vec![], false, false);
    for (i, c) in s.char_indices() {
        let mark = matches!(c, '\u{300}'..='\u{36f}' | '\u{fe00}'..='\u{fe0f}' | '\u{20e3}' | '\u{200d}' | '\u{1f3fb}'..='\u{1f3ff}');
        let half = matches!(c, '\u{1f1e6}'..='\u{1f1ff}');
        let second = half && flag;
        if i == 0 || !(mark || joined || second) {
            cuts.push(i);
        }
        joined = c == '\u{200d}';
        flag = half && !second;
    }
    cuts.push(s.len());
    cuts.windows(2).map(|w| &s[w[0]..w[1]]).collect()
}

/// A composition that something else ended here, while the browser may still go on with it.
struct Ended {
    /// What it held then, sent already. `None`: it was dropped.
    sent: Option<String>,
    /// If it was dropped: the letters, and what was sent before them and stood in the field.
    held: (String, String),
    at: u64,
    /// The browser has said that it is over.
    over: bool,
}

/// Composing and everything else go out in the order of the user's actions: a key of the row or a
/// click ends the composition here first. The browser does not know about it and may still report
/// the same text once more, or a correction of it, which would then land in another place. So what
/// it says about that composition counts only as far as it goes beyond what was sent.
///
/// 组字和其他操作按用户的次序发出：点快捷键或点画面，都先在这里结束组字。浏览器并不知道，可能把同样的
/// 文字再报一次，或再更正它，而那时光标已在别处。所以同一次组字后来的内容，只认超出已发出部分的那些。
pub struct Soft {
    /// What the field held when it was last looked at.
    field: String,
    composing: bool,
    /// What it holds while composing.
    pending: String,
    ended: Option<Ended>,
    /// The input method turns letters into other words (Pinyin): letters alone are not what the
    /// user means. Learned from what comes out in the end; Android composes English as well.
    /// 输入法会把字母转成别的字（如拼音），光有字母还不是用户要的内容。从最后得到的文字学到；安卓打
    /// 英文也组字，所以不能一概而论。
    converts: bool,
    /// That is so whatever comes out, see [`Soft::set_converts`].
    always: bool,
    /// Letters were seen in this composition.
    spelt: bool,
    /// Those that still wait for a word, as far as this composition tells.
    letters: Option<String>,
    changed: Option<u64>,
    mods: [Sticky; 4],
    tapped: Option<(usize, u64)>,
}

fn filled() -> String {
    std::iter::repeat_n(FILLER, FILLERS).collect()
}

/// What `new` has behind `old`, or all of it if it is something else.
fn added<'a>(old: &str, new: &'a str) -> &'a str {
    new.strip_prefix(old).unwrap_or(new)
}

/// Input methods put spaces of several kinds and apostrophes between syllables.
fn parts(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\'' | '\u{2018}' | '\u{2019}')
}

fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || c == 'ü'
}

fn is_plain(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii() || is_letter(c) || parts(c))
}

fn spells(s: &str) -> bool {
    is_plain(s) && s.contains(is_letter)
}

/// The letters at the end, without what stands between them. Words are chosen from the front, so
/// this is what is left to choose. Nobody spells with capitals: `iPhone` is meant as it is.
///
/// 末尾的字母（去掉分隔）。选词从前往后，剩下的就在末尾。拼音不用大写，`iPhone` 这类就是用户要的文字。
fn tail(s: &str) -> String {
    let from = s.trim_end_matches(|c| is_letter(c) || parts(c)).len();
    let t: String = s[from..].chars().filter(|c| !parts(*c)).collect();
    if t.contains(|c: char| c.is_ascii_uppercase()) {
        return String::new();
    }
    t
}

fn written(s: &str) -> String {
    s.chars().filter(|c| *c != FILLER).collect()
}

impl Soft {
    pub fn new() -> Self {
        Self {
            field: filled(),
            composing: false,
            pending: String::new(),
            ended: None,
            converts: false,
            always: false,
            spelt: false,
            letters: None,
            changed: None,
            mods: [Sticky::Off; 4],
            tapped: None,
        }
    }

    pub fn mods(&self) -> [Sticky; 4] {
        self.mods
    }

    /// The keyboard is shown: an empty field, whatever it held.
    pub fn open(&mut self, out: &mut Vec<Do>) {
        self.composing = false;
        self.ended = None;
        self.field.clear();
        self.empty(out);
    }

    /// Something else moved the cursor over there, so what was written before is no longer what a
    /// correction would find.
    pub fn moved(&mut self, out: &mut Vec<Do>) {
        if !self.composing {
            self.empty(out);
        }
    }

    /// Where the browser composes only to convert, as on an iPhone, this is known from the start.
    pub fn set_converts(&mut self) {
        self.converts = true;
        self.always = true;
    }

    /// What was learned about the input method, for the next connection.
    pub fn converts(&self) -> bool {
        self.converts
    }

    pub fn learned(&mut self, converts: bool) {
        self.converts = converts || self.always;
    }

    /// Letters of a word that has not been chosen, also behind some that have: "你 hao".
    /// 还没选好的字母；前面已经选了一部分的也算，如“你 hao”。
    fn is_unchosen(&self) -> bool {
        let (old, new) = (written(&self.field), written(&self.pending));
        // Going back into a word that was sent is no new one.
        if !self.composing || !self.converts || old.starts_with(&new) {
            return false;
        }
        if spells(added(&old, &new)) {
            return true;
        }
        // Mending letters behind a word that was sent is not choosing.
        let same = old.chars().zip(new.chars()).take_while(|(a, b)| a == b);
        let fresh: String = new.chars().skip(same.count()).collect();
        !is_plain(&fresh) && self.letters.as_ref().is_some_and(|l| !l.is_empty())
    }

    /// Follows which letters are left: those at the end are, unless they came with the choice, as
    /// in "用 apple" for `yong pingguo`.
    ///
    /// 跟踪还剩哪些字母没选：末尾的就是，除非它们是随所选的词一起来的（`yong pingguo` 选成“用 apple”）。
    fn spell(&mut self, added: &str) {
        // An iPhone takes the text out for a moment.
        if added.is_empty() {
            return;
        }
        let new = tail(added);
        let left = match &self.letters {
            Some(old) if !spells(added) => {
                let goes_on = !old.is_empty() && new.starts_with(old.as_str());
                goes_on || old.ends_with(&new) || old.starts_with(&new)
            }
            _ => true,
        };
        self.letters = Some(if left { new } else { String::new() });
    }

    /// Before a key: `false` if there is a word to be chosen first.
    pub fn may_press(&mut self, now: u64, out: &mut Vec<Do>) -> bool {
        if self.is_unchosen() {
            out.push(Do::Choose);
            return false;
        }
        self.finish(now, out);
        true
    }

    /// Before a click, or when the keyboard goes: ends the composition with what it holds. A word
    /// that was not chosen is dropped; its letters are not what the user meant.
    ///
    /// 点击之前，或键盘收起时：按现有内容结束组字。还没选的词丢掉，那些字母不是用户要的内容。
    pub fn finish(&mut self, now: u64, out: &mut Vec<Do>) {
        if !self.composing {
            return;
        }
        let drop = self.is_unchosen();
        let before = written(&self.field);
        self.composing = false;
        let v = std::mem::take(&mut self.pending);
        if drop {
            out.push(Do::Dropped);
        } else {
            self.differ(&v, out);
        }
        self.ended = Some(Ended {
            sent: (!drop).then(|| written(&v)),
            held: (added(&before, &written(&v)).to_owned(), before),
            at: now,
            over: false,
        });
        self.field.clear(); // whatever the browser shows, it is put back
        self.empty(out);
    }

    /// The browser begins to compose, so nothing is left of what was before.
    pub fn compose(&mut self) {
        self.ended = None;
        self.spelt = false;
        self.letters = None;
    }

    /// The input method did not stop when its letters were dropped, and now there is something
    /// else. That was typed or chosen after the click and has never been sent, so it counts, in its
    /// order. Only a word that comes at once may be the browser's own doing: it is dropped too, and
    /// that is said again. `false`: nothing to look at.
    ///
    /// 丢掉字母时输入法没有停，现在内容变了：这是点击之后才打的或选的，从没发过，所以按次序照常处理。只有
    /// 紧接着出现的词可能是浏览器自己放进来的：同样丢掉，并再提示一次。返回 `false` 表示没有要处理的内容。
    fn goes_on(&mut self, now: u64, value: &str, composing: bool, out: &mut Vec<Do>) -> bool {
        let new = written(value);
        let Some(e) = self.ended.as_mut().filter(|e| e.sent.is_none()) else {
            return true;
        };
        // What was sent before the letters may stand there still.
        let before = e.held.1.clone();
        let sent = new.starts_with(&before);
        let more = if sent { &new[before.len()..] } else { &new };
        let bare = |s: &str| -> String { s.chars().filter(|c| !parts(*c)).collect() };
        if more.is_empty() || bare(more) == bare(&e.held.0) {
            return false;
        }
        if now < e.at + LATE && !(composing && spells(more)) {
            e.held.0 = more.to_owned();
            out.push(Do::Dropped);
            return false;
        }
        let fill = value.chars().take_while(|c| *c == FILLER);
        self.field = fill.chain(before.chars().filter(|_| sent)).collect();
        self.ended = None;
        true
    }

    /// The browser's composition is over, and the field holds `value`.
    pub fn composed(&mut self, now: u64, value: &str, out: &mut Vec<Do>) {
        self.goes_on(now, value, false, out);
        let Some(e) = self.ended.take() else {
            let (old, new) = (written(&self.field), written(value));
            if self.spelt && new != old && !self.always {
                self.converts = !is_plain(added(&old, &new));
            }
            return self.input(now, value, false, out);
        };
        self.composing = false;
        let new = written(value);
        if let Some(more) = e.sent.as_ref().and_then(|s| new.strip_prefix(s.as_str())) {
            self.write(more, out);
        }
        self.field.clear();
        self.empty(out);
        // Some browsers report the text once more behind the end.
        self.ended = Some(Ended {
            sent: Some(new),
            held: Default::default(),
            at: now,
            over: true,
        });
    }

    fn is_late(&self, now: u64) -> bool {
        self.ended.as_ref().is_some_and(|e| now < e.at + LATE)
    }

    fn empty(&mut self, out: &mut Vec<Do>) {
        self.changed = None;
        let f = filled();
        if self.field != f {
            self.field.clone_from(&f);
            out.push(Do::Field(f));
        }
    }

    pub fn tap_modifier(&mut self, now: u64, i: usize) {
        let Some(m) = self.mods.get_mut(i) else {
            return;
        };
        let twice = self.tapped == Some((i, now)) || {
            let near = |(j, t): (usize, u64)| i == j && now.saturating_sub(t) <= TWICE;
            self.tapped.is_some_and(near)
        };
        *m = match m {
            Sticky::Off => Sticky::Once,
            Sticky::Once if twice => Sticky::Locked,
            _ => Sticky::Off,
        };
        self.tapped = Some((i, now));
    }

    pub fn clear_modifiers(&mut self) {
        self.mods = [Sticky::Off; 4];
    }

    /// Those that are on, for one key or click; what was for one only is off afterwards.
    pub fn take_modifiers(&mut self) -> Vec<&'static str> {
        let on = |(m, c): (&mut Sticky, &'static str)| {
            let is = *m != Sticky::Off;
            if *m == Sticky::Once {
                *m = Sticky::Off;
            }
            is.then_some(c)
        };
        self.mods.iter_mut().zip(MODIFIERS).filter_map(on).collect()
    }

    fn has_modifiers(&self) -> bool {
        self.mods.iter().any(|m| *m != Sticky::Off)
    }

    /// One key of the row, or one that [`route`] sends directly. `shift`: of a real keyboard, which
    /// is never pressed over there by itself.
    pub fn key(&mut self, code: &'static str, shift: bool, out: &mut Vec<Do>) {
        let mut codes = self.take_modifiers();
        if shift && !codes.contains(&"ShiftLeft") {
            codes.push("ShiftLeft");
        }
        let plain = codes.is_empty();
        codes.push(code);
        out.push(Do::Chord(codes));
        if code == "Backspace" && plain && !self.composing {
            // The field forgets the same letter, so that a later correction counts right.
            let text = written(&self.field);
            if let Some(last) = letters(&text).last() {
                let kept = &text[..text.len() - last.len()];
                self.field = filled() + kept;
                out.push(Do::Field(self.field.clone()));
            }
        } else {
            self.moved(out);
        }
    }

    fn write(&mut self, text: &str, out: &mut Vec<Do>) {
        let mut one = text.chars();
        if let (true, Some(c), None) = (self.has_modifiers(), one.next(), one.next()) {
            if let Some((code, shift)) = us_key(c) {
                let mut codes = self.take_modifiers();
                if shift && !codes.contains(&"ShiftLeft") {
                    codes.push("ShiftLeft");
                }
                codes.push(code);
                return out.push(Do::Chord(codes));
            }
        }
        // Nothing a modifier could go with.
        self.clear_modifiers();
        for (i, line) in text.split('\n').enumerate() {
            if i > 0 {
                out.push(Do::Chord(vec!["Enter"]));
            }
            if !line.is_empty() {
                out.push(Do::Text(line.to_owned()));
            }
        }
    }

    /// The field changed to `value`. `composing`: an input method is still at it.
    pub fn input(&mut self, now: u64, value: &str, composing: bool, out: &mut Vec<Do>) {
        let new = written(value);
        if !self.goes_on(now, value, composing, out) && (composing || self.is_late(now)) {
            self.changed = Some(now);
            return;
        }
        if let Some(e) = &self.ended {
            let more = e.sent.as_ref().filter(|s| new.starts_with(s.as_str()));
            match more {
                // The same one goes on: only what is new counts.
                Some(s) if composing || !s.is_empty() => {
                    let fill = value.chars().take_while(|c| *c == FILLER);
                    self.field = fill.chain(s.chars()).collect();
                }
                None if !e.over && (composing || now < e.at + LATE) => {
                    self.changed = Some(now);
                    return;
                }
                _ => {}
            }
            if !composing {
                self.ended = None;
            }
        }
        let old = written(&self.field);
        self.changed = Some(now);
        self.composing = composing;
        if composing {
            self.pending = value.to_owned();
            self.spelt |= spells(added(&old, &new));
            self.spell(added(&old, &new));
            // `Ctrl` and then a letter: Android composes even that, and would only hand it over
            // with the word. The shortcut goes at once and the field starts anew.
            // 点了 Ctrl 再按字母：安卓连这个字母也先“组字”，要等整个词才交出来，所以立即发送快捷键
            // 并清空输入框。
            let added = new.strip_prefix(old.as_str()).unwrap_or_default();
            let mut one = added.chars();
            if let (true, Some(c), None) = (self.has_modifiers(), one.next(), one.next()) {
                if us_key(c).is_some() {
                    self.write(added, out);
                    self.composing = false;
                    self.field = value.to_owned();
                    self.empty(out);
                    // It may be told once more, as any other that ended here.
                    self.ended = Some(Ended {
                        sent: Some(new),
                        held: Default::default(),
                        at: now,
                        over: false,
                    });
                }
            }
            return;
        }
        let more = self.differ(value, out);
        let left = value.chars().filter(|c| *c == FILLER).count();
        if left <= 2 || new.chars().count() > LONGEST || more.contains('\n') {
            self.empty(out);
        }
    }

    /// Sends what leads from the field as it was to `value`; the text that was added.
    fn differ(&mut self, value: &str, out: &mut Vec<Do>) -> String {
        let (old, new) = (written(&self.field), written(value));
        let (a, b) = (letters(&old), letters(&new));
        let same = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let gone = a.len() - same;
        // Deleting in an empty field takes placeholders; one change is one press, however many went.
        // 空框里删的是占位字符；一次变化只算按一次，不管少了几个。
        let fillers = |s: &str| s.chars().filter(|c| *c == FILLER).count();
        let left = fillers(value);
        let empty = a.is_empty() && b.is_empty() && left < fillers(&self.field);
        for _ in 0..gone.max(usize::from(empty)) {
            out.push(Do::Chord(if self.has_modifiers() {
                let mut c = self.take_modifiers();
                c.push("Backspace");
                c
            } else {
                vec!["Backspace"]
            }));
        }
        let more: String = b[same..].concat();
        self.field = value.to_owned();
        if !more.is_empty() {
            self.write(&more, out);
        }
        more
    }

    pub fn tick(&mut self, now: u64, out: &mut Vec<Do>) {
        if !self.composing && self.changed.is_some_and(|t| now >= t + IDLE) {
            self.empty(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A phone's text field and what it makes the other computer show.
    struct Phone {
        s: Soft,
        now: u64,
        field: String,
        there: String,
        chords: Vec<Vec<&'static str>>,
    }

    impl Phone {
        fn new() -> Self {
            let mut p = Self {
                s: Soft::new(),
                now: 1000,
                field: String::new(),
                there: String::new(),
                chords: vec![],
            };
            p.with(|s, _, out| s.open(out));
            p
        }

        fn with(&mut self, f: impl FnOnce(&mut Soft, u64, &mut Vec<Do>)) {
            let mut out = vec![];
            f(&mut self.s, self.now, &mut out);
            for d in out {
                match d {
                    Do::Text(t) => {
                        assert!(!t.contains(FILLER) && !t.is_empty());
                        self.there += &t;
                    }
                    Do::Chord(c) if c == ["Backspace"] => {
                        let n = letters(&self.there).last().map_or(0, |l| l.len());
                        self.there.truncate(self.there.len() - n);
                    }
                    Do::Chord(c) if c == ["Enter"] => self.there.push('\n'),
                    Do::Chord(c) => self.chords.push(c),
                    Do::Field(f) => self.field = f,
                    Do::Choose | Do::Dropped => {}
                }
            }
        }

        /// The keyboard replaces the last `gone` characters by `new`.
        fn edit(&mut self, gone: usize, new: &str, composing: bool) {
            let keep = self.field.chars().count() - gone;
            self.field = self.field.chars().take(keep).chain(new.chars()).collect();
            let v = self.field.clone();
            self.with(|s, now, out| s.input(now, &v, composing, out));
        }
    }

    #[test]
    fn writing_deleting_and_replacing() {
        let mut p = Phone::new();
        for c in ["h", "e", "l", "l", "p"] {
            p.edit(0, c, false);
        }
        p.edit(1, "o", false);
        assert_eq!(p.there, "hello");
        // A word taken from the suggestions, and the full stop for two spaces.
        p.edit(5, "Hello ", false);
        p.edit(1, ". ", false);
        assert_eq!(p.there, "Hello. ");
        p.edit(0, "一\n二", false);
        assert_eq!(p.there, "Hello. 一\n二");
        // The field is empty again after the line break; the other side is not.
        assert_eq!(written(&p.field), "");
        for left in ["Hello. 一\n", "Hello. 一", "Hello. "] {
            p.edit(1, "", false);
            assert_eq!(p.there, left);
        }
    }

    #[test]
    fn emoji_are_one_letter() {
        let family = "👨\u{200d}👩\u{200d}👧";
        assert_eq!(
            letters("a👍🏽🇨🇳🇭🇰e\u{301}❤\u{fe0f}"),
            ["a", "👍🏽", "🇨🇳", "🇭🇰", "e\u{301}", "❤\u{fe0f}"]
        );
        let mut p = Phone::new();
        for e in ["😀", family, "🇨🇳"] {
            p.edit(0, e, false);
        }
        assert_eq!(p.there, format!("😀{family}🇨🇳"));
        p.edit(2, "", false);
        p.edit(family.chars().count(), "", false);
        assert_eq!(p.there, "😀");
    }

    #[test]
    fn nothing_goes_out_while_composing() {
        let mut p = Phone::new();
        for v in ["n", "ni", "ni h", "ni hao"] {
            let old = written(&p.field).chars().count();
            p.edit(old, v, true);
            p.now += 5000;
            p.with(|s, now, out| s.tick(now, out));
        }
        assert_eq!((p.there.as_str(), p.chords.len()), ("", 0));
        p.edit(6, "你好", false);
        assert_eq!(p.there, "你好");
        // Given up in the middle.
        p.edit(0, "zh", true);
        p.edit(2, "", false);
        assert_eq!(p.there, "你好");
        // The event after the last one brings nothing new.
        p.edit(0, "", false);
        assert_eq!(p.there, "你好");
    }

    /// As recorded on an iPhone (Safari 27, 2026-12-23), item 21 of the probe page. The composed
    /// text is taken out and put back before the composition ends, and spaces stand in it.
    #[test]
    fn an_iphone_composes() {
        let mut p = Phone::new();
        for steps in [
            &["n", "ni", "ni h", "你好", "", "你好"][..],
            &["h", "he", "he l", "he l l", "he l lo", "hello", "", "hello"],
        ] {
            let before = p.there.clone();
            let mut old = 0;
            for v in steps {
                p.edit(old, v, true);
                old = v.chars().count();
                assert_eq!(p.there, before);
            }
            // `compositionend` brings no change of its own.
            p.edit(0, "", false);
            assert_eq!(p.there, format!("{before}{}", steps.last().unwrap()));
            p.edit(0, "\n", false);
        }
        assert_eq!((p.there.as_str(), p.chords.len()), ("你好\nhello\n", 0));
        // It names the position of every key; only 229 says that the input method has it.
        let r = |code, key, n, composing| route(code, key, n, composing, false, true);
        assert_eq!(r("KeyN", "n", 229, false), Route::Leave);
        assert_eq!(r("KeyI", "i", 229, true), Route::Leave);
        assert_eq!(r("KeyH", "h", 72, false), Route::Leave);
        assert_eq!(r("Space", " ", 229, false), Route::Leave);
        assert_eq!(r("Backspace", "Backspace", 8, false), Route::Leave);
        assert_eq!(r("Enter", "Enter", 13, false), Route::Direct("Enter"));
    }

    /// Letters of an input method that turns them into other words.
    fn spelling(p: &mut Phone, letters: &str) {
        p.with(|s, _, _| s.compose());
        for i in 1..=letters.len() {
            p.edit(i - 1, &letters[..i], true);
        }
    }

    fn end(p: &mut Phone, gone: usize, new: &str) {
        let keep = p.field.chars().count() - gone;
        p.field = p.field.chars().take(keep).chain(new.chars()).collect();
        let v = p.field.clone();
        p.with(|s, now, out| s.composed(now, &v, out));
    }

    #[test]
    fn a_word_that_is_composed_goes_before_whatever_ends_it() {
        for by_key in [true, false] {
            for late in ["hello", "", "Hello", "hell", "hello there"] {
                let mut p = Phone::new();
                spelling(&mut p, "hello");
                assert_eq!(p.there, "");
                if by_key {
                    p.with(|s, now, out| assert!(s.may_press(now, out)));
                } else {
                    p.with(|s, now, out| s.finish(now, out));
                }
                assert_eq!((p.there.as_str(), p.field.as_str()), ("hello", &*filled()));
                p.there += "|";
                // The browser goes on with it, and ends it in its own way; twice.
                p.edit(0, late, true);
                end(&mut p, late.len(), late);
                let want = if late == "hello there" {
                    "hello| there"
                } else {
                    "hello|"
                };
                assert_eq!(p.there, want, "{late}");
                p.field = filled() + late;
                p.edit(0, "", false);
                assert_eq!(p.there, want, "once more: {late}");
                // A new word is a new word, also the same.
                p.now += IDLE;
                p.with(|s, now, out| s.tick(now, out));
                p.field = filled();
                p.there.clear();
                spelling(&mut p, "hello");
                end(&mut p, 0, "");
                assert_eq!(p.there, "hello");
            }
        }
    }

    #[test]
    fn a_word_sent_before_is_not_mended_elsewhere() {
        let mut p = Phone::new();
        spelling(&mut p, "hello");
        end(&mut p, 0, "");
        // Android takes it up again.
        p.with(|s, _, _| s.compose());
        p.edit(1, "", true);
        assert_eq!(p.there, "hello");
        p.with(|s, now, out| s.finish(now, out));
        assert_eq!(p.there, "hell", "what was done before the click");
        p.there += "|";
        p.field = filled() + "hel";
        p.edit(0, "p", true);
        end(&mut p, 0, "");
        assert_eq!(p.there, "hell|");
        // Untouched: nothing at all.
        let mut p = Phone::new();
        spelling(&mut p, "hello");
        end(&mut p, 0, "");
        p.with(|s, _, _| s.compose());
        p.edit(0, "", true);
        p.with(|s, now, out| s.finish(now, out));
        assert_eq!(p.there, "hello");
    }

    #[test]
    fn a_word_that_is_not_chosen() {
        let mut p = Phone::new();
        // Not known yet: the letters go, in their order. Then it is.
        spelling(&mut p, "ni");
        end(&mut p, 2, "你");
        assert_eq!(p.there, "你");
        let run = |p: &mut Phone| {
            spelling(p, "hao");
            for _ in 0..2 {
                let mut out = vec![];
                assert!(!p.s.may_press(p.now, &mut out));
                assert_eq!(out, [Do::Choose], "nothing pressed, nothing sent");
            }
            // It goes on as if nothing had been.
            end(p, 3, "好");
        };
        run(&mut p);
        assert_eq!(p.there, "你好");
        // A click drops it, and a word that comes at once as well.
        spelling(&mut p, "ma");
        let mut out = vec![];
        p.s.finish(p.now, &mut out);
        assert_eq!(out, [Do::Dropped, Do::Field(filled())]);
        p.field = filled() + "ma";
        p.edit(2, "吗", true);
        end(&mut p, 0, "");
        assert_eq!(p.there, "你好");
        // Letters that were meant: from here on they are words again, but not on an iPhone.
        spelling(&mut p, "ok");
        end(&mut p, 0, "");
        assert_eq!(p.there, "你好ok");
        spelling(&mut p, "ok");
        p.with(|s, now, out| assert!(s.may_press(now, out)));
        assert_eq!(p.there, "你好okok");
        let mut p = Phone::new();
        p.s.set_converts();
        run(&mut p);
        spelling(&mut p, "ok");
        end(&mut p, 0, "");
        run(&mut p);
        assert_eq!(p.there, "好ok好");
    }

    /// The words so far of one composition, and whether something of it waits to be chosen.
    fn waits(before: &str, again: bool, steps: &[&str]) -> bool {
        let mut p = Phone::new();
        p.s.set_converts();
        p.edit(0, before, false);
        p.with(|s, _, _| s.compose());
        let mut old = if again { before.chars().count() } else { 0 };
        for v in steps {
            p.edit(old, v, true);
            old = v.chars().count();
        }
        let mut out = vec![];
        let ready = p.s.may_press(p.now, &mut out);
        assert_eq!(out.contains(&Do::Choose), !ready);
        let mut out = vec![];
        p.s.finish(p.now, &mut out);
        assert_eq!(out.contains(&Do::Dropped), !ready, "{steps:?}");
        !ready
    }

    #[test]
    fn a_word_that_is_chosen_in_part() {
        for steps in [
            &["ni hao", "你 hao"][..],
            &["ni hao", "", "你 hao"],
            &["ni hao", "你 hao", "你 hao m", "你 hao ma"],
            &["ni hao ma", "你 hao ma", "你好 ma"],
            &["ni hao", "你 hao", "你 ha"],
            &["ni\u{2006}hao", "你\u{2006}hao"],
            &["ni’hao", "你hao"],
            &["ni’h"],
            &["lü"],
            &["你 hao"],
        ] {
            assert!(waits("", false, steps), "{steps:?}");
            assert!(waits("在", false, steps), "{steps:?}");
        }
        // All of it chosen, letters and all.
        for steps in [
            &["ni hao", "你 hao", "你好"][..],
            &["yong iphone", "用 iPhone"],
            &["yong pingguo", "用 apple"],
            &["yong app de", "用 app 的"],
        ] {
            assert!(!waits("", false, steps), "{steps:?}");
        }
        // Sent before, and only mended.
        assert!(!waits("用 iPhone", true, &["用 iPhone"]));
        assert!(!waits("用 appel", true, &["用 apple"]));
    }

    #[test]
    fn an_input_method_that_does_not_stop() {
        // `there`: the field did not take what was written to it, and shows "在" as well.
        for there in ["", "在"] {
            let start = || {
                let mut p = Phone::new();
                p.s.set_converts();
                p.edit(0, "在", false);
                p.with(|s, _, _| s.compose());
                p.edit(0, "n", true);
                p.edit(0, "i", true);
                let mut out = vec![];
                p.s.finish(p.now, &mut out);
                assert!(out.contains(&Do::Dropped));
                p.there += "|";
                p.field = filled() + there + "ni";
                p
            };
            // Chosen later: sent, once.
            let mut p = start();
            p.now += LATE;
            p.edit(2, "你好", true);
            assert_eq!(p.there, "在|");
            end(&mut p, 0, "");
            assert_eq!(p.there, "在|你好");
            p.edit(0, "", false);
            assert_eq!(p.there, "在|你好");
            // Only the end of it says so.
            let mut p = start();
            p.now += LATE;
            end(&mut p, 2, "你好");
            assert_eq!(p.there, "在|你好");
            // Typed on at once, then chosen; and letters are letters still.
            let mut p = start();
            p.edit(0, "h", true);
            let mut out = vec![];
            assert!(!p.s.may_press(p.now, &mut out));
            p.edit(3, "你好", true);
            end(&mut p, 0, "");
            assert_eq!(p.there, "在|你好");
            // At once it may be the browser itself: not sent, but said again.
            for by_end in [true, false] {
                let mut p = start();
                p.field = filled() + there + "你好";
                let (v, mut out) = (p.field.clone(), vec![]);
                if by_end {
                    p.s.composed(p.now, &v, &mut out);
                } else {
                    p.s.input(p.now, &v, true, &mut out);
                }
                assert_eq!(out.first(), Some(&Do::Dropped));
                assert!(!out.iter().any(|d| matches!(d, Do::Text(_))));
                end(&mut p, 0, "");
                assert_eq!(p.there, "在|");
            }
            // The same letters once more are nothing new, whenever they come.
            let mut p = start();
            p.now += 5000;
            p.edit(0, "", true);
            end(&mut p, 0, "");
            assert_eq!(p.there, "在|");
        }
    }

    #[test]
    fn a_shortcut_after_a_word_without_a_space() {
        let mut p = Phone::new();
        spelling(&mut p, "hel");
        p.with(|s, now, out| {
            assert!(s.may_press(now, out));
            s.tap_modifier(now, 0);
        });
        assert_eq!(p.there, "hel");
        // The same composition goes on.
        p.field = filled() + "hel";
        p.edit(0, "c", true);
        assert_eq!(p.chords, [["ControlLeft", "KeyC"]]);
        p.field = filled() + "helc";
        end(&mut p, 0, "");
        assert_eq!((p.there.as_str(), p.chords.len()), ("hel", 1));
    }

    #[test]
    fn plain_keys_right_after_an_end() {
        let mut p = Phone::new();
        spelling(&mut p, "a");
        p.with(|s, now, out| s.finish(now, out));
        p.field = filled() + "a";
        end(&mut p, 0, "");
        p.edit(0, "x", false);
        assert_eq!(p.there, "ax");
        p.edit(1, "", false);
        assert_eq!(p.there, "a");
    }

    /// Item 21 of the probe page on an iPhone: with nothing in its way, a held Backspace comes as
    /// `keydown` (repeated) and `deleteContentBackward`, one character each.
    #[test]
    fn a_held_backspace_of_an_iphone() {
        let mut p = Phone::new();
        p.there = "x".repeat(300);
        p.edit(0, "abc", false);
        let mut out = vec![];
        for i in 1..=200u64 {
            let r = route("Backspace", "Backspace", 8, false, false, true);
            assert_eq!(r, Route::Leave);
            let v: String = p.field.chars().take(FILLERS + 3 - i as usize).collect();
            // Half a second before it repeats, then ten a second; the timer runs meanwhile.
            p.now += if i == 2 { 500 } else { 100 };
            p.s.tick(p.now, &mut out);
            p.s.input(p.now, &v, false, &mut out);
        }
        let back = Do::Chord(vec!["Backspace"]);
        assert!(out.len() == 200 && out.iter().all(|d| *d == back));
        // Filled up again only when it rests.
        out.clear();
        p.s.tick(p.now + IDLE - 1, &mut out);
        assert_eq!(out, []);
        p.s.tick(p.now + IDLE, &mut out);
        assert_eq!(out, [Do::Field(filled())]);
    }

    #[test]
    fn deleting_in_an_empty_field() {
        let mut p = Phone::new();
        p.there = "0123456789012345678901234567890123456789".into();
        for i in 1..=30 {
            p.edit(1, "", false);
            assert_eq!(p.there.len(), 40 - i, "held down for long");
        }
        // A whole word at once, as phones do after a while, is still one.
        p.edit(p.field.chars().count() - 1, "", false);
        assert_eq!(p.there.len(), 9);
        assert_eq!(p.field, filled());
    }

    #[test]
    fn the_field_is_emptied_when_it_rests() {
        let mut p = Phone::new();
        p.edit(0, "abc", false);
        p.now += IDLE - 1;
        p.with(|s, now, out| s.tick(now, out));
        assert_eq!(written(&p.field), "abc");
        p.now += 1;
        p.with(|s, now, out| s.tick(now, out));
        assert_eq!(p.field, filled());
        p.edit(0, &"长".repeat(200), false);
        assert_ne!(p.field, filled());
        p.edit(0, "x", false);
        assert_eq!(p.field, filled());
        assert_eq!(p.there.chars().count(), 204);
    }

    #[test]
    fn keys_of_the_row() {
        let mut p = Phone::new();
        p.edit(0, "ab", false);
        p.with(|s, _, out| s.key("Backspace", false, out));
        assert_eq!((p.there.as_str(), written(&p.field).as_str()), ("a", "a"));
        // The field knows, so the next change adds up.
        p.edit(0, "c", false);
        assert_eq!(p.there, "ac");
        p.with(|s, _, out| s.key("ArrowLeft", false, out));
        assert_eq!(p.field, filled());
        assert_eq!(p.chords, [["ArrowLeft"]]);
    }

    #[test]
    fn modifiers_once_and_locked() {
        use Sticky::*;
        let mut p = Phone::new();
        let tap = |p: &mut Phone, i, ms| {
            p.now += ms;
            p.s.tap_modifier(p.now, i);
            p.s.mods()[i]
        };
        // For one key.
        assert_eq!(tap(&mut p, 0, 1000), Once);
        p.edit(0, "c", false);
        assert_eq!(p.chords.pop().unwrap(), ["ControlLeft", "KeyC"]);
        p.edit(0, "d", false);
        assert_eq!(p.there, "d");
        // Tapped again later: off. Twice quickly: stays on; once more: off.
        assert_eq!(tap(&mut p, 1, 1000), Once);
        assert_eq!(tap(&mut p, 1, TWICE + 1), Off);
        assert_eq!(tap(&mut p, 1, 1000), Once);
        assert_eq!(tap(&mut p, 1, TWICE), Locked);
        p.edit(0, "{", false);
        p.edit(0, "Z", false);
        p.with(|s, _, out| s.key("Tab", false, out));
        assert_eq!(
            p.chords,
            [
                vec!["MetaLeft", "ShiftLeft", "BracketLeft"],
                vec!["MetaLeft", "ShiftLeft", "KeyZ"],
                vec!["MetaLeft", "Tab"]
            ]
        );
        assert_eq!(tap(&mut p, 1, 100), Off);
        // Two together, and a click takes them as well.
        tap(&mut p, 0, 1000);
        tap(&mut p, 2, 1000);
        assert_eq!(p.s.take_modifiers(), ["ControlLeft", "AltLeft"]);
        assert_eq!(p.s.take_modifiers(), [""; 0]);
        // What has no key goes as text, and the modifiers are gone.
        tap(&mut p, 0, 1000);
        tap(&mut p, 0, 100);
        p.there.clear();
        p.edit(0, "中", false);
        assert_eq!((p.there.as_str(), p.s.mods()), ("中", [Off; 4]));
        // Deleting with a modifier: the last word.
        tap(&mut p, 0, 1000);
        p.edit(1, "", false);
        assert_eq!(p.chords.pop().unwrap(), ["ControlLeft", "Backspace"]);
    }

    #[test]
    fn a_shortcut_does_not_wait_for_the_word() {
        let mut p = Phone::new();
        p.s.tap_modifier(p.now, 0);
        p.edit(0, "c", true);
        assert_eq!(p.chords, [["ControlLeft", "KeyC"]]);
        assert_eq!(p.field, filled());
        // The end of the composition finds the emptied field.
        p.edit(0, "", false);
        assert_eq!((p.there.as_str(), p.chords.len()), ("", 1));
    }

    #[test]
    fn who_deals_with_a_key() {
        use Route::*;
        let r = |code, key, n, chord, open| route(code, key, n, false, chord, open);
        // Desktop: everything by its position, also what the other side does not have.
        assert_eq!(r("KeyA", "a", 65, false, false), Keys);
        assert_eq!(r("Enter", "Enter", 13, false, false), Keys);
        assert_eq!(r("BrowserBack", "BrowserBack", 166, false, false), Keys);
        assert_eq!(route("KeyA", "a", 65, true, false, false), Leave);
        assert_eq!(r("KeyN", "Process", 229, false, false), Leave);
        // Phones without a code.
        for open in [false, true] {
            assert_eq!(r("", "Unidentified", 229, false, open), Leave);
            assert_eq!(r("", "a", 0, false, open), Leave);
            let back = if open { Leave } else { Direct("Backspace") };
            assert_eq!(r("", "Backspace", 8, false, open), back);
            assert_eq!(r("", "Enter", 13, false, open), Direct("Enter"));
        }
        // A real keyboard while the soft one is wanted: letters through the input method.
        assert_eq!(r("KeyA", "a", 65, false, true), Leave);
        assert_eq!(r("ShiftLeft", "Shift", 16, false, true), Leave);
        assert_eq!(r("ArrowUp", "ArrowUp", 38, false, true), Direct("ArrowUp"));
        assert_eq!(r("ControlLeft", "Control", 17, true, true), Keys);
        assert_eq!(r("KeyC", "c", 67, true, true), Keys);
        assert_eq!(r("F5", "F5", 116, false, true), Keys);
    }

    #[test]
    fn american_keys() {
        assert_eq!(us_key('c'), Some(("KeyC", false)));
        assert_eq!(us_key('Z'), Some(("KeyZ", true)));
        assert_eq!(us_key('?'), Some(("Slash", true)));
        assert_eq!(us_key(' '), Some(("Space", false)));
        assert_eq!(us_key('é'), None);
        for c in ' '..='~' {
            let (code, _) = us_key(c).unwrap_or_else(|| panic!("{c}"));
            assert!(position(code, Platform::Mac).is_some(), "{code}");
        }
    }
}
