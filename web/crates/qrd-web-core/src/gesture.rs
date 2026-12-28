//! Fingers on the picture to what they mean (doc 71 §2.4). No I/O and no clock; the numbers that a
//! test on a real phone may change are the constants at the top.
//!
//! What must hold: whatever happens in the middle, the left button does not stay down, and once
//! the fingers have begun to scroll or to pinch they do nothing else until all of them are up.
//!
//! 把画面上的手指动作翻译成含义。不做 I/O、不读时钟；真机试过后可能要改的数值都是下面的常量。
//!
//! 必须成立：无论中途发生什么，左键都不会一直按着；手指一旦开始滚动或捏合，在全部抬起之前不会变成
//! 别的动作。

/// A tap: up again before this, and nowhere moved further than [`SLOP`].
pub const TAP: u64 = 250;
/// CSS pixels. Up to here a finger counts as resting.
pub const SLOP: f64 = 10.0;
/// Resting for this long is a long press.
pub const LONG: u64 = 450;
/// The second finger of a pair comes within this time after the first.
pub const PAIR: u64 = 120;
/// Second tap of a double click in direct mode: this soon and this near, it goes where the first went.
pub const DOUBLE: u64 = 300;
pub const DOUBLE_NEAR: f64 = 24.0;
/// The fingers' distance changed by more than both: a pinch.
pub const PINCH: f64 = 20.0;
pub const PINCH_PART: f64 = 0.1;
/// One finger moved less than this part of the other's way: it rests, or has not begun yet. Then
/// both limits are twice as far, as scrolling fingers seldom start together.
/// 一根手指移动不到另一根的这个比例：它没动，或还没开始动。这时两个界限都加倍，因为滚动时两指很少同时起步。
pub const RESTS: f64 = 0.25;
/// Their middle moved by more than this: scrolling.
pub const SCROLL: f64 = 12.0;
/// The pointer follows a slow finger one to one, and a fast one by up to `GAIN_MAX`. Pixels per ms.
pub const SLOW: f64 = 0.3;
pub const FAST: f64 = 1.5;
pub const GAIN_MAX: f64 = 2.5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// As on a trackpad: the finger pushes the pointer.
    #[default]
    Pad,
    /// Where the finger is, there it clicks.
    Direct,
    /// Nothing may be sent: fingers only move the view.
    Look,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Start,
    Move,
    End,
    Cancel,
}

/// What the finger on the glass is told, since nothing is pressed yet after a long press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feedback {
    None,
    Long,
    Drag,
}

/// Number of the finger, and where it is in CSS pixels of the picture's area.
pub type Point = (i64, f64, f64);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    /// The pointer, by so many CSS pixels.
    Push(f64, f64),
    /// The pointer, to this place.
    To(f64, f64),
    /// `MouseEvent.button`: 0 left, 2 right. Where the pointer is.
    Click(u32),
    Down,
    Up,
    /// As a wheel counts: down and right positive.
    Scroll(f64, f64),
    Pan(f64, f64),
    /// About a place.
    Zoom(f64, f64, f64),
    Feedback(Feedback),
    /// "Hold to drag" and "right-click" have ended.
    HoldOff,
    RightOff,
}

type Xy = (f64, f64);

fn far(a: Xy, b: Xy) -> f64 {
    (a.0 - b.0).hypot(a.1 - b.1)
}

fn middle(a: Xy, b: Xy) -> Xy {
    ((a.0 + b.0) / 2., (a.1 + b.1) / 2.)
}

#[derive(Clone, Copy, Debug)]
struct Finger {
    id: i64,
    from: Xy,
    at: Xy,
    since: u64,
}

impl Finger {
    fn new(now: u64, (id, x, y): Point) -> Self {
        Self {
            id,
            from: (x, y),
            at: (x, y),
            since: now,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Open,
    Pinch,
    Scroll,
}

#[derive(Clone, Copy, Debug)]
struct One {
    f: Finger,
    /// Time of `f.at`, for the speed.
    seen: u64,
    slid: bool,
    long: bool,
    /// The left button went down for this finger and comes up with it.
    drag: bool,
}

#[derive(Clone, Copy, Debug)]
struct Two {
    a: Finger,
    b: Finger,
    kind: Kind,
    tap: bool,
    /// One of them is up again.
    half: bool,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Idle,
    One(One),
    Two(Two),
    /// Until every finger is up.
    Dead,
}

pub struct Gesture {
    mode: Mode,
    state: State,
    /// "Hold to drag" is on, and the button is down for it.
    hold: bool,
    held: bool,
    /// The next tap is a right click.
    right: bool,
    tapped: Option<(u64, Xy)>,
    told: Feedback,
}

impl Gesture {
    pub fn new() -> Self {
        Self {
            mode: Mode::Pad,
            state: State::Idle,
            hold: false,
            held: false,
            right: false,
            tapped: None,
            told: Feedback::None,
        }
    }

    pub fn is_moving(&self) -> bool {
        matches!(self.state, State::One(o) if o.slid)
    }

    pub fn is_touched(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    /// The left button is down because of a finger.
    pub fn is_pressing(&self) -> bool {
        self.held || matches!(self.state, State::One(o) if o.drag)
    }

    pub fn set_mode(&mut self, mode: Mode, out: &mut Vec<Act>) {
        if mode != self.mode {
            self.cancel(out);
            self.mode = mode;
        }
    }

    /// Presses nothing yet: the first slide does.
    pub fn set_hold(&mut self, on: bool, out: &mut Vec<Act>) {
        if on && self.mode != Mode::Look {
            self.hold = true;
        } else {
            self.end_hold(out);
        }
    }

    pub fn set_right(&mut self, on: bool, out: &mut Vec<Act>) {
        self.right = on && self.mode != Mode::Look;
        if !self.right {
            out.push(Act::RightOff);
        }
    }

    fn end_hold(&mut self, out: &mut Vec<Act>) {
        if std::mem::take(&mut self.held) {
            out.push(Act::Up);
        }
        if std::mem::take(&mut self.hold) {
            out.push(Act::HoldOff);
        }
    }

    fn tell(&mut self, f: Feedback, out: &mut Vec<Act>) {
        if self.told != f {
            self.told = f;
            out.push(Act::Feedback(f));
        }
    }

    /// Back to the beginning with nothing pressed. Fingers still down do nothing any more.
    ///
    /// 回到初始状态，什么都不按着。还没抬起的手指不再起作用。
    pub fn cancel(&mut self, out: &mut Vec<Act>) {
        if matches!(self.state, State::One(o) if o.drag) {
            out.push(Act::Up);
        }
        self.end_hold(out);
        if std::mem::take(&mut self.right) {
            out.push(Act::RightOff);
        }
        self.tell(Feedback::None, out);
        self.tapped = None;
        if self.is_touched() {
            self.state = State::Dead;
        }
    }

    /// `points`: all fingers that are down now. `zoomed`: the picture is larger than its area.
    pub fn touch(
        &mut self,
        now: u64,
        phase: Phase,
        points: &[Point],
        zoomed: bool,
        out: &mut Vec<Act>,
    ) {
        if phase == Phase::Cancel
            || points.len() > 2
            || points.iter().any(|p| !(p.1.is_finite() && p.2.is_finite()))
        {
            self.cancel(out);
            self.state = if points.is_empty() {
                State::Idle
            } else {
                State::Dead
            };
            return;
        }
        // One finger that has just come down: the page may have missed how the last ones went.
        if phase == Phase::Start && points.len() == 1 && self.is_touched() {
            self.lift_all(now, out);
        }
        match (self.state, points) {
            (_, []) => self.lift_all(now, out),
            (State::Idle, [p]) if phase == Phase::Start => {
                self.state = State::One(One {
                    f: Finger::new(now, *p),
                    seen: now,
                    slid: false,
                    long: false,
                    drag: false,
                });
            }
            (State::Idle, [p, q]) if phase == Phase::Start => {
                self.state = State::Two(Two {
                    a: Finger::new(now, *p),
                    b: Finger::new(now, *q),
                    kind: Kind::Open,
                    tap: !self.held,
                    half: false,
                });
            }
            (State::One(o), _) => match points.iter().find(|p| p.0 == o.f.id) {
                None => {
                    self.lift_one(now, o, out);
                    self.state = State::Dead;
                }
                Some(p) => {
                    let other = points.iter().find(|p| p.0 != o.f.id);
                    match other {
                        // The one that drags is followed; another finger means nothing.
                        // 正在拖动的手指继续有效，另一根手指不起作用。
                        Some(q) if !(o.slid && (o.drag || self.held)) => {
                            self.tell(Feedback::None, out);
                            let mut a = o.f;
                            a.at = (p.1, p.2);
                            let still = !o.slid && far(a.at, a.from) <= SLOP;
                            a.from = a.at;
                            self.state = State::Two(Two {
                                a,
                                b: Finger::new(now, *q),
                                kind: Kind::Open,
                                tap: still
                                    && !o.long
                                    && !self.held
                                    && now.saturating_sub(o.f.since) <= PAIR,
                                half: false,
                            });
                        }
                        _ => self.slide(now, o, (p.1, p.2), zoomed, out),
                    }
                }
            },
            (State::Two(t), [_]) => self.lift_half(now, t, points[0].0),
            (State::Two(t), [p, q]) if !t.half => {
                let at = |id| [p, q].into_iter().find(|p| p.0 == id).map(|p| (p.1, p.2));
                match (at(t.a.id), at(t.b.id)) {
                    (Some(a), Some(b)) => self.pair(t, a, b, out),
                    _ => self.state = State::Dead,
                }
            }
            (State::Two(_), _) => self.state = State::Dead,
            _ => {}
        }
    }

    /// Call every 50 ms or so while a finger is down.
    pub fn tick(&mut self, now: u64, out: &mut Vec<Act>) {
        if let State::One(o) = &mut self.state {
            let rests = !o.slid && !o.long && now.saturating_sub(o.f.since) >= LONG;
            if rests && !self.hold && self.mode != Mode::Look {
                o.long = true;
                // Only a sign. Sliding from here on presses, and nothing else does.
                // 只给提示；从这里再滑动才会按下。
                o.f.from = o.f.at;
                self.tell(Feedback::Long, out);
            }
        }
    }

    fn slide(&mut self, now: u64, mut o: One, to: Xy, zoomed: bool, out: &mut Vec<Act>) {
        if !o.slid {
            if far(to, o.f.from) <= SLOP {
                o.f.at = to;
                o.seen = now;
                self.state = State::One(o);
                return;
            }
            o.slid = true;
            self.tapped = None;
            let direct = self.mode == Mode::Direct;
            if o.long || (self.hold && direct) {
                // From where it was pressed, not from where the finger is by now.
                // 从按住的地方开始拖，而不是手指现在的位置。
                if direct {
                    out.push(Act::To(o.f.from.0, o.f.from.1));
                }
                out.push(Act::Down);
                o.drag = true;
            } else if self.hold && !self.held {
                out.push(Act::Down);
                self.held = true;
            } else if direct && !zoomed {
                out.push(Act::To(o.f.from.0, o.f.from.1));
            }
            if o.drag || self.held {
                self.tell(Feedback::Drag, out);
            }
            if !(direct && o.drag) {
                // The first pixels only showed that it moves.
                o.f.at = to;
                o.seen = now;
                self.state = State::One(o);
                return;
            }
        }
        let (dx, dy) = (to.0 - o.f.at.0, to.1 - o.f.at.1);
        let ms = now.saturating_sub(o.seen).max(1) as f64;
        o.f.at = to;
        o.seen = now;
        self.state = State::One(o);
        match self.mode {
            Mode::Pad => {
                let k = gain(dx.hypot(dy) / ms);
                out.push(Act::Push(dx * k, dy * k));
            }
            Mode::Direct if o.drag => out.push(Act::To(to.0, to.1)),
            Mode::Direct if !zoomed => out.push(Act::Scroll(-dx, -dy)),
            _ => out.push(Act::Pan(dx, dy)),
        }
    }

    fn pair(&mut self, mut t: Two, a: Xy, b: Xy, out: &mut Vec<Act>) {
        let was = (t.a.at, t.b.at);
        (t.a.at, t.b.at) = (a, b);
        if far(a, t.a.from) > SLOP || far(b, t.b.from) > SLOP {
            t.tap = false;
        }
        let mid = middle(a, b);
        match t.kind {
            Kind::Open => {
                let begin = far(t.a.from, t.b.from);
                let spread = (far(a, b) - begin).abs();
                let moved = far(mid, middle(t.a.from, t.b.from));
                let (va, vb) = (
                    (a.0 - t.a.from.0, a.1 - t.a.from.1),
                    (b.0 - t.b.from.0, b.1 - t.b.from.1),
                );
                let (la, lb) = (va.0.hypot(va.1), vb.0.hypot(vb.1));
                let rests = la.min(lb) < la.max(lb) * RESTS;
                // The same way, within 60 degrees: scrolling, however different their speeds.
                // 方向相同（夹角 60 度以内）就是滚动，不管两指快慢差多少。
                let along = !rests && va.0 * vb.0 + va.1 * vb.1 > la * lb / 2.;
                let k = if rests { 2. } else { 1. };
                let pinch = !along && spread > PINCH * k && spread > begin * PINCH_PART;
                let scroll = moved > SCROLL * k;
                if pinch && (!scroll || spread / PINCH >= moved / SCROLL) {
                    t.kind = Kind::Pinch;
                } else if scroll {
                    t.kind = Kind::Scroll;
                    if self.mode == Mode::Direct && !self.held {
                        out.push(Act::To(mid.0, mid.1));
                    }
                }
            }
            Kind::Pinch => {
                let old = middle(was.0, was.1);
                let (d0, d1) = (far(was.0, was.1).max(1.), far(a, b).max(1.));
                out.push(Act::Pan(mid.0 - old.0, mid.1 - old.1));
                out.push(Act::Zoom(mid.0, mid.1, d1 / d0));
            }
            Kind::Scroll => {
                let old = middle(was.0, was.1);
                let (dx, dy) = (mid.0 - old.0, mid.1 - old.1);
                // With the button down for "hold to drag" a wheel would scroll while dragging.
                out.push(if self.held || self.mode == Mode::Look {
                    Act::Pan(dx, dy)
                } else {
                    Act::Scroll(-dx, -dy)
                });
            }
        }
        self.state = State::Two(t);
    }

    fn lift_half(&mut self, now: u64, mut t: Two, left: i64) {
        if !t.half {
            t.half = true;
            let up = if t.a.id == left { t.b } else { t.a };
            t.tap &= now.saturating_sub(up.since) < TAP;
        }
        self.state = State::Two(t);
    }

    fn lift_all(&mut self, now: u64, out: &mut Vec<Act>) {
        match std::mem::replace(&mut self.state, State::Idle) {
            State::One(o) => self.lift_one(now, o, out),
            State::Two(t) => {
                let since = t.a.since.max(t.b.since);
                let quick = now.saturating_sub(since) < TAP
                    && (t.half || now.saturating_sub(t.a.since) < TAP);
                if t.tap && t.kind == Kind::Open && quick && self.mode != Mode::Look {
                    self.tapped = None;
                    if self.mode == Mode::Direct {
                        let m = middle(t.a.from, t.b.from);
                        out.push(Act::To(m.0, m.1));
                    }
                    out.push(Act::Click(2));
                }
            }
            _ => {}
        }
    }

    fn lift_one(&mut self, now: u64, o: One, out: &mut Vec<Act>) {
        self.tell(Feedback::None, out);
        if o.drag {
            return out.push(Act::Up);
        }
        if o.slid || self.held || self.mode == Mode::Look {
            return;
        }
        let direct = self.mode == Mode::Direct;
        let took = now.saturating_sub(o.f.since);
        // The page's timer may have been late.
        if o.long || took >= LONG {
            if direct && !self.hold {
                out.extend([Act::To(o.f.from.0, o.f.from.1), Act::Click(2)]);
            }
            return;
        }
        if took >= TAP {
            return;
        }
        let right = std::mem::take(&mut self.right);
        if direct {
            let near = |(t, p): &(u64, Xy)| {
                o.f.since.saturating_sub(*t) <= DOUBLE && far(*p, o.f.from) <= DOUBLE_NEAR
            };
            let to = self
                .tapped
                .filter(|t| !right && near(t))
                .map_or(o.f.from, |t| t.1);
            self.tapped = (!right).then_some((now, to));
            out.push(Act::To(to.0, to.1));
        }
        // At once, without waiting for a second one: the device itself makes two clicks a double.
        out.push(Act::Click(if right { 2 } else { 0 }));
        if right {
            out.push(Act::RightOff);
        }
    }
}

fn gain(speed: f64) -> f64 {
    let part = ((speed - SLOW) / (FAST - SLOW)).clamp(0., 1.);
    1. + part * (GAIN_MAX - 1.)
}

#[cfg(test)]
mod tests {
    use super::{Act::*, Phase::*, *};

    /// Plays touches and keeps count of the left button.
    struct Hand {
        g: Gesture,
        now: u64,
        zoomed: bool,
        down: bool,
        acts: Vec<Act>,
    }

    impl Hand {
        fn new(mode: Mode) -> Self {
            let mut g = Gesture::new();
            g.set_mode(mode, &mut vec![]);
            Self {
                g,
                now: 10_000,
                zoomed: false,
                down: false,
                acts: vec![],
            }
        }

        fn with(&mut self, f: impl FnOnce(&mut Gesture, u64, &mut Vec<Act>)) -> &mut Self {
            let mut out = vec![];
            f(&mut self.g, self.now, &mut out);
            for a in &out {
                match a {
                    Down => assert!(!std::mem::replace(&mut self.down, true), "pressed twice"),
                    Up => assert!(std::mem::replace(&mut self.down, false), "not pressed"),
                    Click(_) => assert!(!self.down, "a click while dragging"),
                    _ => {}
                }
            }
            self.acts.extend(out);
            self
        }

        /// After `ms` these fingers are down.
        fn at(&mut self, ms: u64, phase: Phase, p: &[Point]) -> &mut Self {
            self.now += ms;
            let z = self.zoomed;
            self.with(|g, now, out| g.touch(now, phase, p, z, out))
        }

        fn rest(&mut self, ms: u64) -> &mut Self {
            for _ in 0..ms / 50 {
                self.now += 50;
                self.with(|g, now, out| g.tick(now, out));
            }
            self
        }

        fn tap(&mut self, x: f64, y: f64) -> &mut Self {
            self.at(0, Start, &[(1, x, y)]).at(60, End, &[])
        }

        /// What was done, and that nothing is left pressed.
        fn done(&mut self) -> Vec<Act> {
            assert!(!self.down, "the button is still down");
            assert!(!self.g.is_touched());
            std::mem::take(&mut self.acts)
        }
    }

    fn sum(all: &[Act], of: impl Fn(&Act) -> Option<Xy>) -> Xy {
        all.iter()
            .filter_map(of)
            .fold((0., 0.), |s, d| (s.0 + d.0, s.1 + d.1))
    }

    const P: Point = (1, 100., 100.);
    const Q: Point = (2, 200., 100.);

    fn moved((id, x, y): Point, dx: f64, dy: f64) -> Point {
        (id, x + dx, y + dy)
    }

    #[test]
    fn a_tap_clicks_on_both_sides_of_its_limits() {
        for (ms, slip, click) in [
            (249, 0., true),
            (250, 0., false),
            (100, 10., true),
            (100, 10.1, false),
        ] {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[P]).at(1, Move, &[moved(P, slip, 0.)]);
            let a = h.at(ms - 1, End, &[]).done();
            assert_eq!(a.contains(&Click(0)), click, "{ms} ms, {slip} px");
            assert_eq!(a.len(), usize::from(click));
        }
        // Two taps are two clicks at once.
        let mut h = Hand::new(Mode::Pad);
        h.tap(1., 1.).at(100, Start, &[P]).at(50, End, &[]);
        assert_eq!(h.done(), [Click(0), Click(0)]);
    }

    #[test]
    fn a_direct_tap_goes_where_the_finger_is() {
        for (after, off, same) in [
            (300, 24., true),
            (301, 0., false),
            (100, 24.1, false),
            (100, 5., true),
        ] {
            let mut h = Hand::new(Mode::Direct);
            h.tap(100., 100.);
            h.now += after;
            h.tap(100. + off, 100.);
            let second = if same { 100. } else { 100. + off };
            let want = [To(100., 100.), Click(0), To(second, 100.), Click(0)];
            assert_eq!(h.done(), want, "{after} ms, {off} px");
        }
    }

    #[test]
    fn a_slide_moves_the_pointer_and_faster_further() {
        let slide = |step: f64, ms: u64| {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[P]).at(10, Move, &[moved(P, 11., 0.)]);
            for i in 1..=10 {
                h.at(ms, Move, &[moved(P, 11. + step * f64::from(i), 0.)]);
            }
            let a = h.at(5, End, &[]).done();
            assert!(!a.contains(&Click(0)));
            sum(&a, |a| match a {
                Push(x, y) => Some((*x, *y)),
                _ => None,
            })
            .0 / (step * 10.)
        };
        assert!((slide(2., 10) - 1.).abs() < 1e-9);
        assert!((slide(30., 10) - GAIN_MAX).abs() < 1e-9);
        let mid = slide(9., 10);
        assert!(mid > 1.3 && mid < 2.2, "{mid}");
    }

    #[test]
    fn a_direct_slide_scrolls_or_pans() {
        for zoomed in [false, true] {
            let mut h = Hand::new(Mode::Direct);
            h.zoomed = zoomed;
            h.at(0, Start, &[P]).at(10, Move, &[moved(P, 0., -20.)]).at(
                10,
                Move,
                &[moved(P, 0., -50.)],
            );
            let a = h.at(5, End, &[]).done();
            if zoomed {
                assert_eq!(a, [Pan(0., -30.)]);
            } else {
                // The finger goes up, and so does the page: a wheel turned down.
                assert_eq!(a, [To(100., 100.), Scroll(0., 30.)]);
            }
        }
    }

    #[test]
    fn a_long_press_only_shows_and_then_drags() {
        for mode in [Mode::Pad, Mode::Direct] {
            // Up again without sliding.
            let mut h = Hand::new(mode);
            h.at(0, Start, &[P]).rest(400);
            assert!(h.acts.is_empty());
            h.rest(50);
            assert_eq!(h.acts, [Feedback(super::Feedback::Long)]);
            let a = h.at(10, End, &[]).done();
            let right = a.contains(&Click(2));
            assert_eq!(right, mode == Mode::Direct);
            assert!(!a.contains(&Down));
            // Sliding presses, past the limit only.
            let mut h = Hand::new(mode);
            h.at(0, Start, &[P]).rest(450);
            h.at(10, Move, &[moved(P, 10., 0.)]);
            assert!(!h.down);
            h.at(10, Move, &[moved(P, 10.1, 0.)]);
            assert!(h.down);
            h.at(10, Move, &[moved(P, 40., 0.)]);
            assert!(h.down);
            let a = h.at(500, End, &[]).done();
            if mode == Mode::Direct {
                let i = a.iter().position(|a| *a == Down).unwrap();
                assert_eq!(a[i - 1], To(100., 100.), "from where it was pressed");
                assert!(a.contains(&To(140., 100.)));
            } else {
                assert!(a.iter().any(|a| matches!(a, Push(x, _) if *x > 0.)));
            }
            assert!(!a.iter().any(|a| matches!(a, Click(_))));
        }
    }

    #[test]
    fn moving_and_the_long_press_at_the_same_moment() {
        // The move arrives before the timer: it is a slide and presses nothing.
        let mut h = Hand::new(Mode::Pad);
        h.at(0, Start, &[P])
            .at(LONG, Move, &[moved(P, 15., 0.)])
            .rest(100)
            .at(5, Move, &[moved(P, 30., 0.)]);
        let a = h.at(5, End, &[]).done();
        assert!(!a.contains(&Down) && a.iter().any(|a| matches!(a, Push(..))));
        // The timer never came at all.
        let mut h = Hand::new(Mode::Direct);
        h.at(0, Start, &[P]).at(LONG, End, &[]);
        assert_eq!(h.done(), [To(100., 100.), Click(2)]);
    }

    #[test]
    fn two_fingers_tap_scroll_or_pinch() {
        // The second one in time or not.
        for (gap, click) in [(PAIR, true), (PAIR + 1, false)] {
            for mode in [Mode::Pad, Mode::Direct] {
                let mut h = Hand::new(mode);
                h.at(0, Start, &[P])
                    .at(gap, Start, &[P, Q])
                    .at(30, End, &[Q])
                    .at(30, End, &[]);
                let a = h.done();
                assert_eq!(a.contains(&Click(2)), click, "{gap}");
                assert!(!a.contains(&Click(0)));
                if click && mode == Mode::Direct {
                    assert_eq!(a[0], To(150., 100.));
                }
            }
        }
        // Each of them up in time.
        for (first, second, click) in [(240, 9, true), (250, 1, false), (100, 150, false)] {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[P, Q])
                .at(first, End, &[P])
                .at(second, End, &[]);
            assert_eq!(h.done().contains(&Click(2)), click, "{first} {second}");
        }
        // Moved too far for a tap, not far enough for anything else.
        let mut h = Hand::new(Mode::Pad);
        h.at(0, Start, &[P, Q])
            .at(20, Move, &[moved(P, 0., 10.1), Q])
            .at(20, End, &[]);
        assert_eq!(h.done(), []);
    }

    #[test]
    fn fingers_that_go_the_same_way_scroll() {
        let kind = |steps: &[[Point; 2]]| {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[(1, 100., 100.), (2, 100., 200.)]);
            for s in steps {
                h.at(20, Move, s);
            }
            match h.g.state {
                State::Two(t) => t.kind,
                _ => panic!(),
            }
        };
        let up = |a: f64, b: f64| [(1, 100., 100. + a), (2, 100., 200. + b)];
        // One above the other, at different speeds, both ways.
        assert_eq!(kind(&[up(8., 30.)]), Kind::Scroll);
        assert_eq!(kind(&[up(-50., -13.)]), Kind::Scroll);
        // The second begins late.
        assert_eq!(kind(&[up(-38., 0.)]), Kind::Open);
        assert_eq!(kind(&[up(-38., 0.), up(-46., -14.)]), Kind::Scroll);
        // One rests and the other goes away from it: a pinch, only later.
        assert_eq!(kind(&[up(0., 40.)]), Kind::Open);
        assert_eq!(kind(&[up(0., 40.1)]), Kind::Pinch);
        assert_eq!(kind(&[up(-2., 41.)]), Kind::Pinch);
        // Apart as ever.
        assert_eq!(kind(&[up(-11., 11.)]), Kind::Pinch);
    }

    #[test]
    fn a_pair_decides_once_and_keeps_to_it() {
        let play = |to: [Point; 2], then: [Point; 2]| {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[P, Q]).at(20, Move, &to);
            assert!(h.acts.is_empty(), "nothing before it is clear");
            h.at(20, Move, &then).at(20, End, &[Q]).at(200, End, &[]);
            h.done()
        };
        // The middle on both sides of 12 pixels.
        let both = |d| [moved(P, 0., d), moved(Q, 0., d)];
        assert_eq!(play(both(12.), both(12.)), []);
        assert_eq!(play(both(12.1), both(22.1)), [Scroll(0., -10.)]);
        // Fingers up: the page goes up.
        assert_eq!(play(both(-13.), both(-20.)), [Scroll(0., 7.)]);
        // The distance on both sides of 20 pixels, and of a tenth.
        let apart = |d: f64| [moved(P, -d / 2., 0.), moved(Q, d / 2., 0.)];
        assert_eq!(play(apart(20.), apart(20.)), []);
        let a = play(apart(20.1), apart(60.));
        assert!(matches!(a[1], Zoom(_, _, k) if (k - 160. / 120.1).abs() < 1e-9));
        let wide = |d: f64| [(1, -d / 2., 100.), (2, 300. + d / 2., 100.)];
        for (d, want) in [(20.5, false), (30.5, true)] {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &wide(0.)).at(20, Move, &wide(d));
            let pinch = matches!(h.g.state, State::Two(t) if t.kind == Kind::Pinch);
            assert_eq!(pinch, want, "{d}");
        }
        // Once scrolling, spreading the fingers does not zoom; and the other way round.
        let a = play(both(15.), [moved(P, -80., 15.), moved(Q, 80., 15.)]);
        assert!(!a.iter().any(|a| matches!(a, Zoom(..))));
        let a = play(apart(40.), [moved(P, 0., 60.), moved(Q, 40., 60.)]);
        assert!(!a.iter().any(|a| matches!(a, Scroll(..))));
        // Both at once: the larger share decides.
        for (dx, dy, pinch) in [(60., 20., true), (24., 60., false)] {
            let mut h = Hand::new(Mode::Pad);
            h.at(0, Start, &[P, Q])
                .at(20, Move, &[moved(P, -dx / 2., dy), moved(Q, dx / 2., dy)]);
            assert_eq!(
                matches!(h.g.state, State::Two(t) if t.kind == Kind::Pinch),
                pinch
            );
        }
    }

    #[test]
    fn a_second_finger_after_a_slide_ends_it_without_a_click() {
        let mut h = Hand::new(Mode::Pad);
        h.at(0, Start, &[P])
            .at(20, Move, &[moved(P, 30., 0.)])
            .at(20, Start, &[moved(P, 30., 0.), Q])
            .at(20, Move, &[moved(P, 30., 30.), moved(Q, 0., 30.)])
            .at(20, Move, &[moved(P, 30., 50.), moved(Q, 0., 50.)])
            .at(20, End, &[moved(Q, 0., 50.)])
            // The one that is left does nothing, and neither does one that joins it.
            .at(20, Move, &[moved(Q, 90., 50.)])
            .at(20, Start, &[moved(Q, 90., 50.), P])
            .at(20, Move, &[moved(Q, 90., 90.), P])
            .at(20, End, &[P])
            .at(20, End, &[]);
        assert_eq!(h.done(), [Scroll(0., -20.)]);
    }

    #[test]
    fn while_dragging_a_second_finger_is_ignored() {
        let mut h = Hand::new(Mode::Pad);
        h.at(0, Start, &[P])
            .rest(450)
            .at(10, Move, &[moved(P, 20., 0.)])
            .at(10, Start, &[moved(P, 20., 0.), Q])
            .at(10, Move, &[moved(P, 40., 0.), moved(Q, 0., 80.)]);
        assert!(h.down);
        assert!(matches!(h.acts.last(), Some(Push(x, y)) if *x > 0. && *y == 0.));
        // The first is up: this drag is over, although the second is still down.
        h.at(10, End, &[Q]);
        assert!(!h.down);
        h.at(10, Move, &[moved(Q, 50., 50.)]).at(10, End, &[]);
        assert!(!h.done().iter().any(|a| matches!(a, Click(_))));
    }

    #[test]
    fn hold_to_drag() {
        let mut h = Hand::new(Mode::Pad);
        h.with(|g, _, out| g.set_hold(true, out));
        assert!(!h.down, "not yet");
        h.at(0, Start, &[P]).rest(1000);
        assert!(h.acts.is_empty());
        h.at(10, Move, &[moved(P, 11., 0.)]);
        assert!(h.down);
        // In several strokes, and a tap in between does nothing.
        h.at(10, End, &[]);
        h.at(10, Start, &[P]).at(10, End, &[]);
        h.at(10, Start, &[P]).at(10, Move, &[moved(P, 30., 0.)]);
        // The second finger is ignored; the first going up leaves the button down.
        h.at(10, Start, &[moved(P, 30., 0.), Q]).at(10, End, &[Q]);
        h.at(10, End, &[]);
        assert!(h.down);
        // Two fingers together only move the view.
        h.acts.clear();
        h.at(10, Start, &[P, Q])
            .at(10, Move, &[moved(P, 0., 20.), moved(Q, 0., 20.)])
            .at(10, Move, &[moved(P, 0., 30.), moved(Q, 0., 30.)])
            .at(10, End, &[]);
        assert_eq!(h.acts, [Pan(0., 10.)]);
        h.at(10, Start, &[P, Q]).at(10, End, &[]);
        assert_eq!(h.acts.len(), 1, "and tap for nothing");
        h.with(|g, _, out| g.set_hold(false, out));
        assert_eq!(h.done()[1..], [Up, HoldOff]);
        // Directly: every stroke is a drag of its own.
        let mut h = Hand::new(Mode::Direct);
        h.with(|g, _, out| g.set_hold(true, out));
        for _ in 0..2 {
            h.at(10, Start, &[P]).at(10, Move, &[moved(P, 0., 30.)]);
            assert!(h.down);
            h.at(10, End, &[]);
            let a = h.done();
            assert_eq!(a[..2], [To(100., 100.), Down]);
            assert!(a.contains(&To(100., 130.)) && a.contains(&Up));
        }
    }

    #[test]
    fn the_right_button_is_for_one_tap() {
        for mode in [Mode::Pad, Mode::Direct] {
            let mut h = Hand::new(mode);
            h.with(|g, _, out| g.set_right(true, out));
            // Moving there first does not use it up.
            h.at(0, Start, &[P]).at(10, Move, &[moved(P, 50., 0.)]);
            h.at(10, End, &[]);
            h.acts.clear();
            h.tap(5., 5.).tap(5., 5.);
            let a = h.done();
            let clicks: Vec<_> = a.iter().filter(|a| matches!(a, Click(_))).collect();
            assert_eq!(clicks, [&Click(2), &Click(0)]);
            assert_eq!(a.iter().filter(|a| **a == RightOff).count(), 1);
        }
    }

    #[test]
    fn everything_ends_when_it_is_cut_short() {
        let begin = |hold: bool| {
            let mut h = Hand::new(Mode::Pad);
            h.with(|g, _, out| g.set_hold(hold, out));
            h.at(0, Start, &[P]);
            if !hold {
                h.rest(450);
            }
            h.at(10, Move, &[moved(P, 30., 0.)]);
            assert!(h.down);
            h
        };
        for hold in [false, true] {
            // Taken away by the system.
            let mut h = begin(hold);
            h.at(5, Cancel, &[]);
            assert_eq!(h.done().contains(&HoldOff), hold);
            // The session lets go of everything, and then the finger goes on.
            let mut h = begin(hold);
            h.with(|g, _, out| g.cancel(out));
            assert!(!h.down);
            h.at(10, Move, &[moved(P, 90., 0.)]).at(10, End, &[]);
            assert_eq!(h.done().contains(&HoldOff), hold);
            // A third finger.
            let mut h = begin(hold);
            h.at(10, Start, &[moved(P, 30., 0.), Q]);
            assert!(h.down);
            h.at(10, Start, &[moved(P, 30., 0.), Q, (3, 0., 0.)]);
            assert!(!h.down);
            h.at(10, Move, &[P, Q, (3, 9., 90.)]).at(10, End, &[P]);
            h.at(10, Move, &[moved(P, 99., 0.)]).at(10, End, &[]);
            h.done();
            // Other ways of touching.
            let mut h = begin(hold);
            h.with(|g, _, out| g.set_mode(Mode::Direct, out));
            assert!(!h.down);
            h.at(10, End, &[]).done();
        }
        // An end that was never told: a new finger starts anew.
        let mut h = begin(false);
        h.at(500, Start, &[(7, 1., 1.)]);
        assert!(!h.down);
        h.at(20, End, &[]);
        assert_eq!(h.done().last(), Some(&Click(0)));
        // Nonsense in a coordinate.
        let mut h = begin(false);
        h.at(10, Move, &[(1, f64::NAN, 0.)]).at(10, End, &[]);
        h.done();
    }

    #[test]
    fn looking_only_moves_the_view() {
        let mut h = Hand::new(Mode::Look);
        h.with(|g, _, out| g.set_hold(true, out));
        h.with(|g, _, out| g.set_right(true, out));
        h.acts.clear();
        h.tap(5., 5.);
        h.at(0, Start, &[P]).rest(600).at(10, End, &[]);
        h.at(0, Start, &[P, Q]).at(10, End, &[]);
        assert_eq!(h.done(), []);
        h.at(0, Start, &[P])
            .at(10, Move, &[moved(P, 20., 0.)])
            .at(10, Move, &[moved(P, 50., 0.)])
            .at(10, End, &[]);
        let both = |d| [moved(P, 0., d), moved(Q, 0., d)];
        h.at(10, Start, &[P, Q])
            .at(10, Move, &both(20.))
            .at(10, Move, &both(25.));
        h.at(10, End, &[]);
        assert_eq!(h.done(), [Pan(30., 0.), Pan(0., 5.)]);
    }
}
