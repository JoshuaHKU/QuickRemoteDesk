//! How large the picture is shown, which part of it, where the pointer is, and what size the
//! device is told (doc 71 §2.5). Lengths are CSS pixels of the picture's area unless they say
//! otherwise; places on the picture go from 0 to 1.
//!
//! 画面放大多少、显示哪一部分、指针在哪里，以及该告诉被控端多大尺寸。

use crate::session::Size;

pub const SCALE_MAX: f64 = 8.0;
/// The view follows a pointer that comes this near the edge, as a part of the area.
const MARGIN: f64 = 0.15;
/// The device may be asked for so many times the size that just fits, and no more.
const LEVEL_MAX: u32 = 4;
/// Not more pixels than this for a magnified picture.
const PIXELS_MAX: f64 = 3840.0 * 2160.0;
/// The area has to rest this long before its new size is told.
const REST: u64 = 500;
/// Going back to a smaller size waits longer, and any two changes are this far apart: on a Mac
/// every one of them starts the encoder anew for everybody who watches.
/// 缩小要等更久，两次变化也要隔开：在 Mac 上每变一次，所有观看者的编码都会重新开始。
const REST_DOWN: u64 = 5000;
const APART: u64 = 3000;

pub struct Viewport {
    area: (f64, f64),
    /// Covered from below, by the soft keyboard and the row of keys above it.
    covered: f64,
    /// Width by height of the display.
    picture: (f64, f64),
    scale: f64,
    /// From the middle of the area to the middle of the picture.
    shift: (f64, f64),
    pointer: (f64, f64),
}

impl Viewport {
    pub fn new() -> Self {
        Self {
            area: (0., 0.),
            covered: 0.,
            picture: (0., 0.),
            scale: 1.,
            shift: (0., 0.),
            pointer: (0.5, 0.5),
        }
    }

    pub fn scale(&self) -> f64 {
        self.scale
    }

    pub fn shift(&self) -> (f64, f64) {
        self.shift
    }

    pub fn pointer(&self) -> (f64, f64) {
        self.pointer
    }

    fn is_ready(&self) -> bool {
        self.area.0 > 0. && self.area.1 > 0. && self.picture.0 > 0. && self.picture.1 > 0.
    }

    /// Size of the whole picture as it is shown.
    fn shown(&self) -> (f64, f64) {
        if !self.is_ready() {
            return (1., 1.);
        }
        let fit = (self.area.0 / self.picture.0).min(self.area.1 / self.picture.1);
        let k = fit * self.scale;
        (self.picture.0 * k, self.picture.1 * k)
    }

    /// Never past the picture's edge; where it is smaller than the area, it stays in the middle.
    fn clamp(&mut self) {
        let (w, h) = self.shown();
        let room = |shown: f64, area: f64| ((shown - area) / 2.).max(0.);
        let (x, y) = (room(w, self.area.0), room(h, self.area.1));
        // Over the keyboard the lower edge may come up as well.
        let up = if self.covered > 0. {
            y.max((h - self.area.1) / 2. + self.covered)
        } else {
            y
        };
        self.shift.0 = self.shift.0.clamp(-x, x);
        self.shift.1 = self.shift.1.clamp(-up, y);
    }

    /// The same place stays in the middle, for turning the phone.
    fn keeping_the_middle(&mut self, change: impl FnOnce(&mut Self)) {
        let (w, h) = self.shown();
        let at = (self.shift.0 / w, self.shift.1 / h);
        change(self);
        let (w, h) = self.shown();
        self.shift = (at.0 * w, at.1 * h);
        self.clamp();
    }

    pub fn set_area(&mut self, w: f64, h: f64) {
        if (w, h) != self.area && w.is_finite() && h.is_finite() {
            self.keeping_the_middle(|v| v.area = (w.max(0.), h.max(0.)));
        }
    }

    pub fn set_covered(&mut self, covered: f64) {
        if covered.is_finite() {
            self.covered = covered.clamp(0., self.area.1);
            self.follow();
            self.clamp();
        }
    }

    /// Another picture is shown from the start.
    pub fn set_picture(&mut self, w: i32, h: i32) {
        let new = (f64::from(w.max(0)), f64::from(h.max(0)));
        if new != self.picture {
            self.picture = new;
            self.fit();
        }
    }

    /// How it is looked at, for the next connection: scale, shift as parts of what is shown, pointer.
    pub fn state(&self) -> [f64; 5] {
        let (w, h) = self.shown();
        let (x, y) = self.pointer;
        [self.scale, self.shift.0 / w, self.shift.1 / h, x, y]
    }

    /// The same again, for the same picture.
    pub fn restore(&mut self, s: [f64; 5]) {
        if s.iter().all(|x| x.is_finite()) {
            self.scale = s[0].clamp(1., SCALE_MAX);
            self.set_pointer(s[3], s[4]);
            let (w, h) = self.shown();
            self.shift = (s[1] * w, s[2] * h);
            self.clamp();
        }
    }

    pub fn fit(&mut self) {
        self.scale = 1.;
        self.shift = (0., 0.);
        self.set_covered(self.covered);
    }

    /// Where on the picture. `None`: beside it.
    fn place(&self, x: f64, y: f64) -> (f64, f64) {
        let (w, h) = self.shown();
        let on = |at: f64, area: f64, shift: f64, len: f64| {
            ((at - area / 2. - shift) / len + 0.5).clamp(0., 1.)
        };
        (
            on(x, self.area.0, self.shift.0, w),
            on(y, self.area.1, self.shift.1, h),
        )
    }

    /// Where in the area the pointer is.
    pub fn pointer_at(&self) -> (f64, f64) {
        let (w, h) = self.shown();
        let at = |f: f64, area: f64, shift: f64, len: f64| (f - 0.5) * len + shift + area / 2.;
        (
            at(self.pointer.0, self.area.0, self.shift.0, w),
            at(self.pointer.1, self.area.1, self.shift.1, h),
        )
    }

    pub fn pan(&mut self, dx: f64, dy: f64) {
        self.shift.0 += dx;
        self.shift.1 += dy;
        self.clamp();
    }

    /// The place under `x`, `y` stays there.
    pub fn zoom(&mut self, x: f64, y: f64, by: f64) {
        if !(by.is_finite() && by > 0.) {
            return;
        }
        let old = self.scale;
        self.scale = (old * by).clamp(1., SCALE_MAX);
        let k = self.scale / old;
        let (mx, my) = (x - self.area.0 / 2., y - self.area.1 / 2.);
        self.shift.0 = mx + (self.shift.0 - mx) * k;
        self.shift.1 = my + (self.shift.1 - my) * k;
        self.clamp();
    }

    pub fn push_pointer(&mut self, dx: f64, dy: f64) {
        let (w, h) = self.shown();
        let to = (self.pointer.0 + dx / w, self.pointer.1 + dy / h);
        self.set_pointer(to.0, to.1);
        self.follow();
    }

    pub fn point_at(&mut self, x: f64, y: f64) {
        self.pointer = self.place(x, y);
    }

    /// Also from the device: somebody there moved the mouse.
    pub fn set_pointer(&mut self, x: f64, y: f64) {
        if x.is_finite() && y.is_finite() {
            self.pointer = (x.clamp(0., 1.), y.clamp(0., 1.));
        }
    }

    /// Moves the view so that the pointer is well inside what can be seen.
    fn follow(&mut self) {
        let (x, y) = self.pointer_at();
        let seen = (self.area.0, self.area.1 - self.covered);
        let short = |at: f64, len: f64| {
            let edge = len * MARGIN;
            (edge - at).max(0.) - (at - (len - edge)).max(0.)
        };
        self.pan(short(x, seen.0), short(y, seen.1));
    }

    /// The smallest step that is not less than what is shown.
    pub fn level(&self) -> u32 {
        (self.scale.ceil() as u32).clamp(1, LEVEL_MAX)
    }
}

/// The part of its size at which a Mac encodes a display for a view this large. The same sum as
/// `VideoQoS::view_scale` in client/src/server/video_qos.rs, for one viewer.
///
/// Mac 被控端按窗口大小编码时用的比例，与 client/src/server/video_qos.rs 的 `view_scale` 同一算法
/// （只有一个观看者）。
pub fn host_scale(view: Size, display: (i32, i32)) -> f64 {
    let (w, h) = (f64::from(display.0), f64::from(display.1));
    if w <= 0. || h <= 0. {
        return 1.;
    }
    let s = (f64::from(view.0) / w).min(f64::from(view.1) / h).min(1.);
    let s = ((s * 20.).ceil() / 20.).max(240. / h);
    if s >= 0.95 {
        1.
    } else {
        s
    }
}

/// When the device hears about a new size.
pub struct Report {
    /// Physical pixels of the area.
    base: Size,
    base_at: Option<u64>,
    want: u32,
    want_at: u64,
    level: u32,
    told: Size,
    told_at: Option<u64>,
}

impl Report {
    /// `base` goes out with the login.
    pub fn new(base: Size) -> Self {
        Self {
            base,
            base_at: None,
            want: 1,
            want_at: 0,
            level: 1,
            told: base,
            told_at: None,
        }
    }

    pub fn set_base(&mut self, now: u64, base: Size) {
        if base.0 > 0 && base.1 > 0 && base != self.base {
            self.base = base;
            self.base_at = Some(now + REST);
        }
    }

    pub fn set_level(&mut self, now: u64, level: u32) {
        if level != self.want {
            self.want = level;
            self.want_at = now;
        }
    }

    fn size(&self, level: u32, display: (i32, i32)) -> Size {
        let k = f64::from(level);
        let (w, h) = (f64::from(self.base.0) * k, f64::from(self.base.1) * k);
        let mut less = 1.;
        if level > 1 && display.0 > 0 && display.1 > 0 {
            let (dw, dh) = (f64::from(display.0), f64::from(display.1));
            let s = (w / dw).min(h / dh).min(1.);
            less = (PIXELS_MAX / (dw * s * dh * s)).sqrt().min(1.);
            if less < 1. {
                // As the picture will be, because the area may have another shape.
                return ((dw * s * less) as u32, (dh * s * less) as u32);
            }
        }
        ((w * less) as u32, (h * less) as u32)
    }

    /// What to tell the device now, if anything.
    pub fn due(&mut self, now: u64, display: (i32, i32)) -> Option<Size> {
        if self.base_at.is_some_and(|t| now >= t) {
            self.base_at = None;
            return Some(self.tell(now, display));
        }
        if self.base_at.is_some() || self.told_at.is_some_and(|t| now < t + APART) {
            return None;
        }
        let wait = if self.want > self.level {
            REST
        } else {
            REST_DOWN
        };
        if self.want != self.level && now >= self.want_at + wait {
            self.level = self.want;
        }
        // Magnified pictures only: no difference for the device, no message.
        // 只针对放大：对被控端没有差别就不发。
        let new = self.size(self.level, display);
        let differs =
            new != self.told && host_scale(new, display) != host_scale(self.told, display);
        differs.then(|| self.tell(now, display))
    }

    fn tell(&mut self, now: u64, display: (i32, i32)) -> Size {
        self.told = self.size(self.level, display);
        self.told_at = Some(now);
        self.told
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone() -> Viewport {
        let mut v = Viewport::new();
        v.set_area(390., 844.);
        v.set_picture(1920, 1080);
        v
    }

    fn near(a: (f64, f64), b: (f64, f64)) -> bool {
        (a.0 - b.0).abs() < 1. && (a.1 - b.1).abs() < 1.
    }

    /// The picture covers the area wherever it is the larger one.
    fn no_gap(v: &Viewport) {
        let ((w, h), (aw, ah)) = (v.shown(), v.area);
        let gap = |shown: f64, area: f64, shift: f64| {
            if shown <= area {
                assert!(shift.abs() < 1e-6, "{shift}");
            } else {
                assert!(shift.abs() <= (shown - area) / 2. + 1e-6, "{shift}");
            }
        };
        gap(w, aw, v.shift.0);
        gap(h, ah, v.shift.1);
    }

    #[test]
    fn there_and_back_within_a_pixel() {
        for (scale, at) in [(1., (100., 400.)), (3., (10., 300.)), (8., (380., 700.))] {
            let mut v = phone();
            v.zoom(200., 420., scale);
            v.pan(-37., 21.);
            v.point_at(at.0, at.1);
            let inside = v.pointer.1 > 0. && v.pointer.1 < 1.;
            assert!(!inside || near(v.pointer_at(), at), "{scale}: {at:?}");
            let p = v.pointer;
            let (x, y) = v.pointer_at();
            v.point_at(x, y);
            assert!((v.pointer.0 - p.0).abs() * 1920. < 1.);
            assert!((v.pointer.1 - p.1).abs() * 1080. < 1.);
        }
    }

    #[test]
    fn zooming_keeps_the_place_and_panning_the_edges() {
        let mut v = phone();
        v.zoom(195., 422., 4.);
        no_gap(&v);
        // The place under the fingers does not move.
        v.point_at(120., 400.);
        v.zoom(120., 400., 1.5);
        assert!(near(v.pointer_at(), (120., 400.)));
        for d in [(9999., 0.), (-9999., 0.), (0., 9999.), (0., -9999.)] {
            v.pan(d.0, d.1);
            no_gap(&v);
        }
        v.zoom(0., 0., 99.);
        assert_eq!(v.scale(), SCALE_MAX);
        v.zoom(0., 0., 1e-9);
        assert_eq!((v.scale(), v.shift()), (1., (0., 0.)));
        for bad in [0., -1., f64::NAN, f64::INFINITY] {
            v.zoom(5., 5., bad);
            assert_eq!(v.scale(), 1.);
        }
    }

    #[test]
    fn the_view_follows_the_pointer() {
        let mut v = phone();
        v.zoom(195., 422., 4.);
        v.set_pointer(0.5, 0.5);
        for _ in 0..200 {
            v.push_pointer(10., 0.);
            no_gap(&v);
            let (x, _) = v.pointer_at();
            assert!((0. ..=390.).contains(&x), "{x}");
        }
        assert_eq!(v.pointer.0, 1.);
        // Not magnified: nothing moves.
        v.fit();
        v.push_pointer(-3000., 0.);
        assert_eq!(v.shift(), (0., 0.));
    }

    #[test]
    fn turning_keeps_the_middle_and_the_scale() {
        let mut v = phone();
        v.zoom(100., 420., 6.);
        v.pan(40., 30.);
        v.point_at(195., 422.);
        let middle = v.pointer;
        v.set_area(844., 390.);
        no_gap(&v);
        assert_eq!(v.scale(), 6.);
        v.point_at(422., 195.);
        assert!((v.pointer.0 - middle.0).abs() < 0.01 && (v.pointer.1 - middle.1).abs() < 0.01);
        // Another display starts from the beginning.
        v.set_picture(1280, 720);
        assert_eq!(v.scale(), 1.);
    }

    #[test]
    fn a_covered_pointer_comes_into_sight() {
        let mut v = phone();
        v.set_area(844., 390.);
        v.set_pointer(0.5, 0.95);
        v.set_covered(250.);
        let (_, y) = v.pointer_at();
        assert!(y < 140., "{y}");
        let low = v.shift().1;
        assert!(low < 0.);
        // Back up to the top of the picture, and down again when the keyboard goes.
        v.push_pointer(0., -400.);
        assert!(v.pointer_at().1 >= 0. && v.shift().1 > low);
        v.set_covered(0.);
        assert_eq!(v.shift(), (0., 0.));
    }

    /// The numbers of `viewer_window_sets_the_encode_size` in video_qos.rs.
    #[test]
    fn the_same_sum_as_the_device() {
        let d = (1920, 1080);
        assert!((host_scale((960, 600), d) - 0.5).abs() < 0.01);
        assert_eq!(host_scale((1900, 1060), d), 1.);
        assert!((host_scale((960, 540), d) - 0.5).abs() < 0.01);
        assert!((host_scale((100, 100), d) - 240. / 1080.).abs() < 1e-9);
        assert_eq!(host_scale((100, 100), (0, 0)), 1.);
    }

    #[test]
    fn levels() {
        let mut v = phone();
        for (scale, level) in [(1., 1), (1.01, 2), (2., 2), (2.5, 3), (4., 4), (7., 4)] {
            v.fit();
            v.zoom(0., 0., scale);
            assert_eq!(v.level(), level, "{scale}");
        }
    }

    #[test]
    fn a_size_is_told_seldom_and_only_if_it_matters() {
        let d = (5120, 2880);
        let mut r = Report::new((1000, 600));
        let mut now = 10_000;
        let mut step = |r: &mut Report, ms: u64, d| {
            let mut told = vec![];
            for _ in 0..ms / 100 {
                now += 100;
                told.extend(r.due(now, d).map(|s| (s, now)));
            }
            (now, told)
        };
        assert!(step(&mut r, 5000, d).1.is_empty());
        // Up: half a second after the last step.
        let (t, _) = step(&mut r, 100, d);
        r.set_level(t, 2);
        let (t, told) = step(&mut r, 300, d);
        assert!(told.is_empty());
        r.set_level(t, 3);
        let (_, told) = step(&mut r, 1000, d);
        assert_eq!(told, [((3000, 1800), t + 500)]);
        let last = told[0].1;
        // Not again within three seconds.
        r.set_level(last + 500, 4);
        let (_, told) = step(&mut r, 5000, d);
        // The picture would have 2400 lines: no more than 4K has.
        let ((w, h), at) = told[0];
        assert!(at >= last + 3000 && told.len() == 1);
        assert!(w * h <= 3840 * 2160 && w * h > 3800 * 2100, "{w}x{h}");
        // Down: after five seconds, and not if it was only for a moment.
        let (t, _) = step(&mut r, 100, d);
        r.set_level(t, 1);
        let (t, told) = step(&mut r, 4000, d);
        assert!(told.is_empty());
        r.set_level(t, 4);
        assert!(step(&mut r, 9000, d).1.is_empty());
        let (t, _) = step(&mut r, 100, d);
        r.set_level(t, 1);
        assert_eq!(step(&mut r, 6000, d).1, [((1000, 600), t + 5000)]);
        // A display that is sent in full already.
        let small = (1280, 720);
        let (t, told) = step(&mut r, 4000, small);
        assert!(told.is_empty(), "{told:?}");
        r.set_level(t, 2);
        assert_eq!(step(&mut r, 9000, small).1.len(), 1);
        let (t, _) = step(&mut r, 100, small);
        r.set_level(t, 4);
        assert!(step(&mut r, 9000, small).1.is_empty());
        // The window itself: always, as before, and without delay by the rule above.
        let (t, _) = step(&mut r, 100, small);
        r.set_base(t, (1001, 600));
        assert_eq!(step(&mut r, 600, small).1.len(), 1);
    }
}
