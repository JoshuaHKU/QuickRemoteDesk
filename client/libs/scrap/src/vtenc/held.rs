//! The last captured surface, kept so that a key frame can be encoded while the screen is still.
//!
//! ScreenCaptureKit sends nothing while the picture does not change, so a viewer who joins an idle
//! desktop would wait for the next change. A plain reference is not enough to keep the pixels: the
//! system decides by the surface's use count whether it may write the next frame into it.
//!
//! The owner must drop it when the privacy mode changes, and when the display goes blank: an old
//! picture must never be sent as the current one.
//!
//! 留住最近一次采集的画面，画面静止时也能编出关键帧。只持有引用不够：系统按“使用计数”判断能否把
//! 下一帧写进同一块画面。隐私模式变化或显示器熄灭时，持有者必须扔掉它：旧画面绝不能当作当前画面
//! 发出去。

use apple_cf::iosurface::IOSurface;

pub struct HeldSurface(IOSurface);

impl HeldSurface {
    pub fn new(surface: &IOSurface) -> Self {
        let surface = surface.clone();
        surface.increment_use_count();
        Self(surface)
    }

    pub fn surface(&self) -> &IOSurface {
        &self.0
    }
}

impl Drop for HeldSurface {
    fn drop(&mut self) {
        self.0.decrement_use_count();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_held_surface_is_in_use_until_dropped() {
        let s = IOSurface::create(64, 64, 0x42475241, 4).unwrap();
        assert!(!s.is_in_use());
        let a = HeldSurface::new(&s);
        let b = HeldSurface::new(a.surface());
        drop(a);
        assert!(s.is_in_use());
        drop(b);
        assert!(!s.is_in_use());
    }
}
