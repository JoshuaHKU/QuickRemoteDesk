//! One connection has one `qrd_view_size` for the host, but it may show in several windows, each with a
//! display of its own. The host must not encode smaller than any of them needs, so it is told of the
//! largest.
//!
//! 一个连接只向被控端报一个 `qrd_view_size`，但它可以开几个窗口，各看一个显示器。被控端的编码尺寸不能比其中任何
//! 一个需要的小，所以报最大的那个。

use hbb_common::uuid::Uuid;
use std::collections::HashMap;

/// By window: `width << 16 | height` in physical pixels, negative = no limit.
/// 按窗口记录：物理像素的 `width << 16 | height`，负数表示不限。
#[derive(Default)]
pub struct ViewSizes(HashMap<Uuid, i32>);

impl ViewSizes {
    /// Returns what the host is to be told for the whole connection.
    /// 返回整个连接要报给被控端的值。
    pub fn set(&mut self, window: Uuid, v: i32) -> i32 {
        self.0.insert(window, v);
        self.of_all().unwrap_or(v)
    }

    /// `window` is closed. None: no other one has said anything yet.
    /// `window` 已关闭。None：其他窗口都还没报过。
    pub fn closed(&mut self, window: &Uuid) -> Option<i32> {
        self.0.remove(window)?;
        self.of_all()
    }

    fn of_all(&self) -> Option<i32> {
        let mut all = self.0.values().copied().filter(|v| *v != 0);
        let first = all.next()?;
        Some(all.fold(first, |a, b| {
            if a < 0 || b < 0 {
                -1
            } else {
                (a >> 16).max(b >> 16) << 16 | (a & 0xffff).max(b & 0xffff)
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_the_largest_window_of_a_connection_counts() {
        let size = |w: i32, h: i32| w << 16 | h;
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut v = ViewSizes::default();
        assert_eq!(v.set(a, size(960, 540)), size(960, 540));
        assert_eq!(v.set(b, size(400, 700)), size(960, 700));
        assert_eq!(v.set(b, -1), -1);
        assert_eq!(v.set(a, size(1280, 720)), -1);
        assert_eq!(v.closed(&b), Some(size(1280, 720)));
        assert_eq!(v.closed(&b), None);
        assert_eq!(v.set(a, -1), -1);
        assert_eq!(v.closed(&a), None);
    }
}
