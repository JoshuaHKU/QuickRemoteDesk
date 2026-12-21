//! From the pixels of a screenshot to the remote desktop's coordinates (doc 38 B.4.2).
//!
//! 把截图里的像素位置换算成远程桌面坐标。截图带着当时的显示器布局，布局变了旧截图就
//! 不能再用，免得点到别处。

use super::Fail;

/// A display as the host describes it, in the numbers that matter here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Display {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub scale: f64,
}

/// What a screenshot's pixels mean. Equal layouts give equal positions, so a screenshot
/// stays usable for as long as the session's layout is the one it was taken with.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    pub displays: Vec<Display>,
    pub linux: bool,
    /// Changes with every connection.
    pub round: u32,
}

impl Layout {
    /// `img` is the size of the picture given to the AI. The size of the received frame does
    /// not matter: a macOS host may capture smaller than the display.
    ///
    /// `img` 是交给 AI 的图片尺寸，不是收到的帧的尺寸：macOS 被控端可能按缩小的尺寸采集。
    pub fn to_remote(
        &self,
        display: usize,
        img: (u32, u32),
        x: f64,
        y: f64,
    ) -> Result<(i32, i32), Fail> {
        let outside = || {
            Fail::new(
                "bad_argument",
                format!(
                    "The position is outside the screenshot, which is {}x{} pixels.",
                    img.0, img.1
                ),
            )
        };
        let d = self.displays.get(display).ok_or_else(outside)?;
        let inside = |v: f64, max: u32| v.is_finite() && v >= 0.0 && v < max as f64;
        if !inside(x, img.0) || !inside(y, img.1) {
            return Err(outside());
        }
        // Linux hosts report the size in pixels but take positions in logical units, the same
        // rule as `_getDisplaysRect` in model.dart.
        let s = if self.linux && d.scale > 0.0 {
            d.scale
        } else {
            1.0
        };
        let map = |v: f64, img: u32, size: i32, at: i32| {
            let size = size as f64 / s;
            // The middle of the pixel, kept on the display.
            let v = ((v + 0.5) * size / img as f64).min(size - 1.0).max(0.0);
            // In i64: the host reports the displays, and an extreme origin
            // must not overflow (doc 46 MCP-03). `as` saturates from f64.
            (at as i64)
                .saturating_add(v.floor() as i64)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32
        };
        Ok((map(x, img.0, d.w, d.x), map(y, img.1, d.h, d.y)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(linux: bool, displays: &[(i32, i32, i32, i32, f64)]) -> Layout {
        Layout {
            displays: displays
                .iter()
                .map(|&(x, y, w, h, scale)| Display { x, y, w, h, scale })
                .collect(),
            linux,
            round: 1,
        }
    }

    #[test]
    fn qrd_mcp_coords_one_display() {
        let l = layout(false, &[(0, 0, 1920, 1080, 1.0)]);
        assert_eq!(l.to_remote(0, (1920, 1080), 100.0, 50.0), Ok((100, 50)));
        assert_eq!(l.to_remote(0, (1280, 720), 640.0, 360.0), Ok((960, 540)));
        assert_eq!(l.to_remote(0, (1280, 720), 0.0, 0.0), Ok((0, 0)));
        assert_eq!(l.to_remote(0, (1280, 720), 1279.0, 719.0), Ok((1919, 1079)));
    }

    #[test]
    fn qrd_mcp_coords_linux_two_displays() {
        // The second display is 1.25: 1920x1200 pixels, 1536x960 logical.
        let l = layout(
            true,
            &[(0, 0, 1920, 1080, 1.0), (1920, 100, 1920, 1200, 1.25)],
        );
        assert_eq!(l.to_remote(1, (1920, 1200), 0.0, 0.0), Ok((1920, 100)));
        assert_eq!(
            l.to_remote(1, (1920, 1200), 1000.0, 500.0),
            Ok((1920 + 800, 100 + 400))
        );
        assert_eq!(
            l.to_remote(1, (1920, 1200), 1919.0, 1199.0),
            Ok((1920 + 1535, 100 + 959))
        );
    }

    #[test]
    fn qrd_mcp_coords_scale_is_for_linux_only() {
        let l = layout(false, &[(0, 0, 1512, 982, 2.0)]);
        assert_eq!(l.to_remote(0, (756, 491), 378.0, 0.0), Ok((757, 1)));
    }

    #[test]
    fn qrd_mcp_coords_negative_origin() {
        let l = layout(
            false,
            &[(0, 0, 1920, 1080, 1.0), (-1280, -200, 1280, 1024, 1.0)],
        );
        assert_eq!(l.to_remote(1, (1280, 1024), 10.0, 20.0), Ok((-1270, -180)));
    }

    #[test]
    fn qrd_mcp_coords_extreme_displays() {
        let l = layout(false, &[(i32::MAX - 10, i32::MIN, i32::MAX, i32::MAX, 1.0)]);
        assert_eq!(
            l.to_remote(0, (100, 100), 99.0, 0.0),
            Ok((i32::MAX, i32::MIN + 10737418))
        );
        let l = layout(true, &[(5, 0, 1920, 1080, 1e-300)]);
        assert_eq!(
            l.to_remote(0, (100, 100), 50.0, 50.0),
            Ok((i32::MAX, i32::MAX))
        );
    }

    #[test]
    fn qrd_mcp_coords_refuses_outside() {
        let l = layout(false, &[(0, 0, 1920, 1080, 1.0)]);
        for (x, y) in [(1280.0, 0.0), (-1.0, 0.0), (0.0, 720.0), (f64::NAN, 0.0)] {
            assert_eq!(
                l.to_remote(0, (1280, 720), x, y).unwrap_err().code,
                "bad_argument"
            );
        }
        assert!(l.to_remote(1, (1280, 720), 0.0, 0.0).is_err());
    }
}
