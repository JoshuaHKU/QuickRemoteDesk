//! Capture configuration.
//!
//! Plain data now: the ScreenCaptureKit backend reads these fields directly
//! (crate::sck::Capturer::new maps them onto SCStreamConfiguration). The
//! CoreFoundation imports went with `build()`.

//TODO: Color space, YCbCr matrix.
pub struct Config {
    /// Whether the cursor is visible.
    pub cursor: bool,
    /// Whether it should letterbox or stretch.
    pub letterbox: bool,
    /// Minimum seconds per frame.
    pub throttle: f64,
    /// How many frames are allocated.
    /// 3 is the recommended value.
    /// 8 is the maximum value.
    pub queue_length: i8,
}

impl Config {
    // NOTE: this impl used to hold `build()`, which turned these fields into the
    // CFDictionary that CGDisplayStreamCreate took. The ScreenCaptureKit backend
    // reads the fields directly (crate::sck::Capturer::new maps them onto
    // SCStreamConfiguration), so the dictionary is gone.
}

impl Default for Config {
    fn default() -> Config {
        Config {
            cursor: false,
            letterbox: true,
            // The rate a capture starts with: a session of 30, plus a little (see
            // `VideoQoS::capture_fps`). The video service sets the session's own rate after the
            // first frame and whenever it changes (`Capturer::set_fps`).
            throttle: 1.0 / 33.0,
            queue_length: 3,
        }
    }
}
