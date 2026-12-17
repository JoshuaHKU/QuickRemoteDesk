//! Lets an AI assistant on this computer operate a remote session that the user has opened
//! and approved (doc 38 B).
//!
//! `QRDesk --mcp` (`stdio`) speaks MCP with the AI client and passes tool calls over the
//! `_mcp` IPC to the main window's process (`hub`), where everything is decided.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod host;
pub mod link;

macro_rules! desktop {
    ($($(#[$m:meta])* $v:vis mod $name:ident;)*) => {
        $(#[cfg(all(feature = "flutter", not(any(target_os = "android", target_os = "ios"))))]
        $(#[$m])* $v mod $name;)*
    };
}

desktop! {
    mod act;
    mod coords;
    pub mod frame;
    pub mod hub;
    mod machine;
    pub mod program;
    pub mod stdio;
    mod tools;
}

/// Pipe between `--mcp` processes and the main window.
pub const IPC_POSTFIX: &str = "_mcp";
/// Version of the messages on the IPC, not of MCP.
const PROTO: u32 = 1;
/// LocalConfig, off by default.
pub const OPTION_ENABLE: &str = "qrd-mcp-enable";

#[cfg(all(
    feature = "flutter",
    not(any(target_os = "android", target_os = "ios"))
))]
pub use act::screenshot_display;

/// What went wrong, for the AI: a fixed code and a sentence that says what to do next.
#[derive(Debug, Clone, PartialEq)]
pub struct Fail {
    pub code: &'static str,
    pub text: String,
}

impl Fail {
    pub fn new(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}
