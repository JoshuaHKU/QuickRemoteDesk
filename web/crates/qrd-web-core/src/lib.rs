//! The browser controller's session (doc 63 §3.4): the handshake, the login, what goes to the
//! decoder and what the keys mean. No I/O and no clock of its own: bytes, events and the time go
//! in, [`Action`]s come out, so all of it is tested without a browser.

mod files;
mod gesture;
mod input;
mod limits;
mod pace;
mod session;
mod soft;
mod sps;
mod text;
mod typing;
#[path = "../../../../client/src/server/qrd_valve.rs"]
mod valve;
mod video;
mod viewport;

pub use files::{Entry, FileEvent, FETCH_MAX, UPLOAD_MAX};
pub use gesture::{Feedback, Mode, Phase, Point};
pub use input::{Key, Local};
pub use pace::Pace;
pub use session::*;
pub use soft::{route, Route, Sticky};
pub use typing::{plan, LONGEST as TYPING_LONGEST};
pub use video::{Codec, Codecs, FPS_FULL, FPS_HIGH};
