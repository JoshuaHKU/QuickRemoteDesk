//! The client's own message definitions, generated for the browser.
include!(concat!(env!("OUT_DIR"), "/protos/mod.rs"));
pub use bytes::Bytes;
pub use protobuf;
