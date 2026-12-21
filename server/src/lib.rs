//! The QRDesk server library: signalling, account and device API, web console,
//! update distribution and server-to-server mirroring. `QRDeskServer` and
//! `QRDesk-utils` are built on it; the relay shares only a few modules.
//!
//! QRDesk 服务端库：信令、账号与设备 API、网页管理台、更新分发、主备镜像。
//! `QRDeskServer` 和 `QRDesk-utils` 都基于它，中继只共用其中几个模块。

#![deny(unsafe_op_in_unsafe_fn)]

mod rendezvous_server;
pub use rendezvous_server::*;
pub mod account;
pub mod acme;
pub mod admin;
#[cfg(test)]
mod admin_tests;
pub mod api;
#[cfg(test)]
mod api_tests;
pub mod backup;
pub mod certmgr;
pub mod certrenew;
pub mod cluster;
pub mod common;
pub mod conngate;
pub mod database;
pub mod ddns;
pub mod listener;
pub mod netguard;
mod peer;
pub mod qrd;
pub mod qrd_update;
pub mod ratelimit;
pub mod rdvproof;
pub mod relay_hb;
pub mod relays;
pub mod secret;
pub mod svcconfig;
pub mod switches;
pub mod tls_pinned;
#[cfg(test)]
mod tls_tests;
pub mod update_source;
mod version;
pub mod webhook;
