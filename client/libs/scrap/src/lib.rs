#[cfg(quartz)]
extern crate block;
#[macro_use]
extern crate cfg_if;
pub use hbb_common::libc;
#[cfg(dxgi)]
extern crate winapi;

pub use common::*;

#[cfg(quartz)]
pub mod quartz;

#[cfg(quartz)]
pub mod sck;

#[cfg(quartz)]
pub mod vtenc;

#[cfg(x11)]
pub mod x11;

#[cfg(all(x11, feature = "wayland"))]
pub mod wayland;

#[cfg(dxgi)]
pub mod dxgi;

#[cfg(target_os = "android")]
pub mod android;

mod common;

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod qrd_test_root {
    /// Doc 89c C3-3. On Windows these tests are built as a release, where only the feature
    /// `hbb_common/qrd_test_root` keeps them off the config of the installed program. Writes nothing.
    #[test]
    fn qrd_the_config_is_that_of_the_test() {
        let root = std::env::var_os("QRD_TEST_CONFIG_ROOT").expect("set by .cargo/config.toml");
        let file = hbb_common::config::Config::file();
        assert!(file.starts_with(root), "{}", file.display());
    }
}
