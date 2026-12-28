#[cfg(target_os = "windows")]
mod setup;
#[cfg(target_os = "windows")]
pub use setup::{
    is_rd_printer_installed,
    setup::{install_update_printer, uninstall_printer, update_printer_driver},
};

const RD_DRIVER_INF_PATH: &str = "drivers/RustDeskPrinterDriver/RustDeskPrinterDriver.inf";
/// Loaded by `server/printer_service.rs`; without it an installed printer delivers nothing.
pub const PRINTER_ADAPTER_DLL: &str = "printer_driver_adapter.dll";

/// Whether the files needed to install the remote printer lie next to the executable, whose
/// directory is `exe_dir`. QRDesk packages carry none, so the UI offers no installation
/// (doc 74 A2); adding both files to the package brings it back.
pub fn is_driver_bundled(exe_dir: &std::path::Path) -> bool {
    exe_dir.join(RD_DRIVER_INF_PATH).is_file() && exe_dir.join(PRINTER_ADAPTER_DLL).is_file()
}

#[cfg(target_os = "windows")]
fn get_printer_name(app_name: &str) -> Vec<u16> {
    format!("{} Printer", app_name)
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

#[cfg(target_os = "windows")]
fn get_driver_name() -> Vec<u16> {
    "RustDesk v4 Printer Driver"
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

#[cfg(target_os = "windows")]
fn get_port_name(app_name: &str) -> Vec<u16> {
    format!("{} Printer", app_name)
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_needs_both_files() {
        let dir = std::env::temp_dir().join(format!("qrd-printer-{}", std::process::id()));
        let inf = dir.join(RD_DRIVER_INF_PATH);
        std::fs::create_dir_all(inf.parent().unwrap()).unwrap();
        assert!(!is_driver_bundled(&dir));
        std::fs::write(&inf, b"x").unwrap();
        assert!(!is_driver_bundled(&dir));
        std::fs::write(dir.join(PRINTER_ADAPTER_DLL), b"x").unwrap();
        assert!(is_driver_bundled(&dir));
        std::fs::remove_file(&inf).unwrap();
        assert!(!is_driver_bundled(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
