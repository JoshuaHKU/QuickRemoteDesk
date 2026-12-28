//! Every call that waits for the print service (Spooler), each with a time limit. The service may
//! hang; a thread that waits for it then never comes back. "No answer" counts as "no printer".
//!
//! 所有要等打印服务（Spooler）的调用都从这里走，都有时限。打印服务可能卡死，等它的线程就不会再返
//! 回；没有回应按“没有打印机”处理。

use crate::qrd_update_job::{printer_step, Asker, ASK_LIMIT, PRINTER_LIMIT};
use hbb_common::{bail, log, ResultType};
use std::time::Duration;

static SPOOLER: Asker = Asker::new();

/// Whether our printer is installed; false when that cannot be found out.
pub fn is_installed(limit: Duration) -> bool {
    let app = crate::get_app_name();
    match SPOOLER.ask(limit, "is the printer installed", move || {
        remote_printer::is_rd_printer_installed(&app)
    }) {
        Some(Ok(v)) => v,
        Some(Err(e)) => {
            log::error!("Failed to ask for the printer: {e}");
            false
        }
        None => false,
    }
}

/// Names of the printers here; `None` when the print service does not answer.
pub fn printer_names(limit: Duration) -> Option<ResultType<Vec<String>>> {
    SPOOLER.ask(limit, "printer names", super::get_printer_names)
}

/// Installs or removes our printer.
pub fn set_up(install: bool) -> ResultType<()> {
    if install {
        step(
            "installing the printer",
            remote_printer::install_update_printer,
        )
    } else {
        step("removing the printer", |app| {
            remote_printer::uninstall_printer(app);
            Ok(())
        })
    }
}

/// Brings the driver of the printer that is installed up to date. The printer is never removed
/// for that: when the print service stops answering half way, the old one is still there.
///
/// 更新已安装打印机的驱动。不先删除打印机：中途打印服务没有回应时，原有的打印机还在。
pub fn update() -> ResultType<()> {
    step(
        "updating the printer",
        remote_printer::update_printer_driver,
    )
}

fn step(what: &str, job: impl FnOnce(&str) -> ResultType<()> + Send + 'static) -> ResultType<()> {
    let app = crate::get_app_name();
    let probe = app.clone();
    printer_step(
        &SPOOLER,
        what,
        (ASK_LIMIT, PRINTER_LIMIT),
        move || {
            remote_printer::is_rd_printer_installed(&probe).ok();
        },
        move || job(&app),
    )
}

/// Starts the printer service of `--server`.
#[cfg(feature = "flutter")]
pub fn init_service() -> ResultType<()> {
    let app = crate::get_app_name();
    match SPOOLER.ask(ASK_LIMIT, "printer service", move || {
        crate::server::printer_service::init(&app)
    }) {
        Some(r) => r,
        None => bail!("no answer"),
    }
}
