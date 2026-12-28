//! QRDeskServer: the ID server with the HTTP API and the web console.
//!
//! QRDeskServer 的入口：ID 服务器，内含 HTTP API 和网页管理台。

#![deny(unsafe_op_in_unsafe_fn)]

// https://tools.ietf.org/rfc/rfc5128.txt
// https://blog.csdn.net/bytxl/article/details/44344855

use flexi_logger::*;
use hbb_common::{bail, config::RENDEZVOUS_PORT, ResultType};
use qrdeskserver::{common::*, *};

const RMEM: usize = 0;

/// Before a setting is read: reading them counts a start that failed after a change of settings
/// (`svcconfig`), and a second server must not. After `--version` and `--help`.
///
/// 在读任何设置之前：读设置时会给“改设置后启动失败”计数（`svcconfig`），第二个服务端不能算进去。
/// `--version` 和 `--help` 在此之前就已处理。
fn before() {
    if !only_server_in(std::path::Path::new(".")) {
        // Not only the log, which is written later by a thread of its own.
        eprintln!(
            "Another QRDeskServer already runs in this directory ({LOCK_FILE} is locked). This one ends."
        );
        eprintln!("这个目录里已经有一个 QRDeskServer 在运行（{LOCK_FILE} 已锁定），本进程退出。");
        std::process::exit(1);
    }
    svcconfig::note_service_env();
}

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    let args = format!(
        "-c --config=[FILE] +takes_value 'Sets a custom config file'
        -b, --bind=[IP] 'Sets the IP address to bind to (default: all interfaces)'
        -p, --port=[NUMBER(default={RENDEZVOUS_PORT})] 'Sets the listening port'
        -s, --serial=[NUMBER(default=0)] '[DEPRECATED] Sets configure update serial number'
        -R, --rendezvous-servers=[HOSTS] '[DEPRECATED] Sets rendezvous servers, separated by comma'
        -u, --software-url=[URL] '[DEPRECATED] Sets download url of QRDesk software of newest version'
        -r, --relay-servers=[HOST] 'Sets the default relay servers, separated by comma'
        -M, --rmem=[NUMBER(default={RMEM})] 'Sets UDP recv buffer size, set system rmem_max first, \
            e.g., sudo sysctl -w net.core.rmem_max=52428800. \
            vi /etc/sysctl.conf, net.core.rmem_max=52428800, sudo sysctl -p'
        , --mask=[MASK] '[DEPRECATED] Determine if the connection comes from LAN, e.g. 192.168.0.0/16'
        -k, --key=[KEY] 'Only allow the client with the same key'
        --init 'Create the database if it does not exist (only needed when this data directory has been used before)'",
    );
    // b51 (doc 33 §9.4): service file > console settings > .env > default.
    let _ = ARG_HOOKS.set(ArgHooks {
        before,
        env_file: svcconfig::note_env_file,
        service: svcconfig::note_service,
        after: svcconfig::apply_at_startup,
    });
    init_args(&args, "QRDeskServer", "QRDesk ID/Rendezvous Server");
    let port = get_arg_or("port", RENDEZVOUS_PORT.to_string()).parse::<i32>()?;
    if port < 3 {
        bail!("Invalid port");
    }
    let bind_addr = parse_bind_address(&get_arg("bind"))?;
    let rmem = get_arg("rmem").parse::<usize>().unwrap_or(RMEM);
    let serial: i32 = get_arg("serial").parse().unwrap_or(0);
    RendezvousServer::start_with_bind(
        bind_addr,
        port,
        serial,
        &get_arg_or("key", "-".to_owned()),
        rmem,
    )?;
    Ok(())
}
