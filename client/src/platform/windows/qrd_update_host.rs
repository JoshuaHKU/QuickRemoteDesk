//! What the steps of `--update` do on Windows. Their order, the time limits and the way back are in
//! `qrd_update_job`.
//!
//! Windows 上 `--update` 各步的具体做法；次序、时限和退回在 `qrd_update_job`。

use super::{
    installer_handoff::run_cmds_within,
    installer_shell::{end_process_tree, get_system_executable},
    qrd_spooler, *,
};
use crate::qrd_update_job::{self as job, Backups, Commands, Host, Limits, Watch};

/// The batch that runs now.
static COMMANDS: Commands = Commands::new();

/// Everything the update has to know, asked before the first window is closed.
struct Plan {
    app_exe_name: String,
    src_exe: String,
    path: String,
    exe: String,
    main_window_pids: Vec<Pid>,
    tray_pids: Vec<Pid>,
    main_window_sessions: Vec<u32>,
    tray_sessions: Vec<u32>,
    is_service_running: bool,
    is_printer_installed: bool,
    copy_cmds: String,
    finish_cmds: String,
    /// The files to go back to: see `Backups`. None without the rights of SYSTEM.
    backup: Option<PathBuf>,
    /// Started here, in the place of that of an older build.
    own_watch: Option<Watch>,
    debug: bool,
}

/// Runs a program of the system without a window; its exit code, -1 when that failed.
fn system_command(name: &str, args: &[&str], limit: Duration) -> i32 {
    let r = get_system_executable(name).and_then(|exe| {
        job::run_within(
            std::process::Command::new(exe)
                .args(args)
                .creation_flags(CREATE_NO_WINDOW),
            limit,
        )
    });
    log::info!("update: {name} {args:?}: {r:?}");
    r.unwrap_or(-1)
}

/// Does something (`/End`, `/Run`, `/Delete`) with the tasks named `names`; one that is not there
/// does not matter.
fn watchdog_task(what: &str, names: &[String]) {
    for name in names {
        let mut args = vec![what, "/TN", name];
        if what == "/Delete" {
            args.push("/F");
        }
        system_command("schtasks.exe", &args, Limits::TASK);
    }
}

fn old_task() -> [String; 1] {
    [crate::qrd_update::old_watchdog_task_name(
        &crate::get_app_name(),
    )]
}

/// That of the build up to 82 which started this, and our own.
fn all_tasks() -> [String; 2] {
    let app = crate::get_app_name();
    [
        crate::qrd_update::old_watchdog_task_name(&app),
        crate::qrd_update::watchdog_task_name(&app),
    ]
}

/// Nothing was changed, and a build up to 82 started this. Its watchdog does not listen: it would
/// end every window in a few minutes to "restore" the files that are there. Its window says
/// "installing" until its `--server` starts anew.
///
/// 什么都没改动，而发起升级的是 b82 及以前的版本。它的看门狗听不到通知，几分钟后会关掉所有窗口
/// 去“恢复”本来就在的文件，所以由这里撤掉；它的界面会一直显示“安装中”，要重新拉起 `--server`
/// 才会恢复。
fn unchanged_by_old_build() {
    if let Some(w) = watch() {
        w.tell(job::Outcome::Unchanged);
    }
    watchdog_task("/End", &old_task());
    watchdog_task("/Delete", &old_task());
    let app = crate::get_app_name();
    let (_, _, _, exe) = get_install_info();
    // `--status` is there since b81; an older build would open a window instead.
    if crate::qrd_update::updating_from() < 81 {
        log::info!("update: the old build cannot tell whether somebody is connected; its window goes on saying \"installing\"");
        return;
    }
    let count = || {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["--status", "--json"])
            .creation_flags(CREATE_NO_WINDOW);
        let n = job::output_within(&mut cmd, Duration::from_secs(10))
            .ok()
            .and_then(|s| job::sessions_of(&s));
        log::info!("update: connected to this computer: {n:?}");
        n
    };
    // Whoever is connected must not be cut off. The service starts it again at once.
    if !job::wait_idle(count, Duration::from_secs(15), Duration::from_secs(300)) {
        log::warn!("update: somebody is connected; the server is not started anew");
        return;
    }
    let name = format!("{app}.exe");
    let pids = crate::platform::get_pids_of_process_with_args(&name, &["--server"]);
    // Not one that somebody has started from another place.
    let pids = job::running_from(pids, Path::new(&exe));
    log::info!("update: ending the server {pids:?}, for the service to start it anew");
    allow_err!(job::end_processes(&name, pids, false));
}

/// Puts a watchdog of this build in the place of the one of a build up to 82, which does not
/// listen, does not start on battery power and is forgotten after a power cut. The old one goes
/// only when the new one runs; both wait for minutes before they do anything.
///
/// 用本版本的看门狗替换 b82 及以前的（听不到通知、用电池时不启动、断电后不再运行）。确认新的已经
/// 在运行，才撤掉旧的；两个都在的那一刻，它们都还要等几分钟才会动手，不会相撞。
///
/// Without it there is no update: the old one would restore `prev`, which the next attempt of the
/// old build may have replaced by files of two builds.
fn take_over(backup: &Path, path: &str) -> ResultType<Watch> {
    match crate::qrd_update::start_own_watchdog(backup, Path::new(path)) {
        Ok(w) => {
            watchdog_task("/End", &old_task());
            watchdog_task("/Delete", &old_task());
            log::info!("update: watched by a watchdog of this build");
            Ok(w)
        }
        Err(e) => bail!("no watchdog of this build: {e}"),
    }
}

/// The state of the backups; only SYSTEM keeps any.
fn backups() -> Option<Backups> {
    let dir = is_root().then(crate::qrd_update::secure_update_dir)?;
    dir.ok().map(Backups::new)
}

/// Before anything is closed: whether the new files fit, and the backup where there is none yet.
fn check_room(src: &Path, install: &Path, app_exe_name: &str) -> ResultType<()> {
    let mut needs = vec![(install.to_owned(), job::size_of(src))];
    if let Some(b) = backups().filter(|b| b.may_copy(app_exe_name)) {
        needs.push((b.good(), job::size_of(install)));
    }
    if let Err(e) = job::check_room(&needs, free_space) {
        if let Some(w) = watch() {
            w.set_no_room(&e);
        }
        return Err(e.into());
    }
    Ok(())
}

/// `--check-installed`, run by the installer with its rights when the files are copied. Once they
/// are known to be all there, an earlier update that was not undone completely is over, and its
/// watchdog must not put older files in their place.
///
/// 完整安装包复制完文件后以管理员权限调用。核对无误后，之前没有退干净的那次升级就算结束，它的看门狗
/// 也不能再用旧文件覆盖。
pub fn check_installed() -> ResultType<()> {
    let src_exe = std::env::current_exe()?.to_string_lossy().to_string();
    let (_, path, _, _) = get_install_info();
    compare_installed(&src_exe, &path)?;
    let dir = crate::qrd_update::update_dir();
    if qrd_secure_dir::is_plain_dir(&dir) {
        let watch = Watch::new(dir.clone());
        if watch.is_on() {
            watch.tell(job::Outcome::Unchanged);
        }
        let kept = Backups::new(dir);
        allow_err!(kept.note_files(source_dir(&src_exe)?));
        kept.settled();
    }
    Ok(())
}

/// For the installer itself, which cannot hear what `--check-installed` found out: that runs in the
/// elevated commands. A file that somebody holds for a moment, a virus scanner say, is looked at
/// again.
///
/// 供安装程序自己使用：`--check-installed` 在提权的命令里运行，它的结论传不回来。文件可能一时被占用（例如杀毒软件
/// 正在扫描），所以多看几次。
pub(super) fn check_after_install(src_exe: &str, path: &str) -> ResultType<()> {
    let mut tries = 0;
    while let Err(e) = compare_installed(src_exe, path) {
        tries += 1;
        if tries >= 3 {
            return Err(e);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

pub(super) fn tell_incomplete(err: &hbb_common::anyhow::Error) {
    let text = crate::client::translate("qrd_install_incomplete".to_owned());
    let text = job::incomplete_text(&text, err);
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(&text), wide(&crate::get_app_name()));
    // SAFETY: both texts end with a zero and live until the call returns.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
        )
    };
}

fn compare_installed(src_exe: &str, path: &str) -> ResultType<usize> {
    let name = Path::new(src_exe)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let app = crate::get_app_name();
    let brokers = [
        win_topmost_window::INJECTED_PROCESS_EXE,
        win_topmost_window::LEGACY_INJECTED_PROCESS_EXE,
    ];
    job::check_copied(
        source_dir(src_exe)?,
        Path::new(path),
        &name,
        &format!("{app}.exe"),
        &job::made_here(&app, &brokers),
    )
}

/// The watchdog of this update, if the service started it (see [`Watch`]).
fn watch() -> Option<Watch> {
    if !is_root() {
        return None;
    }
    let w = Watch::new(crate::qrd_update::secure_update_dir().ok()?);
    w.is_on().then_some(w)
}

pub fn update_me(debug: bool) -> ResultType<()> {
    let app_exe = format!("{}.exe", crate::get_app_name());
    let watch = watch();
    let by_old_build =
        is_root() && job::started_by_old_build(crate::qrd_update::updating_from(), watch.is_some());
    // Builds up to 82 start another one when they are asked to; the watchdog is then not of this
    // update, but of the one at work, or of one that has died.
    //
    // b82 及以前可以重复发起。这时看门狗不是本次升级的，而是正在进行的那次、或已经死掉的那次的。
    let watch = if by_old_build { None } else { watch };
    let shared = is_root()
        .then(|| crate::qrd_update::secure_update_dir().ok())
        .flatten()
        .map(Watch::new);
    // Not the watchdog: it waits for this very update.
    if job::previous_running(&app_exe, None) {
        let from = crate::qrd_update::updating_from();
        if (by_old_build || from == 0) && shared.as_ref().is_some_and(|w| w.is_claimed(&app_exe)) {
            // That one sees to everything. Nothing is touched here.
            log::warn!("update: another updater of this build is at work, left alone");
            bail!(job::STILL_RUNNING);
        }
        if let Some(w) = &watch {
            w.tell(job::Outcome::Unchanged);
        }
        log::error!("update: {}", job::STILL_RUNNING);
        if by_old_build {
            unchanged_by_old_build();
        }
        bail!(job::STILL_RUNNING);
    }
    if let Some(w) = &shared {
        // Left by an updater that died: its time runs since then.
        let (_, install, _, _) = get_install_info();
        if by_old_build && !crate::qrd_update::drop_own_watchdog(w, Path::new(&install)) {
            log::warn!("update: an earlier update is being taken back, nothing is touched");
            bail!(job::STILL_RUNNING);
        }
        w.claim();
    }
    // Nobody has started a watchdog for this one.
    let alone = watch.is_none();
    let limits = Limits {
        // `debug` keeps the console open for five minutes.
        total: if debug {
            Limits::TOTAL * 3
        } else {
            Limits::TOTAL
        },
        ..Default::default()
    };
    job::run(
        watch,
        limits,
        move || {
            if by_old_build {
                unchanged_by_old_build();
            }
        },
        move || {
            let mut plan = plan(debug)?;
            // Last of all, when everything else is known.
            if alone {
                if let Some(b) = &plan.backup {
                    plan.own_watch = Some(take_over(b, &plan.path)?);
                }
            }
            Ok(plan)
        },
        || std::process::exit(1),
    )?;
    log::info!("Update completed.");
    Ok(())
}

fn sessions(pids: &[Pid]) -> Vec<u32> {
    pids.iter()
        .filter_map(|pid| get_session_id_of_process(pid.as_u32()))
        .collect()
}

fn source_dir(src_exe: &str) -> ResultType<&Path> {
    Path::new(src_exe)
        .parent()
        .ok_or_else(|| anyhow!("Can't get parent directory of {src_exe}"))
}

fn plan(debug: bool) -> ResultType<Plan> {
    let app_name = crate::get_app_name();
    let src_exe = std::env::current_exe()?.to_string_lossy().to_string();
    let (subkey, path, _, exe) = get_install_info();
    let is_installed = std::fs::metadata(&exe).is_ok();
    if !is_installed {
        bail!("{} is not installed.", &app_name);
    }
    let app_exe_name = format!("{}.exe", &app_name);
    check_room(source_dir(&src_exe)?, Path::new(&path), &app_exe_name)?;
    // NOTE: The pids below are matched by command line, which can silently come
    // back empty even while the processes are running:
    // - a 32-bit build cannot read the command line of a 64-bit process, so it
    //   shells out to `wmic` instead (#11638), and `wmic` is no longer installed
    //   by default since Windows 11 24H2;
    // - a non-elevated process cannot read the command line of an elevated one.
    // The `taskkill` in the commands below matches by image name and is not
    // affected, but `*_sessions` are then empty, so `reopen` silently
    // restores nothing and the update leaves the user without a tray
    // icon and main window until the app is launched again. Reading the command
    // line through `NtQueryInformationProcess` instead would fix the queries for
    // every caller.
    let main_window_pids =
        crate::platform::get_pids_of_process_with_args::<_, &str>(&app_exe_name, &[]);
    let main_window_sessions = sessions(&main_window_pids);
    let tray_pids = crate::platform::get_pids_of_process_with_args(&app_exe_name, &["--tray"]);
    let tray_sessions = sessions(&tray_pids);
    let is_service_running = is_self_service_running();

    let mut version_major = "0";
    let mut version_minor = "0";
    let mut version_build = "0";
    let versions: Vec<&str> = crate::VERSION.split(".").collect();
    if versions.len() > 0 {
        version_major = versions[0];
    }
    if versions.len() > 1 {
        version_minor = versions[1];
    }
    if versions.len() > 2 {
        version_build = versions[2];
    }
    let version = crate::VERSION.replace("-", ".");
    let size = get_directory_size_kb(&path);
    let build_date = crate::BUILD_DATE;
    // Use the icon in the previous installation directory if possible.
    let display_icon = get_custom_icon("", &exe).unwrap_or(exe.to_string());

    let is_msi = is_msi_installed().ok();

    fn get_reg_cmd(
        subkey: &str,
        is_msi: Option<bool>,
        display_icon: &str,
        version: &str,
        build_date: &str,
        version_major: &str,
        version_minor: &str,
        version_build: &str,
        size: u64,
    ) -> String {
        let reg_display_icon = if is_msi.unwrap_or(false) {
            "".to_string()
        } else {
            format!(
                "reg add {} /f /v DisplayIcon /t REG_SZ /d \"{}\"",
                subkey, display_icon
            )
        };
        format!(
            "
{reg_display_icon}
reg add {subkey} /f /v DisplayVersion /t REG_SZ /d \"{version}\"
reg add {subkey} /f /v Version /t REG_SZ /d \"{version}\"
reg add {subkey} /f /v BuildDate /t REG_SZ /d \"{build_date}\"
reg add {subkey} /f /v VersionMajor /t REG_DWORD /d {version_major}
reg add {subkey} /f /v VersionMinor /t REG_DWORD /d {version_minor}
reg add {subkey} /f /v VersionBuild /t REG_DWORD /d {version_build}
reg add {subkey} /f /v EstimatedSize /t REG_DWORD /d {size}
        "
        )
    }

    let reg_cmd = {
        let reg_cmd_main = get_reg_cmd(
            &subkey,
            is_msi,
            &display_icon,
            &version,
            &build_date,
            &version_major,
            &version_minor,
            &version_build,
            size,
        );
        let reg_cmd_msi = if let Some(reg_msi_key) = get_reg_msi_key(&subkey, is_msi) {
            get_reg_cmd(
                &reg_msi_key,
                is_msi,
                &display_icon,
                &version,
                &build_date,
                &version_major,
                &version_minor,
                &version_build,
                size,
            )
        } else {
            "".to_owned()
        };
        format!("{}{}", reg_cmd_main, reg_cmd_msi)
    };

    // Unknown counts as "no": the update goes on without the printer.
    let is_printer_installed = qrd_spooler::is_installed(job::ASK_LIMIT);

    // We do not try to remove all files in the old version.
    // Because I don't know whether additional files will be installed here after installation, such as drivers.
    // Just copy files to the installation directory works fine.
    //if exist \"{path}\" rd /s /q \"{path}\"
    // md \"{path}\"
    //
    // We need `taskkill` because:
    // 1. There may be some other processes like `rustdesk --connect` are running.
    // 2. Sometimes, the main window and the tray icon are showing
    // while I cannot find them by `tasklist` or the methods above.
    // There's should be 4 processes running: service, server, tray and main window.
    // But only 2 processes are shown in the tasklist.
    let copy_cmds = format!(
        "
chcp 65001
sc stop {app_name}
echo 1> \"{path}\\{upgrading}\"
taskkill /F /IM {app_name}.exe /FI \"PID ne {pid}\"
{protect_dir}
{copy_exe}
{rename_exe}
{sleep}
    ",
        upgrading = crate::qrd_update::UPGRADING_FILE,
        pid = get_current_pid(),
        protect_dir = qrd_protect_install_dir_cmd(&path),
        copy_exe = copy_exe_cmd(&src_exe, &exe, &path)?,
        rename_exe = rename_exe_cmd(&src_exe, &path)?,
        sleep = if debug { "timeout 300" } else { "" },
    );
    // Only once the files are known to be there: the version shown, and the service.
    let finish_cmds = format!(
        "
chcp 65001
{reg_cmd}
del /f /q \"{path}\\{upgrading}\"
{remove_meta_toml}
{restore_service_cmd}
    ",
        upgrading = crate::qrd_update::UPGRADING_FILE,
        remove_meta_toml = remove_meta_toml_cmd(is_msi.unwrap_or(true), &path),
        restore_service_cmd = if is_service_running {
            format!("sc start {app_name}")
        } else {
            "".to_owned()
        },
    );
    let backup = if is_root() {
        let b = crate::qrd_update::choose_backup(Path::new(&path))?;
        log::info!("update: backup to go back to: {}", b.display());
        if let Some(kept) = backups() {
            kept.note_files(source_dir(&src_exe)?)?;
        }
        Some(b)
    } else {
        None
    };
    Ok(Plan {
        app_exe_name,
        src_exe,
        path,
        exe,
        main_window_pids,
        tray_pids,
        main_window_sessions,
        tray_sessions,
        is_service_running,
        is_printer_installed,
        copy_cmds,
        finish_cmds,
        backup,
        own_watch: None,
        debug,
    })
}

impl Host for Plan {
    fn close_windows(&self) -> ResultType<()> {
        job::end_processes(&self.app_exe_name, self.main_window_pids.clone(), false)?;
        job::end_processes(&self.app_exe_name, self.tray_pids.clone(), false)
    }

    fn copy(&self) -> ResultType<()> {
        if let Some(b) = backups() {
            b.begin()?;
        }
        let limit = (!self.debug).then_some(Limits::COPY);
        run_cmds_within(
            self.copy_cmds.clone(),
            self.debug,
            "update",
            limit,
            &COMMANDS,
        )
    }

    fn check(&self) -> ResultType<()> {
        let n = compare_installed(&self.src_exe, &self.path)?;
        log::info!("update: {n} files are in place");
        // Before the mark in the installation goes (`finish`).
        if let Some(kept) = backups() {
            kept.flush_installed(Path::new(&self.path));
        }
        Ok(())
    }

    fn finish(&self) -> ResultType<()> {
        let limit = Some(Limits::FINISH);
        run_cmds_within(
            self.finish_cmds.clone(),
            self.debug,
            "update",
            limit,
            &COMMANDS,
        )
    }

    fn extras(&self) {
        // Do nothing if the printer is not installed or that could not be found out.
        if !self.is_printer_installed {
            return;
        }
        if let Err(e) = qrd_spooler::update() {
            log::error!("update: {e}");
        }
    }

    fn watch(&self) -> Option<Watch> {
        self.own_watch.clone()
    }

    fn stop_commands(&self) {
        COMMANDS.stop(end_process_tree);
    }

    fn put_back(&self) -> bool {
        let kept = backups();
        let Some(prev) = &self.backup else {
            log::error!("update: no backup to restore from");
            return false;
        };
        let app = crate::get_app_name();
        // First of all: the watchdog of an older build restores, too, after its time, and ends
        // this process then.
        let tasks = all_tasks();
        watchdog_task("/End", &tasks);
        system_command("sc.exe", &["stop", &app], Limits::SHORT);
        std::thread::sleep(Limits::ENDING);
        let not_me = format!("PID ne {}", get_current_pid());
        let kill = ["/F", "/IM", &self.app_exe_name, "/FI", &not_me];
        system_command("taskkill.exe", &kill, Limits::SHORT);
        let install = Path::new(&self.path);
        let limits = (Limits::PUT_BACK_FILES, Limits::PAUSE);
        let whole = kept.as_ref().is_some_and(|b| {
            b.put_back(prev, install, &self.app_exe_name, limits, job::replace_file)
        });
        if !whole {
            // It gets another try from the watchdog, which begins anew.
            log::error!("update: the previous files could not be put back");
            if let Some(b) = &kept {
                b.failed();
            }
            watchdog_task("/Run", &tasks);
            return false;
        }
        watchdog_task("/Delete", &tasks);
        if let Some(b) = &kept {
            b.settled();
        }
        self.start_service();
        true
    }

    fn start_service(&self) {
        let marker = Path::new(&self.path).join(crate::qrd_update::UPGRADING_FILE);
        allow_err!(std::fs::remove_file(marker));
        if !self.is_service_running {
            return;
        }
        log::info!("update: starting the service again");
        let args = ["start", &crate::get_app_name()];
        system_command("sc.exe", &args, Limits::SHORT);
    }

    fn reopen(&self) {
        let (exe, tray_sessions, main_window_sessions) =
            (&self.exe, &self.tray_sessions, &self.main_window_sessions);
        std::thread::sleep(Duration::from_millis(2000));
        let is_root = is_root();
        if tray_sessions.is_empty() {
            log::info!("No tray process found.");
        } else {
            log::info!(
                "Try to restore the tray process..., sessions: {:?}",
                tray_sessions
            );
            // When not running as root, only spawn once since run_exe_direct
            // doesn't target specific sessions.
            let mut spawned_non_root_tray = false;
            for s in tray_sessions.iter().copied() {
                if s != 0 {
                    // We need to check if is_root here because if `update_me()` is called from
                    // the main window running with administrator permission,
                    // `run_exe_in_session()` will fail with error 1314 ("A required privilege is
                    // not held by the client").
                    //
                    // This issue primarily affects the MSI-installed version running in Administrator
                    // session during testing, but we check permissions here to be safe.
                    if is_root {
                        allow_err!(run_exe_in_session(exe, vec!["--tray"], s, true));
                    } else if !spawned_non_root_tray {
                        // Only spawn once for non-root since run_exe_direct doesn't take session parameter
                        allow_err!(run_exe_direct(exe, vec!["--tray"], false));
                        spawned_non_root_tray = true;
                    }
                }
            }
        }
        if main_window_sessions.is_empty() {
            log::info!("No main window process found.");
        } else {
            log::info!("Try to restore the main window process...");
            std::thread::sleep(std::time::Duration::from_millis(2000));
            // When not running as root, only spawn once since run_exe_direct
            // doesn't target specific sessions.
            let mut spawned_non_root_main = false;
            for s in main_window_sessions.iter().copied() {
                if s != 0 {
                    if is_root {
                        allow_err!(run_exe_in_session(exe, vec![], s, true));
                    } else if !spawned_non_root_main {
                        // Only spawn once for non-root since run_exe_direct doesn't take session parameter
                        allow_err!(run_exe_direct(exe, vec![], false));
                        spawned_non_root_main = true;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}
