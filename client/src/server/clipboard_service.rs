use super::*;
#[cfg(not(target_os = "android"))]
use crate::clipboard::clipboard_listener;
#[cfg(not(target_os = "android"))]
pub use crate::clipboard::{ClipboardContext, ClipboardSide};
pub use crate::clipboard::{CLIPBOARD_INTERVAL as INTERVAL, CLIPBOARD_NAME as NAME};
#[cfg(windows)]
use crate::ipc::{self, ClipboardFile, ClipboardNonFile, Data};
#[cfg(target_os = "linux")]
use crate::qrd_clip_read::next_of;
#[cfg(not(target_os = "android"))]
use crate::qrd_clip_read::{describe, part_of, Retry, Watched};
#[cfg(feature = "unix-file-copy-paste")]
pub use crate::{
    clipboard::{check_clipboard_files, FILE_CLIPBOARD_NAME as FILE_NAME},
    clipboard_file::unix_file_clip,
};
#[cfg(all(feature = "unix-file-copy-paste", target_os = "linux"))]
use clipboard::platform::unix::fuse::{init_fuse_context, uninit_fuse_context};
#[cfg(not(target_os = "android"))]
use clipboard_master::CallbackResult;
#[cfg(target_os = "android")]
use hbb_common::config::{keys, option2bool};
#[cfg(target_os = "android")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_os = "android"))]
use std::{collections::HashSet, time::Instant};
use std::{
    io,
    sync::mpsc::{channel, RecvTimeoutError},
    time::Duration,
};
#[cfg(windows)]
use tokio::runtime::Runtime;

#[cfg(target_os = "android")]
static CLIPBOARD_SERVICE_OK: AtomicBool = AtomicBool::new(false);

#[cfg(not(target_os = "android"))]
struct Handler {
    ctx: Option<ClipboardContext>,
    #[cfg(target_os = "windows")]
    stream: Option<ipc::ConnectionTmpl<parity_tokio_ipc::ConnectionClient>>,
    #[cfg(target_os = "windows")]
    rt: Option<Runtime>,
}

#[cfg(target_os = "android")]
pub fn is_clipboard_service_ok() -> bool {
    CLIPBOARD_SERVICE_OK.load(Ordering::SeqCst)
}

pub fn new(name: String) -> GenericService {
    let svc = EmptyExtraFieldService::new(name, false);
    #[cfg(target_os = "android")]
    GenericService::run(&svc.clone(), run);
    #[cfg(not(target_os = "android"))]
    {
        let mut session = Session::default();
        GenericService::run(&svc.clone(), move |sp| {
            session.go_on_for(sp.subscriptions());
            let res = run(sp, &mut session);
            if res.is_ok() {
                session = Default::default();
            }
            res
        });
    }
    svc.sp
}

/// The id of a connection, and a number that changes when it leaves and comes back: its clipboard
/// was switched off in between, and what was copied then is not for it.
///
/// 连接的编号，以及离开再回来就会变的一个数：其间它的剪贴板是关着的，那时复制的内容与它无关。
#[cfg(not(target_os = "android"))]
type Subscription = (i32, u64);

/// The connections that the clipboard is watched for, also while the listener does not run and
/// is started again.
#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct Session {
    watched: Watched,
    /// Who was there when the listener reported the change, or when it stopped, and may get what
    /// was copied then. Somebody who has come later may not: that was copied before his session.
    ///
    /// 监听报告变化时，或者停下时在场的连接，那时复制的内容可以发给它们。后来的人不行：那是他的会话开始以前复制的。
    there: HashSet<Subscription>,
}

#[cfg(not(target_os = "android"))]
impl Session {
    /// The next try to run, for the connections `now`: those gone are dropped from `there`, and an
    /// empty `there` resets the whole session, so nothing waits for a connection that is over.
    ///
    /// 下一次运行只为 `now` 里仍在的连接继续：已断开的从 `there` 移除；`there` 变空则整个会话复位
    /// （含 `Watched` 的待发与 CatchUp 状态），不为已结束的连接保留任何状态。
    fn go_on_for(&mut self, now: HashSet<Subscription>) {
        self.there.retain(|s| now.contains(s));
        if self.there.is_empty() {
            *self = Default::default();
        }
    }

    /// The listener reported a change, with the connections `now`.
    fn changed(&mut self, now: HashSet<Subscription>) {
        self.watched.changed();
        self.there = now;
    }

    /// The listener stopped, with the connections `now`.
    fn stopped(&mut self, now: HashSet<Subscription>) {
        // What was missed before is still missed by the same ones only.
        if !self.watched.is_catching_up() {
            self.there = now;
        }
    }
}

#[cfg(not(target_os = "android"))]
fn run(sp: EmptyExtraFieldService, session: &mut Session) -> ResultType<()> {
    #[cfg(all(feature = "unix-file-copy-paste", target_os = "linux"))]
    let _fuse_call_on_ret = {
        if sp.name() == FILE_NAME {
            Some(init_fuse_context(false).map(|_| crate::SimpleCallOnReturn {
                b: true,
                f: Box::new(|| {
                    uninit_fuse_context(false);
                }),
            }))
        } else {
            None
        }
    };

    let (tx_cb_result, rx_cb_result) = channel();
    let ctx = Some(ClipboardContext::new().map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
    let service = sp.clone();
    clipboard_listener::subscribe(sp.name(), move |result| {
        let there = service.subscriptions();
        tx_cb_result.send((result, Some(there))).ok();
    })?;
    let mut handler = Handler {
        ctx,
        #[cfg(target_os = "windows")]
        stream: None,
        #[cfg(target_os = "windows")]
        rt: None,
    };

    let mut retry = Retry::default();
    #[cfg(target_os = "linux")]
    if sp.name() == NAME {
        session.watched.started();
        handler.send_clipboard(&sp, &mut retry, session);
    }
    #[allow(unused_mut)]
    let mut put_back = None;
    while sp.ok() {
        let result = match put_back.take() {
            Some(result) => Ok(result),
            None => rx_cb_result
                .recv_timeout(retry.wait(Instant::now(), Duration::from_millis(INTERVAL))),
        };
        match result {
            #[allow(unused_mut)]
            Ok((CallbackResult::Next, mut there)) => {
                #[cfg(feature = "unix-file-copy-paste")]
                if sp.name() == FILE_NAME {
                    handler.check_clipboard_file();
                    continue;
                }
                // Changes that piled up during the last read: one read is enough for all.
                #[cfg(target_os = "linux")]
                {
                    put_back = next_of(&rx_cb_result, &mut there);
                }
                retry.reset();
                session.changed(there.take().unwrap_or_else(|| sp.subscriptions()));
                handler.send_clipboard(&sp, &mut retry, session);
            }
            Ok((CallbackResult::Stop, _)) => {
                log::debug!("Clipboard listener stopped");
                break;
            }
            Ok((CallbackResult::StopWithError(err), there)) => {
                session.stopped(there.unwrap_or_else(|| sp.subscriptions()));
                bail!("Clipboard listener stopped with error: {}", err);
            }
            Err(RecvTimeoutError::Timeout) => {
                if retry.is_due(Instant::now()) {
                    handler.send_clipboard(&sp, &mut retry, session);
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                log::error!("Clipboard listener disconnected");
                break;
            }
        }
    }

    clipboard_listener::unsubscribe(&sp.name());

    Ok(())
}

#[cfg(target_os = "linux")]
const WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES: usize =
    super::input_service::WAYLAND_CLIPBOARD_INPUT_MAX_TEXT_CHARS * 4;

#[cfg(target_os = "linux")]
fn decode_utf8_prefix(bytes: &[u8]) -> Option<String> {
    let end = bytes.len().min(WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES);
    let slice = &bytes[..end];
    match std::str::from_utf8(slice) {
        Ok(text) => Some(text.to_owned()),
        Err(e) => {
            if e.error_len().is_some() {
                return None;
            }
            let valid_up_to = e.valid_up_to();
            std::str::from_utf8(&slice[..valid_up_to])
                .ok()
                .map(ToOwned::to_owned)
        }
    }
}

#[cfg(target_os = "linux")]
fn decode_text_clipboard(clipboard: &Clipboard) -> Option<String> {
    if clipboard.format.enum_value() != Ok(ClipboardFormat::Text) {
        return None;
    }
    if clipboard.compress {
        let bytes = hbb_common::compress::decompress(&clipboard.content);
        return decode_utf8_prefix(&bytes);
    }
    decode_utf8_prefix(&clipboard.content)
}

#[cfg(target_os = "linux")]
fn should_skip_wayland_clipboard_sync(msg: &Message) -> bool {
    if crate::platform::linux::is_x11() {
        return false;
    }
    let is_recent_wayland_input = |clipboard: &Clipboard| -> bool {
        let Some(text) = decode_text_clipboard(clipboard) else {
            return false;
        };
        super::input_service::is_recent_wayland_clipboard_input(&text)
    };

    match &msg.union {
        Some(message::Union::Clipboard(clipboard)) => is_recent_wayland_input(clipboard),
        Some(message::Union::MultiClipboards(multi_clipboards)) => multi_clipboards
            .clipboards
            .iter()
            .any(is_recent_wayland_input),
        _ => false,
    }
}

#[cfg(not(target_os = "android"))]
impl Handler {
    #[cfg(feature = "unix-file-copy-paste")]
    fn check_clipboard_file(&mut self) {
        if let Some(urls) = check_clipboard_files(&mut self.ctx, ClipboardSide::Host, false) {
            if !urls.is_empty() {
                #[cfg(target_os = "macos")]
                if crate::clipboard::is_file_url_set_by_rustdesk(&urls) {
                    return;
                }
                crate::clipboard::WRITE_GATE.copied_here();
                match clipboard::platform::unix::serv_files::sync_files(&urls) {
                    Ok(()) => {
                        // Use `send_data()` here to reuse `handle_file_clip()` in `connection.rs`.
                        hbb_common::allow_err!(clipboard::send_data(
                            0,
                            unix_file_clip::get_format_list()
                        ));
                    }
                    Err(e) => {
                        log::error!("Failed to sync clipboard files: {}", e);
                    }
                }
            }
        }
    }

    /// Reads the clipboard and sends it. On Linux a failed read is tried again, and every step
    /// that a copied text can get lost at leaves a line in the log.
    ///
    /// 读取剪贴板并发给 `session.there` 里的连接。Linux 读取失败时按 `Retry` 的间隔重试，等待中的
    /// 提前返回不调 `done()`（保留待读状态）；重试耗尽时先取 `is_change` 再调 `failed()`（顺序不能反：
    /// `failed()` 把 `look` 重置为 `Change`，之后 `is_change` 恒为真），只有确属新变化才把 `PartlyRead`
    /// 里的部分内容发出去；空内容、非本机复制或经键盘注入的内容不发。每个可能丢失已复制文本的步骤都留一行日志。
    fn send_clipboard(
        &mut self,
        sp: &EmptyExtraFieldService,
        retry: &mut Retry,
        session: &mut Session,
    ) {
        let msg = match self.get_clipboard_msg(retry.until(Instant::now())) {
            Ok(msg) => {
                retry.reset();
                if !session.watched.may_send(msg.as_ref()) {
                    if session.watched.is_catching_up() {
                        log::info!("Clipboard not sent: not known to be all new since the listener stopped");
                    }
                    session.watched.done();
                    return;
                }
                msg
            }
            Err(e) => {
                log::error!("Failed to get clipboard content. {}", e);
                if !cfg!(target_os = "linux") {
                    return;
                }
                if let Some(pause) = retry.failed(Instant::now()) {
                    log::info!("Reading the clipboard again in {pause:?}");
                    return;
                }
                log::error!("Clipboard not sent, or only a part: it could not be read");
                // Before `failed()`: that sets `look` back to `Change`, and it would always be true.
                // 必须在 `failed()` 之前取：它把 `look` 重置为 `Change`，之后取到的恒为真。
                let is_change = session.watched.is_change();
                session.watched.failed();
                part_of(e).filter(|_| is_change)
            }
        };
        session.watched.done();
        let msg = msg.filter(|msg| !Self::is_typed_for_peer(msg));
        let Some(msg) = msg else {
            if cfg!(target_os = "linux") {
                log::info!("Clipboard not sent: empty, or not copied here");
            }
            return;
        };
        crate::clipboard::WRITE_GATE.copied_here();
        let what = describe(&msg);
        let n = sp.send_to_those(msg, &session.there);
        if cfg!(target_os = "linux") {
            log::info!("Clipboard sent to {n} connection(s): {what}");
        }
    }

    /// The keyboard of a peer is typed through the clipboard on Wayland.
    fn is_typed_for_peer(_msg: &Message) -> bool {
        #[cfg(target_os = "linux")]
        if should_skip_wayland_clipboard_sync(_msg) {
            log::info!("Skip clipboard sync for recent Wayland keyboard injection");
            return true;
        }
        false
    }

    /// `until`: when reading has to end, on Linux.
    fn get_clipboard_msg(&mut self, until: Instant) -> ResultType<Option<Message>> {
        #[cfg(target_os = "windows")]
        if crate::common::is_server() && crate::platform::is_root() {
            match self.read_clipboard_from_cm_ipc() {
                Err(e) => {
                    log::error!("Failed to read clipboard from cm: {}", e);
                }
                Ok(data) => {
                    // Skip sending empty clipboard data.
                    // Maybe there's something wrong reading the clipboard data in cm, but no error msg is returned.
                    // The clipboard data should not be empty, the last line will try again to get the clipboard data.
                    if !data.is_empty() {
                        let mut msg = Message::new();
                        let multi_clipboards = MultiClipboards {
                            clipboards: data
                                .into_iter()
                                .map(|c| Clipboard {
                                    compress: c.compress,
                                    content: c.content,
                                    width: c.width,
                                    height: c.height,
                                    format: ClipboardFormat::from_i32(c.format)
                                        .unwrap_or(ClipboardFormat::Text)
                                        .into(),
                                    special_name: c.special_name,
                                    ..Default::default()
                                })
                                .collect(),
                            ..Default::default()
                        };
                        msg.set_multi_clipboards(multi_clipboards);
                        return Ok(Some(msg));
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        return crate::clipboard::peek_clipboard(&mut self.ctx, ClipboardSide::Host, false, until);
        #[cfg(not(target_os = "linux"))]
        crate::clipboard::check_clipboard(&mut self.ctx, ClipboardSide::Host, false, until)
    }

    // Read clipboard data from cm using ipc.
    //
    // We cannot use `#[tokio::main(flavor = "current_thread")]` here,
    // because the auto-managed tokio runtime (async context) will be dropped after the call.
    // The next call will create a new runtime, which will cause the previous stream to be unusable.
    // So we need to manage the tokio runtime manually.
    #[cfg(windows)]
    fn read_clipboard_from_cm_ipc(&mut self) -> ResultType<Vec<ClipboardNonFile>> {
        if self.rt.is_none() {
            self.rt = Some(Runtime::new()?);
        }
        let Some(rt) = &self.rt else {
            // unreachable!
            bail!("failed to get tokio runtime");
        };
        let mut is_sent = false;
        if let Some(stream) = &mut self.stream {
            // If previous stream is still alive, reuse it.
            // If the previous stream is dead, `is_sent` will trigger reconnect.
            is_sent = match rt.block_on(stream.send(&Data::ClipboardNonFile(None))) {
                Ok(_) => true,
                Err(e) => {
                    log::debug!("Failed to send to cm: {}", e);
                    false
                }
            };
        }
        if !is_sent {
            let mut stream = rt.block_on(crate::ipc::connect(100, "_cm"))?;
            rt.block_on(stream.send(&Data::ClipboardNonFile(None)))?;
            self.stream = Some(stream);
        }

        if let Some(stream) = &mut self.stream {
            loop {
                match rt.block_on(stream.next_timeout(800))? {
                    Some(Data::ClipboardNonFile(Some((err, mut contents)))) => {
                        if !err.is_empty() {
                            bail!("{}", err);
                        } else {
                            if contents.iter().any(|c| c.next_raw) {
                                // Wrap the future with a `Timeout` in an async block to avoid panic.
                                // We cannot use `rt.block_on(timeout(1000, stream.next_raw()))` here, because it causes panic:
                                // thread '<unnamed>' panicked at D:\Projects\rust\rustdesk\libs\hbb_common\src\lib.rs:98:5:
                                // there is no reactor running, must be called from the context of a Tokio 1.x runtime
                                // note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
                                match rt.block_on(async { timeout(1000, stream.next_raw()).await })
                                {
                                    Ok(Ok(mut data)) => {
                                        for c in &mut contents {
                                            if c.next_raw {
                                                // No need to check the length because sum(content_len) == data.len().
                                                c.content = data.split_to(c.content_len).into();
                                            }
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        // reset by peer
                                        self.stream = None;
                                        bail!("failed to get raw clipboard data: {}", e);
                                    }
                                    Err(e) => {
                                        // Reconnect to avoid the next raw data remaining in the buffer.
                                        self.stream = None;
                                        log::debug!("Failed to get raw clipboard data: {}", e);
                                    }
                                }
                            }
                            return Ok(contents);
                        }
                    }
                    Some(Data::ClipboardFile(ClipboardFile::MonitorReady)) => {
                        // ClipboardFile::MonitorReady is the first message sent by cm.
                    }
                    _ => {
                        bail!("failed to get clipboard data from cm");
                    }
                }
            }
        }
        // unreachable!
        bail!("failed to get clipboard data from cm");
    }
}

#[cfg(target_os = "android")]
fn run(sp: EmptyExtraFieldService) -> ResultType<()> {
    CLIPBOARD_SERVICE_OK.store(sp.ok(), Ordering::SeqCst);
    while sp.ok() {
        if let Some(msg) = crate::clipboard::get_clipboards_msg(false) {
            sp.send(msg);
        }
        std::thread::sleep(Duration::from_millis(INTERVAL));
    }
    CLIPBOARD_SERVICE_OK.store(false, Ordering::SeqCst);
    Ok(())
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::{decode_utf8_prefix, WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES};

    #[test]
    fn decode_utf8_prefix_returns_text_for_valid_utf8() {
        let text = "hello-مرحبا";
        assert_eq!(decode_utf8_prefix(text.as_bytes()), Some(text.to_owned()));
    }

    #[test]
    fn decode_utf8_prefix_returns_none_for_invalid_utf8_sequence() {
        let bytes = b"ab\xffcd";
        assert_eq!(decode_utf8_prefix(bytes), None);
    }

    #[test]
    fn decode_utf8_prefix_trims_incomplete_utf8_suffix() {
        let bytes = vec![b'a', 0xE4, 0xB8];
        assert_eq!(decode_utf8_prefix(&bytes), Some("a".to_owned()));
    }

    #[test]
    fn decode_utf8_prefix_applies_max_bytes_limit() {
        let bytes = vec![b'a'; WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES + 8];
        let result = decode_utf8_prefix(&bytes).expect("expected decoded prefix");
        assert_eq!(result.len(), WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES);
    }

    #[test]
    fn decode_utf8_prefix_keeps_utf8_boundary_when_limited() {
        let mut bytes = vec![b'a'; WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES - 1];
        bytes.extend_from_slice("ا".as_bytes());
        let result = decode_utf8_prefix(&bytes).expect("expected decoded prefix");
        assert_eq!(
            result.len(),
            WAYLAND_CLIPBOARD_SKIP_CHECK_MAX_UTF8_BYTES - 1
        );
        assert!(result.chars().all(|c| c == 'a'));
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod qrd_tests {
    use super::*;

    #[test]
    fn qrd_only_who_was_there_gets_what_was_missed() {
        let ids = |ids: &[i32]| ids.iter().map(|id| (*id, 7)).collect::<HashSet<_>>();
        let mut s = Session::default();
        s.watched.started();
        s.watched.changed();
        s.stopped(ids(&[1, 2]));
        // 2 left, 3 came; and it stops again before anything was read.
        s.go_on_for(ids(&[1, 3]));
        s.watched.started();
        s.stopped(ids(&[1, 3]));
        s.go_on_for(ids(&[1, 3]));
        assert_eq!(s.there, ids(&[1]));
        // Nobody of them is left: this is another session.
        s.go_on_for(ids(&[3]));
        s.watched.started();
        assert!(!s.watched.is_catching_up());
    }
}

/// With an X server of their own, see `qrd_x11_clipboard`.
#[cfg(all(test, target_os = "linux"))]
mod qrd_x11_tests {
    use super::*;
    use crate::qrd_x11_clipboard::qrd_tests::{
        alone, copy_elsewhere, hide_display, own_elsewhere, until, use_own_display, Answers,
        XServer,
    };
    use hbb_common::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

    type Got = UnboundedReceiver<(hbb_common::tokio::time::Instant, Arc<Message>)>;

    fn connect(sp: &GenericService, id: i32) -> Got {
        let (tx, rx) = unbounded_channel();
        sp.on_subscribe(ConnInner::new(id, Some(tx), None));
        rx
    }

    fn texts(rx: &mut Got) -> Vec<String> {
        let mut all = vec![];
        while let Ok((_, msg)) = rx.try_recv() {
            let Some(message::Union::MultiClipboards(m)) = &msg.union else {
                continue;
            };
            let text = m.clipboards.iter().find(|c| {
                c.format.enum_value() == Ok(hbb_common::message_proto::ClipboardFormat::Text)
            });
            let text = text.unwrap();
            assert!(!text.compress);
            all.push(String::from_utf8(text.content.to_vec()).unwrap());
        }
        all
    }

    /// Longer than the service needs to start again.
    fn wait() {
        std::thread::sleep(Duration::from_secs(5));
    }

    /// Review M4: the service could not start when the connection came.
    #[test]
    fn qrd_host_does_not_send_what_was_copied_before() {
        alone(
            "server::clipboard_service::qrd_x11_tests::qrd_host_does_not_send_what_was_copied_before",
            || {
                let _x = XServer::start();
                copy_elsewhere("before");
                hide_display();
                let sp = new(NAME.to_owned());
                let mut one = connect(&sp, 1);
                std::thread::sleep(Duration::from_millis(500));
                use_own_display();
                wait();
                assert_eq!(texts(&mut one), [""; 0], "sent what was copied before");
                copy_elsewhere("in the session");
                wait();
                assert_eq!(texts(&mut one), ["in the session"]);
            },
        );
    }

    /// Review M4: the listener stops, one connection goes and another one comes.
    #[test]
    fn qrd_host_catches_up_for_the_same_connection_only() {
        alone(
            "server::clipboard_service::qrd_x11_tests::qrd_host_catches_up_for_the_same_connection_only",
            || {
                let mut x = XServer::start();
                let sp = new(NAME.to_owned());
                let (mut one, mut two) = (connect(&sp, 1), connect(&sp, 2));
                std::thread::sleep(Duration::from_secs(1));
                hide_display();
                x.stop();
                std::thread::sleep(Duration::from_millis(300));
                sp.on_unsubscribe(2);
                let mut x = XServer::start();
                hide_display();
                copy_elsewhere("missed");
                let mut three = connect(&sp, 3);
                use_own_display();
                wait();
                assert_eq!(texts(&mut three), [""; 0], "sent to one who came later");
                assert_eq!(texts(&mut one), ["missed"]);
                assert_eq!(texts(&mut two), [""; 0]);

                // Nobody of them is left.
                hide_display();
                x.stop();
                std::thread::sleep(Duration::from_millis(300));
                sp.on_unsubscribe(1);
                sp.on_unsubscribe(3);
                let _x = XServer::start();
                hide_display();
                copy_elsewhere("not for you");
                let mut four = connect(&sp, 4);
                use_own_display();
                wait();
                assert_eq!(texts(&mut four), [""; 0], "sent to another session");
            },
        );
    }

    /// Review M4 and S1: what was there before the listener stopped is not sent after it.
    #[test]
    fn qrd_host_sends_nothing_old_after_a_break() {
        alone(
            "server::clipboard_service::qrd_x11_tests::qrd_host_sends_nothing_old_after_a_break",
            || {
                let mut x = XServer::start();
                copy_elsewhere("before");
                let sp = new(NAME.to_owned());
                let mut one = connect(&sp, 1);
                std::thread::sleep(Duration::from_secs(1));
                hide_display();
                x.stop();
                let _x = XServer::start();
                hide_display();
                copy_elsewhere("before");
                use_own_display();
                wait();
                assert_eq!(texts(&mut one), [""; 0], "sent what was there before");
            },
        );
    }

    /// Somebody connects while a text from before that is still being read.
    #[test]
    fn qrd_host_sends_a_late_text_to_the_connections_of_that_time() {
        alone(
            "server::clipboard_service::qrd_x11_tests::qrd_host_sends_a_late_text_to_the_connections_of_that_time",
            || {
                let _x = XServer::start();
                let sp = new(NAME.to_owned());
                let mut one = connect(&sp, 1);
                std::thread::sleep(Duration::from_secs(1));
                own_elsewhere(1, "before", Answers::Late(Duration::from_secs(2)));
                std::thread::sleep(Duration::from_millis(500));
                let mut two = connect(&sp, 2);
                until("the text", || texts(&mut one) == ["before"]);
                std::thread::sleep(Duration::from_millis(300));
                assert_eq!(texts(&mut two), [""; 0], "sent to one who came later");
                copy_elsewhere("for both");
                for rx in [&mut one, &mut two] {
                    until("the next text", || texts(rx) == ["for both"]);
                }
            },
        );
    }

    /// Review N2: the permission is taken away, something is copied, and it is given back. The
    /// connection keeps its id.
    #[test]
    fn qrd_host_never_sends_what_was_copied_while_off() {
        alone(
            "server::clipboard_service::qrd_x11_tests::qrd_host_never_sends_what_was_copied_while_off",
            || {
                let mut x = XServer::start();
                let sp = new(NAME.to_owned());
                let (mut one, _two) = (connect(&sp, 1), connect(&sp, 2));
                std::thread::sleep(Duration::from_secs(1));
                hide_display();
                x.stop();
                std::thread::sleep(Duration::from_millis(300));
                let _x = XServer::start();
                hide_display();
                sp.on_unsubscribe(2);
                copy_elsewhere("secret");
                let mut two = connect(&sp, 2);
                use_own_display();
                wait();
                assert_eq!(texts(&mut two), [""; 0], "sent a secret");
                assert_eq!(texts(&mut one), ["secret"]);
                copy_elsewhere("for both");
                for rx in [&mut one, &mut two] {
                    until("the next text", || texts(rx) == ["for both"]);
                }

                // Off and on while a text is still being read.
                own_elsewhere(1, "late secret", Answers::Late(Duration::from_secs(2)));
                std::thread::sleep(Duration::from_millis(500));
                sp.on_unsubscribe(2);
                let mut two = connect(&sp, 2);
                until("the text", || texts(&mut one) == ["late secret"]);
                std::thread::sleep(Duration::from_millis(300));
                assert_eq!(texts(&mut two), [""; 0], "sent a secret after all");
            },
        );
    }
}
