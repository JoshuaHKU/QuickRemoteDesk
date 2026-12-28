#[cfg(not(target_os = "android"))]
use arboard::{ClipboardData, ClipboardFormat};
#[cfg(target_os = "linux")]
use arboard::{LinuxClipboardKind, SetExtLinux};
use hbb_common::{bail, log, message_proto::*, ResultType};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const CLIPBOARD_NAME: &'static str = "clipboard";
#[cfg(feature = "unix-file-copy-paste")]
pub const FILE_CLIPBOARD_NAME: &'static str = "file-clipboard";
pub const CLIPBOARD_INTERVAL: u64 = 333;

// This format is used to store the flag in the clipboard.
const RUSTDESK_CLIPBOARD_OWNER_FORMAT: &'static str = "dyn.com.rustdesk.owner";

// Add special format for Excel XML Spreadsheet
const CLIPBOARD_FORMAT_EXCEL_XML_SPREADSHEET: &'static str = "XML Spreadsheet";

#[cfg(not(target_os = "android"))]
lazy_static::lazy_static! {
    static ref ARBOARD_MTX: Arc<Mutex<()>> = Arc::new(Mutex::new(()));
    // cache the clipboard msg
    static ref LAST_MULTI_CLIPBOARDS: Arc<Mutex<MultiClipboards>> = Arc::new(Mutex::new(MultiClipboards::new()));
    // For updating in server and getting content in cm.
    // Clipboard on Linux is "server--clients" mode.
    // The clipboard content is owned by the server and passed to the clients when requested.
    // Plain text is the only exception, it does not require the server to be present.
    // QRDESK: read by the tests, which watch how long it is held.
    // 所有写入共用的 context。Linux 剪贴板是“服务器—客户端”模式：内容归本进程的剪贴板线程所有，
    // 别人来要时才交出；纯文本例外。QRDESK：测试会读它，检查它被持有多久——锁内不得建或销毁 context。
    pub(crate) static ref CLIPBOARD_CTX: Arc<Mutex<Option<ClipboardContext>>> = Arc::new(Mutex::new(None));
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
const CLIPBOARD_GET_MAX_RETRY: usize = 3;
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const CLIPBOARD_GET_RETRY_INTERVAL_DUR: Duration = Duration::from_millis(33);

/// For a read that is not tried again.
#[cfg(not(target_os = "android"))]
fn read_until() -> Instant {
    Instant::now() + crate::qrd_clip_read::READ_LIMIT
}

/// What was read, and why that is not all, if it is not.
#[cfg(not(target_os = "android"))]
type Content = (Vec<ClipboardData>, Option<String>);

#[cfg(not(target_os = "android"))]
fn valid_rgba_dimensions(width: i32, height: i32, data_len: usize) -> Option<(usize, usize)> {
    let width = usize::try_from(width).ok()?;
    let height = usize::try_from(height).ok()?;
    if width == 0 || height == 0 {
        return None;
    }
    let expected_len = width.checked_mul(height)?.checked_mul(4)?;
    (data_len == expected_len).then_some((width, height))
}

#[cfg(not(target_os = "android"))]
const SUPPORTED_FORMATS: &[ClipboardFormat] = &[
    ClipboardFormat::Text,
    ClipboardFormat::Html,
    ClipboardFormat::Rtf,
    ClipboardFormat::ImageRgba,
    ClipboardFormat::ImagePng,
    ClipboardFormat::ImageSvg,
    #[cfg(feature = "unix-file-copy-paste")]
    ClipboardFormat::FileUrl,
    ClipboardFormat::Special(CLIPBOARD_FORMAT_EXCEL_XML_SPREADSHEET),
    ClipboardFormat::Special(RUSTDESK_CLIPBOARD_OWNER_FORMAT),
];

/// `until`: when reading has to end, on Linux. An error may hold a part, see
/// [`crate::qrd_clip_read::PartlyRead`].
#[cfg(not(target_os = "android"))]
pub fn check_clipboard(
    ctx: &mut Option<ClipboardContext>,
    side: ClipboardSide,
    force: bool,
    until: Instant,
) -> ResultType<Option<Message>> {
    let Some(msg) = peek_clipboard(ctx, side, force, until)? else {
        return Ok(None);
    };
    remember_clipboards(&msg);
    Ok(Some(msg))
}

/// For [`get_current_clipboard_msg`].
#[cfg(not(target_os = "android"))]
pub fn remember_clipboards(msg: &Message) {
    if let Some(message::Union::MultiClipboards(clipboards)) = &msg.union {
        *LAST_MULTI_CLIPBOARDS.lock().unwrap() = clipboards.clone();
    }
}

/// `Ok(None)`: there is nothing for the other side. After a failed or partly failed read the
/// context is renewed on Linux, and what was read is handed up as `PartlyRead`, not as all.
///
/// `Ok(None)`：没有要给对端的内容。读取失败或只读到一部分时，Linux 上换一个新 context；
/// 已读到的部分包成 `PartlyRead` 交给上层，不当作完整内容。
#[cfg(not(target_os = "android"))]
pub fn peek_clipboard(
    ctx: &mut Option<ClipboardContext>,
    side: ClipboardSide,
    force: bool,
    until: Instant,
) -> ResultType<Option<Message>> {
    let content = match ctx {
        Some(ctx) => ctx.get(side, force, until),
        None => ctx.insert(ClipboardContext::new()?).get(side, force, until),
    };
    let (content, failed) = match content {
        Ok(content) => content,
        Err(e) => {
            renew_on_linux(ctx);
            return Err(e);
        }
    };
    let msg = (!content.is_empty()).then(|| {
        let mut msg = Message::new();
        msg.set_multi_clipboards(proto::create_multi_clipboards(content));
        msg
    });
    let Some(why) = failed else {
        return Ok(msg);
    };
    renew_on_linux(ctx);
    Err(crate::qrd_clip_read::PartlyRead { why, part: msg }.into())
}

/// After an error: the X11 server may have gone, and a new one may be there. Elsewhere there is
/// no connection that could break. The new one is built first and the old one dropped after it:
/// what works stays as long as it can, and nothing waits under a lock, see [`with_shared`].
///
/// 出错之后：X11 服务器可能已经没了，也可能换了一个新的。其他平台没有会断的连接。先建新的、
/// 再丢旧的：还能用的尽量多留一会儿，且没有任何东西在锁内等待，见 [`with_shared`]。
#[cfg(not(target_os = "android"))]
fn renew_on_linux(_ctx: &mut Option<ClipboardContext>) {
    // The new one first: if the old one still works, it has to stay the one that all share.
    // 先建新的：旧的若还能用，它必须继续是大家共用的那一个。
    #[cfg(target_os = "linux")]
    {
        *_ctx = ClipboardContext::new().ok();
    }
}

/// Runs `f` with the context that all writes share, and builds it first if there is none.
///
/// QRDESK: a context is neither built nor dropped under the lock: building connects to the X
/// server, which may not answer for a long time, see `ClipboardContext::new`, and dropping waits
/// for the clipboard thread, see arboard's `Clipboard::drop`. Under the lock, both would hold up
/// every other write.
///
/// QRDESK：锁内既不新建也不销毁 context：新建要连 X 服务器——它可能长时间不应答，见
/// `ClipboardContext::new`——销毁要等剪贴板线程，见 arboard 的 `Clipboard::drop`。若在锁内，
/// 这两件事都会堵住其他所有写入。
#[cfg(not(target_os = "android"))]
fn with_shared<T>(f: impl FnOnce(&mut ClipboardContext) -> T) -> ResultType<T> {
    // What was built outside the lock and waits for its place.
    // 在锁外建好、等着放进去的 context。
    let mut made: Option<ClipboardContext> = None;
    loop {
        {
            let mut shared = CLIPBOARD_CTX.lock().unwrap();
            if shared.is_none() {
                *shared = made.take();
            }
            if let Some(ctx) = shared.as_mut() {
                return Ok(f(ctx));
            }
        }
        match ClipboardContext::new() {
            Ok(ctx) => made = Some(ctx),
            Err(e) => bail!("Failed to create clipboard context: {}", e),
        }
    }
}

/// Writes with the context that all writes share. On Linux once more with a new one if that
/// fails, see [`renew_on_linux`].
///
/// 用所有写入共用的 context 写。Linux 上写失败时，换一个新 context 再写一次，见 [`renew_on_linux`]。
#[cfg(not(target_os = "android"))]
fn write_shared(write: impl Fn(&mut ClipboardContext) -> ResultType<()>) -> ResultType<()> {
    let res = with_shared(|ctx| write(ctx))?;
    if res.is_ok() || cfg!(not(target_os = "linux")) {
        return res;
    }
    // Linux: the shared context may belong to a server that is gone; try once more with a new
    // one. It is built outside the lock, and the old one is dropped outside of it too, for the
    // reason given at `with_shared`.
    // Linux：共用的 context 可能属于已经没了的服务器，换个新的再试一次。新的在锁外建，旧的也在锁外
    // 丢，原因见 `with_shared`。
    let fresh = match ClipboardContext::new() {
        Ok(ctx) => ctx,
        Err(_) => return res,
    };
    let (retired, res) = {
        let mut shared = CLIPBOARD_CTX.lock().unwrap();
        let retired = shared.replace(fresh);
        let res = write(shared.as_mut().expect("just replaced"));
        (retired, res)
    };
    // With no lock held, see the comment above. 不持锁销毁，见上面的注释。
    drop(retired);
    res
}

#[cfg(all(feature = "unix-file-copy-paste", target_os = "macos"))]
pub fn is_file_url_set_by_rustdesk(url: &Vec<String>) -> bool {
    if url.len() != 1 {
        return false;
    }
    url.iter()
        .next()
        .map(|s| {
            for prefix in &["file:///tmp/.rustdesk_", "//tmp/.rustdesk_"] {
                if s.starts_with(prefix) {
                    return s[prefix.len()..].parse::<uuid::Uuid>().is_ok();
                }
            }
            false
        })
        .unwrap_or(false)
}

#[cfg(feature = "unix-file-copy-paste")]
pub fn check_clipboard_files(
    ctx: &mut Option<ClipboardContext>,
    side: ClipboardSide,
    force: bool,
) -> Option<Vec<String>> {
    if ctx.is_none() {
        *ctx = ClipboardContext::new().ok();
    }
    let ctx2 = ctx.as_mut()?;
    match ctx2.get_files(side, force) {
        Ok(Some(urls)) => {
            if !urls.is_empty() {
                return Some(urls);
            }
        }
        Err(e) => {
            log::error!("Failed to get clipboard file urls. {}", e);
            renew_on_linux(ctx);
        }
        _ => {}
    }
    None
}

#[cfg(all(target_os = "linux", feature = "unix-file-copy-paste"))]
pub fn update_clipboard_files(files: Vec<String>, side: ClipboardSide) {
    if !files.is_empty() {
        std::thread::spawn(move || {
            if let Err(e) = do_update_clipboard_(vec![ClipboardData::FileUrl(files)], side) {
                log::warn!("Failed to set file clipboard: {e}");
            }
        });
    }
}

#[cfg(feature = "unix-file-copy-paste")]
pub fn try_empty_clipboard_files(_side: ClipboardSide, _conn_id: i32) {
    std::thread::spawn(move || {
        if let Err(e) = try_empty_clipboard_files_sync(_side, _conn_id) {
            log::error!("Failed to empty clipboard files: {}", e);
        }
    });
}

#[cfg(feature = "unix-file-copy-paste")]
pub fn try_empty_clipboard_files_sync(_side: ClipboardSide, _conn_id: i32) -> ResultType<()> {
    with_shared(|ctx| -> ResultType<()> {
        #[cfg(target_os = "linux")]
        {
            use clipboard::platform::unix;
            if unix::fuse::empty_local_files(_side == ClipboardSide::Client, _conn_id) {
                ctx.try_empty_clipboard_files(_side);
            }
        }
        #[cfg(target_os = "macos")]
        {
            ctx.try_empty_clipboard_files(_side);
            // No need to make sure the context is enabled.
            clipboard::ContextSend::proc(|context| -> ResultType<()> {
                if !context.empty_clipboard(_conn_id)? {
                    bail!("Failed to empty clipboard files for conn_id {}", _conn_id);
                }
                Ok(())
            })?;
        }
        Ok(())
    })?
}

#[cfg(target_os = "windows")]
pub fn try_empty_clipboard_files(side: ClipboardSide, conn_id: i32) {
    log::debug!("try to empty {} cliprdr for conn_id {}", side, conn_id);
    let _ = clipboard::ContextSend::proc(|context| -> ResultType<()> {
        context.empty_clipboard(conn_id)?;
        Ok(())
    });
}

#[cfg(target_os = "windows")]
pub fn check_clipboard_cm() -> ResultType<MultiClipboards> {
    let mut ctx = CLIPBOARD_CTX.lock().unwrap();
    if ctx.is_none() {
        match ClipboardContext::new() {
            Ok(x) => {
                *ctx = Some(x);
            }
            Err(e) => {
                hbb_common::bail!("Failed to create clipboard context: {}", e);
            }
        }
    }
    if let Some(ctx) = ctx.as_mut() {
        let (content, _) = ctx.get(ClipboardSide::Host, false, read_until())?;
        let clipboards = proto::create_multi_clipboards(content);
        Ok(clipboards)
    } else {
        hbb_common::bail!("Failed to create clipboard context");
    }
}

#[cfg(not(target_os = "android"))]
fn update_clipboard_(multi_clipboards: Vec<Clipboard>, side: ClipboardSide) -> ResultType<()> {
    let to_update_data = proto::from_multi_clipboards(multi_clipboards);
    if to_update_data.is_empty() {
        return Ok(());
    }
    do_update_clipboard_(to_update_data, side)
}

#[cfg(not(target_os = "android"))]
fn do_update_clipboard_(
    mut to_update_data: Vec<ClipboardData>,
    side: ClipboardSide,
) -> ResultType<()> {
    to_update_data = append_owner_marker(to_update_data, side);
    write_shared(|ctx| ctx.set(&to_update_data, side))?;
    log::debug!("{} updated on {}", CLIPBOARD_NAME, side);
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn append_owner_marker(mut data: Vec<ClipboardData>, side: ClipboardSide) -> Vec<ClipboardData> {
    data.push(ClipboardData::Special((
        RUSTDESK_CLIPBOARD_OWNER_FORMAT.to_owned(),
        side.get_owner_data(),
    )));
    data
}

#[cfg(not(target_os = "android"))]
fn has_owner_marker(data: &[ClipboardData], side: ClipboardSide) -> bool {
    data.iter().any(|c| {
        matches!(c, ClipboardData::Special((s, d))
            if s == RUSTDESK_CLIPBOARD_OWNER_FORMAT && side.is_owner(d))
    })
}

#[cfg(target_os = "linux")]
pub fn set_text_clipboard_with_owner_sync(text: &str, side: ClipboardSide) -> ResultType<()> {
    let data = append_owner_marker(vec![ClipboardData::Text(text.to_owned())], side);
    write_shared(|ctx| ctx.set_with_owner_marker_for_linux(&data))
}

#[cfg(not(target_os = "android"))]
pub fn update_clipboard(multi_clipboards: Vec<Clipboard>, side: ClipboardSide) {
    queue_write(None, move || update_clipboard_(multi_clipboards, side));
}

/// On the host, for the connection `id`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn update_clipboard_for(id: i32, multi_clipboards: Vec<Clipboard>) {
    queue_write(Some(id), move || {
        update_clipboard_(multi_clipboards, ClipboardSide::Host)
    });
}

/// Which clipboard writes have begun and which are done (design 63 item 3). One for the whole
/// process, as there is one clipboard.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct WriteGate {
    writes: Mutex<Writes>,
    done: std::sync::Condvar,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Default)]
struct Writes {
    newest: u64,
    open: std::collections::BTreeSet<u64>,
    /// By connection: its last write, if that failed, and when.
    failed: HashMap<i32, (u64, std::time::Instant)>,
}

/// A write that failed longer ago does not matter any more. Whoever pastes then means what is on
/// the clipboard.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const FAILED_FOR: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl WriteGate {
    pub fn new() -> Self {
        Self {
            writes: Default::default(),
            done: Default::default(),
        }
    }

    /// When the clipboard arrives, before anything that arrives after it is handled.
    pub fn begin_write(&self) -> u64 {
        let mut w = self.writes.lock().unwrap();
        w.newest += 1;
        let gen = w.newest;
        w.open.insert(gen);
        gen
    }

    /// Also when it failed: there is nothing left to wait for. `by`: the connection it was for.
    pub fn finish_write(&self, gen: u64, by: Option<i32>, ok: bool) {
        if !ok {
            log::warn!("Clipboard write {gen} failed");
        }
        {
            let mut w = self.writes.lock().unwrap();
            w.open.remove(&gen);
            if ok {
                w.failed.clear();
            } else if let Some(id) = by {
                w.failed.retain(|_, (_, t)| t.elapsed() < FAILED_FOR);
                w.failed.insert(id, (gen, std::time::Instant::now()));
            }
        }
        self.done.notify_all();
    }

    /// The write for connection `id` whose content is missing from the clipboard now, if it is
    /// one up to `gen`.
    pub fn failed(&self, id: i32, gen: u64) -> Option<u64> {
        let w = self.writes.lock().unwrap();
        let (of, at) = w.failed.get(&id)?;
        (*of <= gen && at.elapsed() < FAILED_FOR).then_some(*of)
    }

    /// Somebody copied something on this computer: a paste means that now.
    pub fn copied_here(&self) {
        self.writes.lock().unwrap().failed.clear();
    }

    #[cfg(test)]
    pub fn age_failed(&self, by: std::time::Duration) {
        for (_, at) in self.writes.lock().unwrap().failed.values_mut() {
            *at -= by;
        }
    }

    /// The last write that has begun.
    pub fn newest(&self) -> u64 {
        self.writes.lock().unwrap().newest
    }

    /// Waits until all writes up to `gen` are done; false when `deadline` comes first.
    pub fn wait_written(&self, gen: u64, deadline: std::time::Instant) -> bool {
        let open = |w: &Writes| w.open.first().map_or(false, |g| *g <= gen);
        let mut w = self.writes.lock().unwrap();
        while open(&w) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            w = self.done.wait_timeout(w, left).unwrap().0;
        }
        true
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
type WriteJob = (u64, Option<i32>, Box<dyn FnOnce() -> ResultType<()> + Send>);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
lazy_static::lazy_static! {
    pub static ref WRITE_GATE: WriteGate = WriteGate::new();
    // One thread for all writes, so that an older clipboard never replaces a newer one.
    static ref WRITER: Mutex<std::sync::mpsc::Sender<WriteJob>> = {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || run_writes(&WRITE_GATE, rx));
        Mutex::new(tx)
    };
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn run_writes(gate: &WriteGate, jobs: std::sync::mpsc::Receiver<WriteJob>) {
    for (gen, by, job) in jobs {
        // A panic must neither end the thread nor leave the write open.
        let ok = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                log::warn!("Failed to set clipboard: {e}");
                false
            }
            Err(_) => false,
        };
        gate.finish_write(gen, by, ok);
    }
}

/// Runs `job` after all writes queued before it. Returns at once. `by`: the connection it is for.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn queue_write(by: Option<i32>, job: impl FnOnce() -> ResultType<()> + Send + 'static) {
    // Numbered and queued under one lock: the order of both is the same.
    let writer = WRITER.lock().unwrap();
    let gen = WRITE_GATE.begin_write();
    if writer.send((gen, by, Box::new(job))).is_err() {
        WRITE_GATE.finish_write(gen, by, false);
    }
}

#[cfg(not(target_os = "android"))]
pub struct ClipboardContext {
    inner: arboard::Clipboard,
}

#[cfg(not(target_os = "android"))]
#[allow(unreachable_code)]
impl ClipboardContext {
    pub fn new() -> ResultType<ClipboardContext> {
        let board;
        #[cfg(not(target_os = "linux"))]
        {
            board = arboard::Clipboard::new()?;
        }
        #[cfg(target_os = "linux")]
        {
            let mut i = 1;
            let start = Instant::now();
            loop {
                // Try 5 times to create clipboard
                // Arboard::new() connect to X server or Wayland compositor, which should be OK most times
                // But sometimes, the connection may fail, so we retry here.
                match arboard::Clipboard::new() {
                    Ok(x) => {
                        board = x;
                        break;
                    }
                    Err(e) => {
                        // Or the server does not answer: that is not over in a moment.
                        if i == 5 || start.elapsed() > Duration::from_secs(1) {
                            return Err(e.into());
                        } else {
                            std::thread::sleep(std::time::Duration::from_millis(30 * i));
                        }
                    }
                }
                i += 1;
            }
        }

        Ok(ClipboardContext { inner: board })
    }

    /// No answer, an error and "there is no such format" are three things: only the last one
    /// means that there is nothing.
    #[cfg(target_os = "linux")]
    fn get_formats(&mut self, formats: &[ClipboardFormat], until: Instant) -> ResultType<Content> {
        let (data, failed) = self.inner.qrd_get_formats(formats, until);
        Ok((data, failed.map(|e| e.to_string())))
    }

    #[cfg(not(target_os = "linux"))]
    fn get_formats(&mut self, formats: &[ClipboardFormat], _until: Instant) -> ResultType<Content> {
        // If there're multiple threads or processes trying to access the clipboard at the same time,
        // the previous clipboard owner will fail to access the clipboard.
        // `GetLastError()` will return `ERROR_CLIPBOARD_NOT_OPEN` (OSError(1418): Thread does not have a clipboard open) at this time.
        // See https://github.com/rustdesk-org/arboard/blob/747ab2d9b40a5c9c5102051cf3b0bb38b4845e60/src/platform/windows.rs#L34
        //
        // This is a common case on Windows, so we retry here.
        // Related issues:
        // https://github.com/rustdesk/rustdesk/issues/9263
        // https://github.com/rustdesk/rustdesk/issues/9222#issuecomment-2329233175
        for i in 0..CLIPBOARD_GET_MAX_RETRY {
            match self.inner.get_formats(formats) {
                Ok(data) => {
                    let data = data.into_iter();
                    let data = data.filter(|c| !matches!(c, arboard::ClipboardData::None));
                    return Ok((data.collect(), None));
                }
                Err(e) => match e {
                    arboard::Error::ClipboardOccupied => {
                        log::debug!("Failed to get clipboard formats, clipboard is occupied, retrying... {}", i + 1);
                        std::thread::sleep(CLIPBOARD_GET_RETRY_INTERVAL_DUR);
                    }
                    _ => {
                        log::error!("Failed to get clipboard formats, {}", e);
                        return Err(e.into());
                    }
                },
            }
        }
        bail!("Failed to get clipboard formats, clipboard is occupied, {CLIPBOARD_GET_MAX_RETRY} retries failed");
    }

    pub fn get(&mut self, side: ClipboardSide, force: bool, until: Instant) -> ResultType<Content> {
        let content = self.get_formats_filter(SUPPORTED_FORMATS, side, force, until)?;
        // We have a separate service named `file-clipboard` to handle file copy-paste.
        // We need to read the file urls because file copy may set the other clipboard formats such as text.
        #[cfg(feature = "unix-file-copy-paste")]
        {
            let is_files = |c: &ClipboardData| matches!(c, ClipboardData::FileUrl(_));
            if content.0.iter().any(is_files) {
                return Ok((vec![], None));
            }
        }
        Ok(content)
    }

    fn get_formats_filter(
        &mut self,
        formats: &[ClipboardFormat],
        side: ClipboardSide,
        force: bool,
        until: Instant,
    ) -> ResultType<Content> {
        // On Linux arboard takes care of that itself, and a program that does not answer must not
        // hold up what a peer has copied.
        #[cfg(not(target_os = "linux"))]
        let _lock = ARBOARD_MTX.lock().unwrap();
        // The marker alone first. On macOS: a large picture takes long to read and decode, and this
        // one may have been written by our other process, the host. On Linux: a part of the content
        // may only be sent if it is known not to be ours.
        // 先只查标记。macOS：大图读取与解码都慢，而这幅可能正是我们另一个进程（host）写的。
        // Linux：只有确认内容不是我们自己的，那一部分才允许发出去。
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if !force {
            let marker = [ClipboardFormat::Special(RUSTDESK_CLIPBOARD_OWNER_FORMAT)];
            let (marker, failed) = self.get_formats(&marker, until)?;
            if failed.is_some() || has_owner_marker(&marker, side) {
                return Ok((vec![], failed));
            }
        }
        let (data, failed) = self.get_formats(formats, until)?;
        if !force && has_owner_marker(&data, side) {
            return Ok((vec![], None));
        }
        let data = data.into_iter().filter(|c| match c {
            ClipboardData::Special((s, _)) => s != RUSTDESK_CLIPBOARD_OWNER_FORMAT,
            // Skip synchronizing empty text to the remote clipboard
            ClipboardData::Text(text) => !text.is_empty(),
            _ => true,
        });
        Ok((data.collect(), failed))
    }

    #[cfg(feature = "unix-file-copy-paste")]
    pub fn get_files(
        &mut self,
        side: ClipboardSide,
        force: bool,
    ) -> ResultType<Option<Vec<String>>> {
        let (data, failed) = self.get_formats_filter(
            &[
                ClipboardFormat::FileUrl,
                ClipboardFormat::Special(RUSTDESK_CLIPBOARD_OWNER_FORMAT),
            ],
            side,
            force,
            read_until(),
        )?;
        if let Some(why) = failed {
            bail!(why);
        }
        Ok(data.into_iter().find_map(|c| match c {
            ClipboardData::FileUrl(urls) => Some(urls),
            _ => None,
        }))
    }

    /// Writes with this very context, not with the one that all writes share.
    #[cfg(all(test, target_os = "linux"))]
    pub fn qrd_test_write(&mut self, text: &str) -> ResultType<()> {
        self.set(&[ClipboardData::Text(text.to_owned())], ClipboardSide::Host)
    }

    fn set(&mut self, data: &[ClipboardData], _side: ClipboardSide) -> ResultType<()> {
        // Before anything is emptied: somebody may be reading.
        let _lock = ARBOARD_MTX.lock().unwrap();
        #[cfg(target_os = "macos")]
        if _side == ClipboardSide::Client {
            return crate::qrd_copy_first::LOCAL_COPY
                .write_own(crate::platform::macos::clipboard_clear, || {
                    Ok(self.inner.set_formats(data)?)
                });
        }
        self.inner.set_formats(data)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn set_with_owner_marker_for_linux(&mut self, data: &[ClipboardData]) -> ResultType<()> {
        let _lock = ARBOARD_MTX.lock().unwrap();
        self.inner
            .set()
            .clipboard(LinuxClipboardKind::Clipboard)
            .formats(data)?;
        if let Err(e) = self
            .inner
            .set()
            .clipboard(LinuxClipboardKind::Primary)
            .formats(data)
        {
            log::warn!("Failed to set PRIMARY clipboard with owner marker: {}", e);
        }
        Ok(())
    }

    #[cfg(all(feature = "unix-file-copy-paste", target_os = "macos"))]
    fn get_file_urls_set_by_rustdesk(
        data: Vec<ClipboardData>,
        _side: ClipboardSide,
    ) -> Vec<String> {
        for item in data.into_iter() {
            if let ClipboardData::FileUrl(urls) = item {
                if is_file_url_set_by_rustdesk(&urls) {
                    return urls;
                }
            }
        }
        vec![]
    }

    #[cfg(all(feature = "unix-file-copy-paste", target_os = "linux"))]
    fn get_file_urls_set_by_rustdesk(data: Vec<ClipboardData>, side: ClipboardSide) -> Vec<String> {
        let exclude_path =
            clipboard::platform::unix::fuse::get_exclude_paths(side == ClipboardSide::Client);
        data.into_iter()
            .filter_map(|c| match c {
                ClipboardData::FileUrl(urls) => Some(
                    urls.into_iter()
                        .filter(|s| s.starts_with(&*exclude_path))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .flatten()
            .collect::<Vec<_>>()
    }

    #[cfg(feature = "unix-file-copy-paste")]
    fn try_empty_clipboard_files(&mut self, side: ClipboardSide) {
        #[cfg(not(target_os = "linux"))]
        let _lock = ARBOARD_MTX.lock().unwrap();
        let data = self.get_formats(&[ClipboardFormat::FileUrl], read_until());
        #[cfg(target_os = "linux")]
        let _lock = ARBOARD_MTX.lock().unwrap();
        if let Ok((data, _)) = data {
            let urls = Self::get_file_urls_set_by_rustdesk(data, side);
            if !urls.is_empty() {
                // FIXME: The host-side clear file clipboard `let _ = self.inner.clear();`,
                // does not work on KDE Plasma for the installed version.

                // Don't use `hbb_common::platform::linux::is_kde()` here.
                // It's not correct in the server process.
                #[cfg(target_os = "linux")]
                let is_kde_x11 = hbb_common::platform::linux::is_kde_session()
                    && crate::platform::linux::is_x11();
                #[cfg(target_os = "macos")]
                let is_kde_x11 = false;
                let clear_holder_text = if is_kde_x11 {
                    "RustDesk placeholder to clear the file clipboard"
                } else {
                    ""
                }
                .to_string();
                self.inner
                    .set_formats(&[
                        ClipboardData::Text(clear_holder_text),
                        ClipboardData::Special((
                            RUSTDESK_CLIPBOARD_OWNER_FORMAT.to_owned(),
                            side.get_owner_data(),
                        )),
                    ])
                    .ok();
            }
        }
    }
}

pub fn is_support_multi_clipboard(peer_version: &str, peer_platform: &str) -> bool {
    use hbb_common::get_version_number;
    if get_version_number(peer_version) < get_version_number("1.3.0") {
        return false;
    }
    if ["", &hbb_common::whoami::Platform::Ios.to_string()].contains(&peer_platform) {
        return false;
    }
    if "Android" == peer_platform && get_version_number(peer_version) < get_version_number("1.3.3")
    {
        return false;
    }
    true
}

#[cfg(not(target_os = "android"))]
pub fn get_current_clipboard_msg(
    peer_version: &str,
    peer_platform: &str,
    side: ClipboardSide,
) -> Option<Message> {
    let mut multi_clipboards = LAST_MULTI_CLIPBOARDS.lock().unwrap();
    if multi_clipboards.clipboards.is_empty() {
        let mut ctx = ClipboardContext::new().ok()?;
        *multi_clipboards =
            proto::create_multi_clipboards(ctx.get(side, true, read_until()).ok()?.0);
    }
    if multi_clipboards.clipboards.is_empty() {
        return None;
    }

    if is_support_multi_clipboard(peer_version, peer_platform) {
        let mut msg = Message::new();
        msg.set_multi_clipboards(multi_clipboards.clone());
        Some(msg)
    } else {
        // Find the first text clipboard and send it.
        multi_clipboards
            .clipboards
            .iter()
            .find(|c| c.format.enum_value() == Ok(hbb_common::message_proto::ClipboardFormat::Text))
            .map(|c| {
                let mut msg = Message::new();
                msg.set_clipboard(c.clone());
                msg
            })
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum ClipboardSide {
    Host,
    Client,
}

impl ClipboardSide {
    // 01: the clipboard is owned by the host
    // 10: the clipboard is owned by the client
    fn get_owner_data(&self) -> Vec<u8> {
        match self {
            ClipboardSide::Host => vec![0b01],
            ClipboardSide::Client => vec![0b10],
        }
    }

    fn is_owner(&self, data: &[u8]) -> bool {
        if data.len() == 0 {
            return false;
        }
        data[0] & 0b11 != 0
    }
}

impl std::fmt::Display for ClipboardSide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipboardSide::Host => write!(f, "host"),
            ClipboardSide::Client => write!(f, "client"),
        }
    }
}

pub use proto::get_msg_if_not_support_multi_clip;
mod proto {
    #[cfg(not(target_os = "android"))]
    use arboard::ClipboardData;
    use hbb_common::{
        compress::{compress as compress_func, decompress},
        message_proto::{Clipboard, ClipboardFormat, Message, MultiClipboards},
    };

    fn plain_to_proto(s: String, format: ClipboardFormat) -> Clipboard {
        let compressed = compress_func(s.as_bytes());
        let compress = compressed.len() < s.as_bytes().len();
        let content = if compress {
            compressed
        } else {
            s.bytes().collect::<Vec<u8>>()
        };
        Clipboard {
            compress,
            content: content.into(),
            format: format.into(),
            ..Default::default()
        }
    }

    #[cfg(not(target_os = "android"))]
    fn image_to_proto(a: arboard::ImageData) -> Clipboard {
        match &a {
            arboard::ImageData::Rgba(rgba) => {
                let compressed = compress_func(&a.bytes());
                let compress = compressed.len() < a.bytes().len();
                let content = if compress {
                    compressed
                } else {
                    a.bytes().to_vec()
                };
                Clipboard {
                    compress,
                    content: content.into(),
                    width: rgba.width as _,
                    height: rgba.height as _,
                    format: ClipboardFormat::ImageRgba.into(),
                    ..Default::default()
                }
            }
            arboard::ImageData::Png(png) => Clipboard {
                compress: false,
                content: png.to_owned().to_vec().into(),
                format: ClipboardFormat::ImagePng.into(),
                ..Default::default()
            },
            arboard::ImageData::Svg(_) => {
                let compressed = compress_func(&a.bytes());
                let compress = compressed.len() < a.bytes().len();
                let content = if compress {
                    compressed
                } else {
                    a.bytes().to_vec()
                };
                Clipboard {
                    compress,
                    content: content.into(),
                    format: ClipboardFormat::ImageSvg.into(),
                    ..Default::default()
                }
            }
        }
    }

    fn special_to_proto(d: Vec<u8>, s: String) -> Clipboard {
        let compressed = compress_func(&d);
        let compress = compressed.len() < d.len();
        let content = if compress { compressed } else { d };
        Clipboard {
            compress,
            content: content.into(),
            format: ClipboardFormat::Special.into(),
            special_name: s,
            ..Default::default()
        }
    }

    #[cfg(not(target_os = "android"))]
    fn clipboard_data_to_proto(data: ClipboardData) -> Option<Clipboard> {
        let d = match data {
            ClipboardData::Text(s) => plain_to_proto(s, ClipboardFormat::Text),
            ClipboardData::Rtf(s) => plain_to_proto(s, ClipboardFormat::Rtf),
            ClipboardData::Html(s) => plain_to_proto(s, ClipboardFormat::Html),
            ClipboardData::Image(a) => image_to_proto(a),
            ClipboardData::Special((s, d)) => special_to_proto(d, s),
            _ => return None,
        };
        Some(d)
    }

    #[cfg(not(target_os = "android"))]
    pub fn create_multi_clipboards(vec_data: Vec<ClipboardData>) -> MultiClipboards {
        MultiClipboards {
            clipboards: vec_data
                .into_iter()
                .filter_map(clipboard_data_to_proto)
                .collect(),
            ..Default::default()
        }
    }

    #[cfg(not(target_os = "android"))]
    fn from_clipboard(clipboard: Clipboard) -> Option<ClipboardData> {
        let data = if clipboard.compress {
            decompress(&clipboard.content)
        } else {
            clipboard.content.into()
        };
        match clipboard.format.enum_value() {
            Ok(ClipboardFormat::Text) => String::from_utf8(data).ok().map(ClipboardData::Text),
            Ok(ClipboardFormat::Rtf) => String::from_utf8(data).ok().map(ClipboardData::Rtf),
            Ok(ClipboardFormat::Html) => String::from_utf8(data).ok().map(ClipboardData::Html),
            Ok(ClipboardFormat::ImageRgba) => {
                let (width, height) =
                    super::valid_rgba_dimensions(clipboard.width, clipboard.height, data.len())?;
                Some(ClipboardData::Image(arboard::ImageData::rgba(
                    width,
                    height,
                    data.into(),
                )))
            }
            Ok(ClipboardFormat::ImagePng) => {
                Some(ClipboardData::Image(arboard::ImageData::png(data.into())))
            }
            Ok(ClipboardFormat::ImageSvg) => Some(ClipboardData::Image(arboard::ImageData::svg(
                std::str::from_utf8(&data).unwrap_or_default(),
            ))),
            Ok(ClipboardFormat::Special) => {
                Some(ClipboardData::Special((clipboard.special_name, data)))
            }
            _ => None,
        }
    }

    #[cfg(not(target_os = "android"))]
    pub fn from_multi_clipboards(multi_clipboards: Vec<Clipboard>) -> Vec<ClipboardData> {
        multi_clipboards
            .into_iter()
            .filter_map(from_clipboard)
            .collect()
    }

    pub fn get_msg_if_not_support_multi_clip(
        version: &str,
        platform: &str,
        multi_clipboards: &MultiClipboards,
    ) -> Option<Message> {
        if crate::clipboard::is_support_multi_clipboard(version, platform) {
            return None;
        }

        // Find the first text clipboard and send it.
        multi_clipboards
            .clipboards
            .iter()
            .find(|c| c.format.enum_value() == Ok(ClipboardFormat::Text))
            .map(|c| {
                let mut msg = Message::new();
                msg.set_clipboard(c.clone());
                msg
            })
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod special_tests {
    use super::proto;
    use arboard::ClipboardData;
    use hbb_common::compress::{compress, decompress};

    /// What is sent for `data`, and what the other side makes of it.
    fn sent(name: &str, data: &[u8]) -> (bool, Vec<u8>) {
        let special = ClipboardData::Special((name.to_owned(), data.to_vec()));
        let c = proto::create_multi_clipboards(vec![special])
            .clipboards
            .remove(0);
        assert_eq!(c.special_name, name);
        // As every receiver so far reads it.
        let read = if c.compress {
            decompress(&c.content)
        } else {
            c.content.to_vec()
        };
        assert_eq!(read, data, "{name}");
        let got = proto::from_multi_clipboards(vec![c.clone()]).remove(0);
        assert!(matches!(got, ClipboardData::Special((n, d)) if n == name && d == data));
        (c.compress, c.content.to_vec())
    }

    #[test]
    fn qrd_special_formats_carry_their_data() {
        let name = "XML Spreadsheet";
        // Does not get smaller: sent as it is, not the name in its place.
        for data in [&b""[..], b"x", b"<a/>", name.as_bytes()] {
            assert_eq!(sent(name, data), (false, data.to_vec()));
        }
        let (compressed, content) = sent(name, &b"<Row></Row>".repeat(100));
        assert!(compressed && content.len() < 1100);
    }

    #[test]
    fn qrd_special_data_as_long_as_when_compressed() {
        // Digits, then the same letter: every length around the break-even is met.
        let same = (0..200usize)
            .map(|n| {
                let mut d: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37)).collect();
                d.resize(32 + n, b'a');
                d
            })
            .find(|d| compress(d).len() == d.len())
            .expect("some length is break-even");
        assert_eq!(sent("x", &same), (false, same));
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod rgba_tests {
    use super::valid_rgba_dimensions;

    #[test]
    fn validates_dimensions_against_content_length() {
        assert_eq!(valid_rgba_dimensions(1, 1, 4), Some((1, 1)));
        assert_eq!(valid_rgba_dimensions(1, 1, 3), None);
        assert_eq!(valid_rgba_dimensions(-1, 1, 4), None);
        assert_eq!(valid_rgba_dimensions(0, 1, 0), None);
        assert_eq!(valid_rgba_dimensions(i32::MAX, i32::MAX, 4), None);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(valid_rgba_dimensions(i32::MAX, 2, 0), None);
    }
}

#[cfg(target_os = "android")]
pub fn handle_msg_clipboard(mut cb: Clipboard) {
    use hbb_common::protobuf::Message;

    if cb.compress {
        cb.content = bytes::Bytes::from(hbb_common::compress::decompress(&cb.content));
    }
    let multi_clips = MultiClipboards {
        clipboards: vec![cb],
        ..Default::default()
    };
    if let Ok(bytes) = multi_clips.write_to_bytes() {
        let _ = scrap::android::ffi::call_clipboard_manager_update_clipboard(&bytes);
    }
}

#[cfg(target_os = "android")]
pub fn handle_msg_multi_clipboards(mut mcb: MultiClipboards) {
    use hbb_common::protobuf::Message;

    for cb in mcb.clipboards.iter_mut() {
        if cb.compress {
            cb.content = bytes::Bytes::from(hbb_common::compress::decompress(&cb.content));
        }
    }
    if let Ok(bytes) = mcb.write_to_bytes() {
        let _ = scrap::android::ffi::call_clipboard_manager_update_clipboard(&bytes);
    }
}

#[cfg(target_os = "android")]
pub fn get_clipboards_msg(client: bool) -> Option<Message> {
    let mut clipboards = scrap::android::ffi::get_clipboards(client)?;
    let mut msg = Message::new();
    for c in &mut clipboards.clipboards {
        let compressed = hbb_common::compress::compress(&c.content);
        let compress = compressed.len() < c.content.len();
        if compress {
            c.content = compressed.into();
        }
        c.compress = compress;
    }
    msg.set_multi_clipboards(clipboards);
    Some(msg)
}

// We need this mod to notify multiple subscribers when the clipboard changes.
// One listener for all of them, on every platform; on X11 it is `qrd_x11_clipboard`.
#[cfg(not(target_os = "android"))]
pub mod clipboard_listener {
    use clipboard_master::{CallbackResult, ClipboardHandler, Master, Shutdown};
    use hbb_common::{bail, log, ResultType};
    use std::{
        collections::HashMap,
        io,
        sync::mpsc::{channel, Sender},
        sync::{Arc, Mutex},
        thread::JoinHandle,
    };

    /// Tells a subscriber. Called in the thread of the listener at the moment of the change, so
    /// that it can also note who is there now; it may not wait, nor use the listener.
    type Tell = Arc<dyn Fn(CallbackResult) + Send + Sync>;
    type Subscribers = Arc<Mutex<HashMap<String, Tell>>>;

    lazy_static::lazy_static! {
        pub static ref CLIPBOARD_LISTENER: Arc<Mutex<ClipboardListener>> = Default::default();
    }

    struct Handler {
        subscribers: Subscribers,
    }

    impl ClipboardHandler for Handler {
        /// Where the library polls: on macOS. There a paste does not depend on it, see
        /// `qrd_copy_first`; but the sooner a change is noticed, the sooner a large image is
        /// there. On Linux only if the library falls back to X11 by itself.
        fn sleep_interval(&self) -> std::time::Duration {
            std::time::Duration::from_millis(if cfg!(target_os = "linux") { 20 } else { 100 })
        }

        fn on_clipboard_change(&mut self) -> CallbackResult {
            #[cfg(target_os = "macos")]
            crate::platform::macos::clipboard_settled();
            #[cfg(not(target_os = "ios"))]
            crate::qrd_copy_first::LOCAL_COPY.noticed();
            let sub_lock = self.subscribers.lock().unwrap();
            for tell in sub_lock.values() {
                tell(CallbackResult::Next);
            }
            CallbackResult::Next
        }

        fn on_clipboard_error(&mut self, error: io::Error) -> CallbackResult {
            let msg = format!("Clipboard listener error: {}", error);
            let sub_lock = self.subscribers.lock().unwrap();
            for tell in sub_lock.values() {
                tell(CallbackResult::StopWithError(io::Error::new(
                    io::ErrorKind::Other,
                    msg.clone(),
                )));
            }
            CallbackResult::Next
        }
    }

    #[derive(Default)]
    pub struct ClipboardListener {
        subscribers: Subscribers,
        handle: Option<(Stop, JoinHandle<()>)>,
        #[cfg(target_os = "linux")]
        ended: Ended,
    }

    /// What stops the thread.
    enum Stop {
        Library(Shutdown),
        #[cfg(target_os = "linux")]
        X11(crate::qrd_x11_clipboard::Stopper),
    }

    impl Stop {
        fn signal(self) {
            match self {
                Self::Library(shutdown) => shutdown.signal(),
                #[cfg(target_os = "linux")]
                Self::X11(stopper) => drop(stopper),
            }
        }
    }

    /// Set by the thread when it ends, together with the last word to its subscribers: whoever
    /// subscribes after that needs a new thread, also while this one is still running out.
    #[cfg(target_os = "linux")]
    type Ended = Arc<std::sync::atomic::AtomicBool>;

    /// The end of the thread. Everybody who is subscribed is told and has to subscribe again.
    #[cfg(target_os = "linux")]
    fn tell_ended(subscribers: &Subscribers, ended: &Ended, why: &str) {
        let mut subscribers = subscribers.lock().unwrap();
        ended.store(true, std::sync::atomic::Ordering::SeqCst);
        for (_, tell) in subscribers.drain() {
            let error = io::Error::new(io::ErrorKind::Other, why.to_owned());
            tell(CallbackResult::StopWithError(error));
        }
    }

    /// Whether clipboard-master would watch over Wayland; it asks the same (its `run`). Its X11
    /// part is not used any more, see `qrd_x11_clipboard`.
    #[cfg(target_os = "linux")]
    fn is_wayland() -> bool {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            && wl_clipboard_rs::utils::is_primary_selection_supported().is_ok()
    }

    pub fn subscribe(
        name: String,
        tell: impl Fn(CallbackResult) + Send + Sync + 'static,
    ) -> ResultType<()> {
        subscribe_if(name, tell, || true).map(|_| ())
    }

    /// `Ok(false)`: `wanted` said no. It is asked at the moment of subscribing, with the lock that
    /// [`unsubscribe`] takes too: whoever makes it say no, and unsubscribes then, is rid of it.
    ///
    /// `Ok(false)`：`wanted` 说不要了。询问与登记在同一把锁里，[`unsubscribe`] 也要拿这把锁：先让它改口、再退订，
    /// 之后就不会留下登记。
    pub fn subscribe_if(
        name: String,
        tell: impl Fn(CallbackResult) + Send + Sync + 'static,
        wanted: impl Fn() -> bool,
    ) -> ResultType<bool> {
        let tell: Tell = Arc::new(tell);
        #[cfg(target_os = "linux")]
        let mut listener_lock = {
            // Without the lock: an X11 server may take long to answer, or never do.
            let mut opened = None;
            loop {
                let mut listener = CLIPBOARD_LISTENER.lock().unwrap();
                if !wanted() {
                    return Ok(false);
                }
                if listener.join_live(&name, &tell) {
                    log::info!("Clipboard listener subscribed: {}", name);
                    return Ok(true);
                }
                match opened.take() {
                    Some(Some(watch)) => {
                        listener.start_x11(watch);
                        // It runs, or has just ended again: then this is another try.
                        if listener.join_live(&name, &tell) {
                            log::info!("Clipboard listener started (X11), subscribed: {}", name);
                            return Ok(true);
                        }
                        bail!("Failed to start the clipboard listener: the X11 connection broke");
                    }
                    // Wayland
                    Some(None) => break listener,
                    None => {}
                }
                drop(listener);
                opened = Some(if is_wayland() {
                    None
                } else {
                    match crate::qrd_x11_clipboard::Watch::open() {
                        Ok(watch) => Some(watch),
                        Err(e) => bail!("Failed to start the clipboard listener: {}", e),
                    }
                });
            }
        };
        #[cfg(not(target_os = "linux"))]
        let mut listener_lock = {
            let mut listener = CLIPBOARD_LISTENER.lock().unwrap();
            if !wanted() {
                return Ok(false);
            }
            cleanup_stale_listener(&mut listener);
            listener
        };
        listener_lock
            .subscribers
            .lock()
            .unwrap()
            .insert(name.clone(), tell);

        if listener_lock.handle.is_none() {
            log::info!("Start clipboard listener thread");
            let handler = Handler {
                subscribers: listener_lock.subscribers.clone(),
            };
            let (tx_start_res, rx_start_res) = channel();
            #[cfg(target_os = "linux")]
            let on_end = {
                listener_lock.ended = Default::default();
                let subscribers = listener_lock.subscribers.clone();
                let ended = listener_lock.ended.clone();
                move || tell_ended(&subscribers, &ended, "the clipboard listener ended")
            };
            #[cfg(not(target_os = "linux"))]
            let on_end = || {};
            let h = start_clipboard_master_thread(handler, tx_start_res, on_end);
            let error = match rx_start_res.recv() {
                Ok((Some(shutdown), _)) => {
                    listener_lock.handle = Some((Stop::Library(shutdown), h));
                    None
                }
                Ok((None, err)) => Some(err),
                Err(e) => Some(format!("Failed to create clipboard listener: {}", e)),
            };
            if let Some(error) = error {
                listener_lock.subscribers.lock().unwrap().remove(&name);
                bail!(error);
            }
            log::info!("Clipboard listener thread started");
        }

        log::info!("Clipboard listener subscribed: {}", name);
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    impl ClipboardListener {
        /// Subscribes with the thread that runs. False: there is none, or none any more.
        fn join_live(&mut self, name: &str, tell: &Tell) -> bool {
            // Under the lock of `tell_ended`: either the thread is known to have ended, or it
            // will tell this subscriber too.
            let mut subscribers = self.subscribers.lock().unwrap();
            let is_live = self
                .handle
                .as_ref()
                .map_or(false, |(_, h)| !h.is_finished())
                && !self.ended.load(std::sync::atomic::Ordering::SeqCst);
            if is_live {
                subscribers.insert(name.to_owned(), tell.clone());
                return true;
            }
            drop(subscribers);
            if let Some((_stop, thread)) = self.handle.take() {
                if thread.join().is_err() {
                    log::error!("The clipboard listener thread panicked");
                }
            }
            false
        }

        /// `watch` is signed on: no change is missed from here on.
        fn start_x11(
            &mut self,
            (watch, stopper): (
                crate::qrd_x11_clipboard::Watch,
                crate::qrd_x11_clipboard::Stopper,
            ),
        ) {
            self.ended = Default::default();
            let (subscribers, ended) = (self.subscribers.clone(), self.ended.clone());
            let thread = std::thread::spawn(move || {
                let mut handler = Handler {
                    subscribers: subscribers.clone(),
                };
                let res = watch.run(|| {
                    handler.on_clipboard_change();
                });
                if let Err(e) = res {
                    log::error!("Clipboard listener: the X11 connection broke: {e}");
                    tell_ended(&subscribers, &ended, "the X11 connection broke");
                }
            });
            self.handle = Some((Stop::X11(stopper), thread));
        }

        #[cfg(test)]
        pub fn qrd_thread_finished(&self) -> bool {
            self.handle.as_ref().map_or(true, |(_, h)| h.is_finished())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn cleanup_stale_listener(listener: &mut ClipboardListener) {
        if !listener
            .handle
            .as_ref()
            .map(|(_, h)| h.is_finished())
            .unwrap_or(false)
        {
            return;
        }
        if let Some((shutdown, h)) = listener.handle.take() {
            log::warn!("Cleaning up stale clipboard listener handle");
            if let Err(e) = h.join() {
                log::error!(
                    "Clipboard listener thread panicked during stale cleanup: {:?}",
                    e
                );
            }
            drop(shutdown);
        }
    }

    pub fn unsubscribe(name: &str) {
        log::info!("Unsubscribe clipboard listener: {}", name);
        let mut listener_lock = CLIPBOARD_LISTENER.lock().unwrap();
        let is_empty = {
            let mut sub_lock = listener_lock.subscribers.lock().unwrap();
            if let Some(tell) = sub_lock.remove(name) {
                tell(CallbackResult::Stop);
            }
            sub_lock.is_empty()
        };
        if is_empty {
            if let Some((shutdown, h)) = listener_lock.handle.take() {
                log::info!("Stop clipboard listener thread");
                shutdown.signal();
                h.join().ok();
                log::info!("Clipboard listener thread stopped");
            }
        }
        log::info!("Clipboard listener unsubscribed: {}", name);
    }

    fn start_clipboard_master_thread(
        handler: impl ClipboardHandler + Send + 'static,
        tx_start_res: Sender<(Option<Shutdown>, String)>,
        on_end: impl FnOnce() + Send + 'static,
    ) -> JoinHandle<()> {
        // https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmessage#:~:text=The%20window%20must%20belong%20to%20the%20current%20thread.
        let h = std::thread::spawn(move || match Master::new(handler) {
            Ok(mut master) => {
                tx_start_res
                    .send((Some(master.shutdown_channel()), "".to_owned()))
                    .ok();
                log::debug!("Clipboard listener started");
                if let Err(err) = master.run() {
                    log::error!("Failed to run clipboard listener: {}", err);
                } else {
                    log::debug!("Clipboard listener stopped");
                }
                on_end();
            }
            Err(err) => {
                tx_start_res
                    .send((
                        None,
                        format!("Failed to create clipboard listener: {}", err),
                    ))
                    .ok();
            }
        });
        h
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod qrd_gate_tests {
    use super::*;
    use std::time::Instant;

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(30)
    }

    #[test]
    fn qrd_waits_for_the_writes_before_it_only() {
        let gate = WriteGate::new();
        assert!(gate.wait_written(gate.newest(), soon()));
        let (a, b) = (gate.begin_write(), gate.begin_write());
        assert_eq!((a, b, gate.newest()), (1, 2, 2));
        // Done out of order: the older one still counts.
        gate.finish_write(b, None, true);
        assert!(!gate.wait_written(b, soon()));
        assert!(!gate.wait_written(a, soon()));
        // A failed write is done as well.
        gate.finish_write(a, None, false);
        assert!(gate.wait_written(b, soon()));
        let c = gate.begin_write();
        assert!(gate.wait_written(b, soon()));
        assert!(!gate.wait_written(c, soon()));
    }

    #[test]
    fn qrd_what_we_wrote_is_known_by_its_marker() {
        let text = || vec![ClipboardData::Text("a".to_owned())];
        for side in [ClipboardSide::Client, ClipboardSide::Host] {
            assert!(has_owner_marker(&append_owner_marker(text(), side), side));
            assert!(!has_owner_marker(&text(), side));
            assert!(!has_owner_marker(&[], side));
        }
    }

    /// 50 updates, each "pasted" right after it was sent: always the one that was sent.
    /// Without the real clipboard, which belongs to the user of this computer.
    #[test]
    fn qrd_every_paste_sees_the_update_before_it() {
        let gate = Arc::new(WriteGate::new());
        let written = Arc::new(Mutex::new(0u64));
        let (tx, rx) = std::sync::mpsc::channel::<WriteJob>();
        let thread = {
            let gate = gate.clone();
            std::thread::spawn(move || run_writes(&gate, rx))
        };
        for n in 1..=50u64 {
            let target = written.clone();
            let gen = gate.begin_write();
            let job = move || {
                // The first ones take longest, as when a picture is followed by text.
                std::thread::sleep(Duration::from_millis((50 - n) / 10));
                *target.lock().unwrap() = n;
                Ok(())
            };
            tx.send((gen, None, Box::new(job))).unwrap();
            if n % 2 == 0 {
                assert!(gate.wait_written(gen, Instant::now() + Duration::from_secs(10)));
                assert_eq!(*written.lock().unwrap(), n);
            }
        }
        // Neither an error nor a panic stops the writer.
        let (a, b) = (gate.begin_write(), gate.begin_write());
        tx.send((a, Some(1), Box::new(|| bail!("no clipboard"))))
            .unwrap();
        tx.send((b, Some(2), Box::new(|| panic!("in a test"))))
            .unwrap();
        assert!(gate.wait_written(b, Instant::now() + Duration::from_secs(10)));
        assert_eq!((gate.failed(1, b), gate.failed(2, b)), (Some(a), Some(b)));
        drop(tx);
        thread.join().unwrap();
    }
}
