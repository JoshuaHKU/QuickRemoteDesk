use super::*;
use hbb_common::tokio::{self, sync::mpsc::unbounded_channel};
use std::{cell::RefCell, path::Path, rc::Rc};

/// A home folder that goes away with the test.
pub struct Home(pub PathBuf);

impl Home {
    pub fn new() -> Self {
        let name = format!("qrd-web-files-{}", partial_name(0));
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        // macOS: the temporary folder is behind a link.
        Self(dir.canonicalize().unwrap())
    }

    fn received(&self) -> PathBuf {
        self.0.join(ROOT).join(IN)
    }

    /// Names in `Received` but for `.partial`, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut all = list(&self.received());
        all.retain(|n| n != PARTIAL);
        all
    }

    pub fn partials(&self) -> Vec<String> {
        list(&self.received().join(PARTIAL))
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.received().join(name)).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn list(dir: &Path) -> Vec<String> {
    let Ok(all) = std::fs::read_dir(dir) else {
        return vec![];
    };
    let mut all: Vec<_> = all
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    all.sort();
    all
}

fn plenty(_: &Folders) -> std::io::Result<u64> {
    Ok(1 << 40)
}

type Out = Rc<RefCell<Vec<QrdWebFile>>>;
type TestStore = Store<Box<dyn FnMut(QrdWebFile)>, Box<dyn FnMut(Shown)>>;

fn store(home: Option<PathBuf>) -> (TestStore, Out, Rc<RefCell<Vec<Shown>>>) {
    let (out, shown) = (Out::default(), Rc::new(RefCell::new(vec![])));
    let (o, s) = (out.clone(), shown.clone());
    let mut store: TestStore = Store::new(
        home,
        Box::new(move |m| o.borrow_mut().push(m)),
        Box::new(move |j| s.borrow_mut().push(j)),
    );
    store.free = plenty;
    store.fetching = true;
    (store, out, shown)
}

pub fn offer(id: u32, name: &str, size: u64) -> QrdWebFile {
    of(qrd_web_file::Union::Offer(QrdWebFileOffer {
        id,
        name: name.to_owned(),
        size,
        ..Default::default()
    }))
}

pub fn data(id: u32, offset: u64, data: &[u8]) -> QrdWebFile {
    of(qrd_web_file::Union::Data(QrdWebFileData {
        id,
        offset,
        data: data.to_vec().into(),
        ..Default::default()
    }))
}

pub fn cancel(id: u32) -> QrdWebFile {
    of(qrd_web_file::Union::Cancel(id))
}

/// The last error said about any file, whether as an answer or at the end; "" is success.
fn last(out: &Out) -> String {
    match out.borrow().last().and_then(|m| m.union.clone()) {
        Some(qrd_web_file::Union::Answer(a)) => a.error,
        Some(qrd_web_file::Union::Done(d)) => d.error,
        m => panic!("{m:?}"),
    }
}

fn saved(out: &Out) -> String {
    match out.borrow().last().and_then(|m| m.union.clone()) {
        Some(qrd_web_file::Union::Done(d)) if d.error.is_empty() => d.saved_as,
        m => panic!("{m:?}"),
    }
}

/// One small file from the offer to the end.
fn put(s: &mut TestStore, name: &str, content: &[u8]) {
    s.handle(offer(1, name, content.len() as u64));
    if !content.is_empty() {
        s.handle(data(1, 0, content));
    }
}

#[test]
fn qrd_web_files_arrive_whole() {
    let home = Home::new();
    let (mut s, out, shown) = store(Some(home.0.clone()));
    let content: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    s.handle(offer(7, "照片.jpg", content.len() as u64));
    let mut credit = WINDOW;
    for (i, block) in content.chunks(MAX_BLOCK).enumerate() {
        let offset = (i * MAX_BLOCK) as u64;
        assert!(offset + block.len() as u64 <= credit, "credit in time");
        assert!(home.names().is_empty(), "not there before all of it is");
        s.handle(data(7, offset, block));
        for m in out.borrow().iter() {
            if let Some(qrd_web_file::Union::Credit(c)) = &m.union {
                assert!(c.credit <= c.received + WINDOW && c.credit <= content.len() as u64);
                credit = c.credit;
            }
        }
    }
    assert_eq!(saved(&out), "照片.jpg");
    assert_eq!(home.read("照片.jpg"), content);
    assert!(home.partials().is_empty());
    let shown = shown.borrow();
    let end = shown.last().unwrap();
    assert!(end.done && end.moved == end.size && end.error.is_empty());

    // Nobody else can read it, nobody can run it, and it is marked.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.received().join("照片.jpg")), 0o600);
        for dir in [
            home.received(),
            home.0.join(ROOT),
            home.0.join(ROOT).join(OUT),
        ] {
            assert_eq!(mode(&dir), 0o700);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let r = std::process::Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(home.received().join("照片.jpg"))
            .output()
            .unwrap();
        let mark = String::from_utf8(r.stdout).unwrap();
        assert!(
            mark.starts_with("0081;") && mark.contains("QRDesk;"),
            "{mark}"
        );
    }
    #[cfg(windows)]
    {
        let mut stream = home.received().join("照片.jpg").into_os_string();
        stream.push(":Zone.Identifier");
        let mark = std::fs::read_to_string(stream).unwrap();
        assert!(mark.contains("ZoneId=3"), "{mark}");
    }
}

#[test]
fn qrd_web_files_empty_file() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    put(&mut s, "empty", b"");
    assert_eq!(saved(&out), "empty");
    assert!(home.read("empty").is_empty());
}

#[test]
fn qrd_web_files_never_replace_anything() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    for (name, want) in [
        ("a.txt", "a.txt"),
        ("a.txt", "a (1).txt"),
        // Another file on this system or the next.
        ("A.TXT", "A (2).TXT"),
        ("e\u{301}", "\u{e9}"),
        ("\u{e9}", "\u{e9} (1)"),
    ] {
        put(&mut s, name, want.as_bytes());
        assert_eq!(saved(&out), want);
    }
    assert_eq!(home.read("a.txt"), b"a.txt");
    // A folder, or a link that leads nowhere, holds its name as well.
    std::fs::create_dir(home.received().join("dir")).unwrap();
    put(&mut s, "dir", b"x");
    assert_eq!(saved(&out), "dir (1)");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(home.0.join("away"), home.received().join("link")).unwrap();
        put(&mut s, "link", b"x");
        assert_eq!(saved(&out), "link (1)");
        assert!(!home.0.join("away").exists());
    }
}

#[test]
fn qrd_web_files_give_up_after_999_of_a_name() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    put(&mut s, "a", b"x");
    for n in 1..=MAX_SAME_NAME {
        std::fs::write(home.received().join(format!("a ({n})")), b"").unwrap();
    }
    put(&mut s, "a", b"x");
    assert_eq!(last(&out), error::FAILED);
    assert!(home.partials().is_empty());
}

/// Taken between the look at the names and the rename: the system itself has to refuse.
#[test]
fn qrd_web_files_publish_refuses_a_taken_name() {
    let home = Home::new();
    let folders = Folders::open(&home.0, true).unwrap();
    std::fs::write(home.received().join("a"), b"old").unwrap();
    let mut t = Temporary::new(folders).unwrap();
    t.write(b"new").unwrap();
    let f = t.file.as_ref().unwrap();
    assert!(!t.folders.publish(&t.name, f, "a").unwrap());
    assert_eq!(home.read("a"), b"old");
    // Paths are no names, not even here.
    for path in ["../a", "a/b", "..", ""] {
        assert!(t.folders.publish(&t.name, f, path).is_err());
    }
    drop(t);
    assert!(home.partials().is_empty());
}

#[test]
fn qrd_web_files_temporary_file_that_was_replaced() {
    let home = Home::new();
    let mut t = Temporary::new(Folders::open(&home.0, true).unwrap()).unwrap();
    t.write(b"ours").unwrap();
    let there = home.received().join(PARTIAL).join(&t.name);
    std::fs::rename(&there, home.0.join("aside")).unwrap();
    std::fs::write(&there, b"theirs").unwrap();
    assert!(t.publish("a", || false).is_err());
    assert!(home.names().is_empty());
}

#[test]
fn qrd_web_files_offers_refused() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    for bad in ["../x", "a/b", "..\\..\\x", "", "..", "a\0"] {
        s.handle(offer(1, bad, 1));
        assert_eq!(last(&out), error::BAD_NAME, "{bad:?}");
    }
    for size in [MAX_UPLOAD + 1, 1 << 63, u64::MAX] {
        s.handle(offer(1, "a", size));
        assert_eq!(last(&out), error::TOO_BIG);
    }
    // One at a time.
    s.handle(offer(1, "a", 10));
    assert_eq!(last(&out), "");
    s.handle(offer(2, "b", 10));
    assert_eq!(last(&out), error::BUSY);
    s.handle(cancel(1));
    assert_eq!(last(&out), error::CANCELLED);

    fn little(_: &Folders) -> std::io::Result<u64> {
        Ok(RESERVE + 9)
    }
    fn unknown(_: &Folders) -> std::io::Result<u64> {
        Err(std::io::ErrorKind::Other.into())
    }
    s.free = little;
    s.handle(offer(3, "a", 10));
    assert_eq!(last(&out), error::NO_SPACE);
    s.handle(offer(3, "a", 9));
    assert_eq!(last(&out), "");
    s.handle(cancel(3));
    s.free = unknown;
    s.handle(offer(3, "a", 1));
    assert_eq!(last(&out), error::NO_SPACE);
    assert!(home.names().is_empty() && home.partials().is_empty());

    // Nobody is signed in, or this process is not the user's.
    let (mut s, out, _) = store(None);
    s.handle(offer(1, "a", 1));
    assert_eq!(last(&out), error::NO_USER);
}

#[test]
fn qrd_web_files_data_that_does_not_fit() {
    let home = Home::new();
    let (mut s, out, shown) = store(Some(home.0.clone()));
    let big = vec![0; MAX_BLOCK + 1];
    let cases: [(&str, u64, Vec<QrdWebFile>); 8] = [
        ("a gap", 10, vec![data(1, 0, b"abc"), data(1, 4, b"e")]),
        ("again", 10, vec![data(1, 0, b"abc"), data(1, 0, b"abc")]),
        ("overlap", 10, vec![data(1, 0, b"abc"), data(1, 2, b"cd")]),
        ("not from the start", 10, vec![data(1, 1, b"b")]),
        ("more than said", 3, vec![data(1, 0, b"abcd")]),
        ("nothing", 3, vec![data(1, 0, b"")]),
        ("too much at once", 1 << 20, vec![data(1, 0, &big)]),
        ("far away", 10, vec![data(1, u64::MAX, b"ab")]),
    ];
    for (why, size, all) in cases {
        s.handle(offer(1, "a", size));
        assert_eq!(last(&out), "", "{why}");
        all.into_iter().for_each(|m| s.handle(m));
        assert_eq!(last(&out), error::BAD_DATA, "{why}");
        assert_eq!(shown.borrow().last().unwrap().error, error::BAD_DATA);
        assert!(home.partials().is_empty(), "{why}");
        // What still comes of it changes nothing.
        let n = out.borrow().len();
        s.handle(data(1, 0, b"abc"));
        assert_eq!(out.borrow().len(), n);
    }
    // Without an offer.
    let n = out.borrow().len();
    s.handle(data(9, 0, b"abc"));
    assert_eq!(out.borrow().len(), n);
    assert!(home.names().is_empty());
}

#[test]
fn qrd_web_files_disk_fills_up_meanwhile() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    let block = vec![1u8; MAX_BLOCK];
    s.handle(offer(1, "a", 2 * RECHECK));
    s.free = |_| Ok(RESERVE);
    for i in 0..(RECHECK / MAX_BLOCK as u64 + 1) {
        s.handle(data(1, i * MAX_BLOCK as u64, &block));
    }
    assert_eq!(last(&out), error::NO_SPACE);
    assert!(home.partials().is_empty());
}

/// Any of the folders may have been replaced by a link beforehand.
#[cfg(unix)]
#[test]
fn qrd_web_files_folders_that_are_links() {
    for link in [
        ROOT.to_owned(),
        format!("{ROOT}/{IN}"),
        format!("{ROOT}/{OUT}"),
        format!("{ROOT}/{IN}/{PARTIAL}"),
    ] {
        let (home, away) = (Home::new(), Home::new());
        let at = home.0.join(&link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&away.0, &at).unwrap();
        let (mut s, out, _) = store(Some(home.0.clone()));
        s.handle(offer(1, "a", 1));
        assert_eq!(last(&out), error::FAILED, "{link}");
        assert!(list(&away.0).is_empty(), "{link}");
    }
    // Nor a file.
    let home = Home::new();
    std::fs::write(home.0.join(ROOT), b"").unwrap();
    assert!(Folders::open(&home.0, true).is_err());
}

/// The same with junctions, which need no rights to make.
#[cfg(windows)]
#[test]
fn qrd_web_files_folders_that_are_links() {
    for link in [
        PathBuf::from(ROOT),
        Path::new(ROOT).join(IN),
        Path::new(ROOT).join(OUT),
        Path::new(ROOT).join(IN).join(PARTIAL),
    ] {
        let (home, away) = (Home::new(), Home::new());
        let at = home.0.join(&link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        let plain = |p: &Path| p.to_string_lossy().trim_start_matches(r"\\?\").to_owned();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J", &plain(&at), &plain(&away.0)])
            .status()
            .unwrap();
        assert!(made.success());
        let (mut s, out, _) = store(Some(home.0.clone()));
        s.handle(offer(1, "a", 1));
        assert_eq!(last(&out), error::FAILED, "{link:?}");
        assert!(list(&away.0).is_empty(), "{link:?}");
        std::fs::remove_dir(&at).ok();
    }
}

#[cfg(unix)]
#[test]
fn qrd_web_files_folders_are_made_private() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    let root = home.0.join(ROOT);
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    Folders::open(&home.0, true).unwrap();
    let mode = std::fs::metadata(&root).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn qrd_web_files_leftovers() {
    const DAY: i64 = 24 * 3600;
    let home = Home::new();
    let folders = Folders::open(&home.0, true).unwrap();
    let now = 1_800_000_000;
    let old = partial_name(now - DAY - 1);
    let future = partial_name(now + DAY + 1);
    let mut keep = vec![
        partial_name(now - DAY),
        partial_name(now),
        "notes.part".to_owned(),
        "qrd-1-2.part".to_owned(),
        old.replace(".part", ".txt"),
    ];
    for n in keep.iter().chain([&old, &future]) {
        std::fs::write(home.received().join(PARTIAL).join(n), b"").unwrap();
    }
    remove_leftovers(&folders, now);
    keep.sort();
    assert_eq!(home.partials(), keep);
}

fn keeper(
    home: &Home,
) -> (
    Keeper,
    hbb_common::tokio::sync::mpsc::UnboundedReceiver<Data>,
) {
    let (tx, rx) = unbounded_channel();
    let home = Some(home.0.clone());
    (Keeper::with_home(5, home, tx, |_| {}, plenty, true), rx)
}

async fn next(rx: &mut hbb_common::tokio::sync::mpsc::UnboundedReceiver<Data>) -> QrdWebFile {
    match hbb_common::timeout(5000, rx.recv()).await.unwrap() {
        Some(Data::QrdWebFs { head, data, .. }) => from_ipc(&head, data).unwrap(),
        m => panic!("{m:?}"),
    }
}

#[tokio::test]
async fn qrd_web_files_keeper_leaves_nothing_behind() {
    let home = Home::new();
    let (k, mut rx) = keeper(&home);
    assert!(k.take(offer(1, "a", 100)) && k.take(data(1, 0, b"abc")));
    assert_eq!(next(&mut rx).await.answer().credit, 100);
    assert_eq!(home.partials().len(), 1);
    k.stop().await;
    assert!(home.names().is_empty() && home.partials().is_empty());

    // Taken away in one piece with the connection.
    let (k, mut rx) = keeper(&home);
    k.take(offer(1, "a", 100));
    next(&mut rx).await;
    drop(k);
    assert_eq!(next(&mut rx).await.done().error, error::CANCELLED);
    assert!(home.partials().is_empty());
}

#[tokio::test]
async fn qrd_web_files_keeper_does_not_pile_up_data() {
    let home = Home::new();
    let (k, _rx) = keeper(&home);
    k.queued.store(MAX_QUEUED, Ordering::SeqCst);
    assert!(!k.take(offer(1, "a", 1)));
}

#[test]
fn qrd_web_files_content_is_not_in_the_json() {
    let m = data(3, 9, &[7; 1000]);
    let Data::QrdWebFs { head, data, raw } = to_ipc(m.clone()) else {
        panic!();
    };
    assert!(raw && head.len() < 50 && data.len() == 1000);
    assert_eq!(from_ipc(&head, data.clone()), Some(m));
    let json = serde_json::to_string(&Data::QrdWebFs { head, data, raw }).unwrap();
    assert!(json.len() < 200, "{json}");
    let Data::QrdWebFs { raw, .. } = to_ipc(cancel(1)) else {
        panic!();
    };
    assert!(!raw);
}

#[test]
fn qrd_web_files_folder_is_opened_once_in_five_seconds() {
    let last = Mutex::new(None);
    let t = Instant::now();
    assert!(may_open(&last, t));
    assert!(!may_open(&last, t + Duration::from_millis(4999)));
    assert!(may_open(&last, t + Duration::from_secs(5)));
}

#[test]
fn qrd_web_files_name_in_the_window() {
    let s = Shown {
        number: 2,
        name: "a\u{202e}b\n".to_owned(),
        size: 5,
        moved: 3,
        ..Default::default()
    };
    let v: serde_json::Value = serde_json::from_str(&s.json(9)).unwrap();
    assert_eq!(v[0]["dataSource"], "a_b_");
    assert_eq!(
        (v[0]["connId"].as_i64(), v[0]["id"].as_i64()),
        (Some(9), Some(2))
    );
}

/// Content goes beside the JSON, whatever is in it, and what follows is still understood.
#[tokio::test]
async fn qrd_web_files_content_between_the_processes() {
    use crate::ipc::ConnectionTmpl;
    let (a, b) = tokio::io::duplex(4 * MAX_BLOCK);
    let (mut a, mut b) = (ConnectionTmpl::new(a), ConnectionTmpl::new(b));
    let block = data(3, 60, &[0xff, b'{', 0, b'"', 0x80]);
    let sent = [block.clone(), data(3, 65, b""), cancel(3), block];
    for m in &sent {
        send_ipc(&mut a, to_ipc(m.clone())).await.unwrap();
    }
    for want in sent {
        let Some(Data::QrdWebFs { head, raw, .. }) = b.next_timeout(1000).await.unwrap() else {
            panic!("another message");
        };
        assert_eq!(raw, want.has_data());
        let content = match raw {
            true => b.next_raw().await.unwrap().freeze(),
            false => Default::default(),
        };
        assert_eq!(from_ipc(&head, content), Some(want));
    }
}

// ---- to the browser ----

impl Home {
    fn outgoing(&self) -> PathBuf {
        let dir = self.0.join(ROOT).join(OUT);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put_out(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.outgoing().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }
}

pub fn get(id: u32, key: u32) -> QrdWebFile {
    of(qrd_web_file::Union::Get(QrdWebFileGet {
        id,
        key,
        ..Default::default()
    }))
}

pub fn credit(id: u32, received: u64, credit: u64) -> QrdWebFile {
    of(qrd_web_file::Union::Credit(QrdWebFileCredit {
        id,
        received,
        credit,
        ..Default::default()
    }))
}

fn listed(s: &mut TestStore, out: &Out) -> QrdWebFileList {
    s.handle(of(qrd_web_file::Union::List(Default::default())));
    let list = out.borrow().last().unwrap().list().clone();
    assert_eq!(list.error, "");
    list
}

/// Everything of file 1, taken in small steps.
fn fetch_all(s: &mut TestStore, out: &Out, size: u64) -> Vec<u8> {
    let mut got = vec![];
    loop {
        let from = out.borrow().len();
        let at = got.len() as u64;
        s.handle(credit(1, at, size.min(at + 100_000)));
        for m in &out.borrow()[from..] {
            assert_eq!((m.data().id, m.data().offset), (1, got.len() as u64));
            assert!(m.data().data.len() <= MAX_BLOCK);
            got.extend_from_slice(&m.data().data);
        }
        if at == size {
            return got;
        }
    }
}

#[test]
fn qrd_web_files_fetched_whole() {
    let home = Home::new();
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let path = home.put_out("e\u{301}.bin", &content);
    home.put_out("empty", b"");
    let (mut s, out, shown) = store(Some(home.0.clone()));
    let list = listed(&mut s, &out);
    assert_eq!((list.entries.len(), list.skipped), (2, 0));
    for (name, content) in [("\u{e9}.bin", &content[..]), ("empty", b"")] {
        let e = list.entries.iter().find(|e| e.name == name).unwrap();
        assert_eq!(e.size, content.len() as u64);
        s.handle(get(1, e.key));
        let a = out.borrow().last().unwrap().answer().clone();
        assert_eq!((&a.name[..], a.size, &a.error[..]), (name, e.size, ""));
        assert!(fetch_all(&mut s, &out, e.size) == content);
        let end = shown.borrow().last().unwrap().clone();
        assert!(end.done && end.to_browser && end.moved == end.size);
        assert!(s.download.is_none());
    }
    // It stays where it is.
    assert!(std::fs::read(path).unwrap() == content);
}

#[test]
fn qrd_web_files_list_leaves_out_what_is_no_plain_file() {
    let home = Home::new();
    let dir = home.outgoing();
    std::fs::create_dir(dir.join("folder")).unwrap();
    let two = home.put_out("two names", b"x");
    std::fs::hard_link(&two, home.0.join("elsewhere")).unwrap();
    home.put_out(".hidden", b"x");
    let mut skipped = 3;
    #[cfg(unix)]
    {
        std::fs::write(home.0.join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(home.0.join("secret"), dir.join("link")).unwrap();
        home.put_out("a:b", b"x");
        home.put_out("new\nline", b"x");
        let pipe = std::ffi::CString::new(dir.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: the path ends with a zero.
        // 安全说明：路径以零结尾。
        assert_eq!(unsafe { hbb_common::libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        skipped += 4;
    }
    // Nobody put these there.
    home.put_out(".DS_Store", b"x");
    home.put_out("desktop.ini", b"x");
    home.put_out("good", b"x");
    let (mut s, out, _) = store(Some(home.0.clone()));
    let list = listed(&mut s, &out);
    let names: Vec<_> = list.entries.iter().map(|e| &e.name[..]).collect();
    assert_eq!((names, list.skipped), (vec!["good"], skipped));
}

#[test]
fn qrd_web_files_list_is_the_newest_200() {
    let home = Home::new();
    for i in 0..205u64 {
        let f = File::create(home.outgoing().join(format!("{i}"))).unwrap();
        let at = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + i);
        f.set_modified(at).unwrap();
    }
    let (mut s, out, _) = store(Some(home.0.clone()));
    let list = listed(&mut s, &out);
    assert_eq!((list.entries.len(), list.skipped), (200, 5));
    assert_eq!(
        (&list.entries[0].name[..], &list.entries[199].name[..]),
        ("204", "5")
    );
    let keys: HashSet<_> = list.entries.iter().map(|e| e.key).collect();
    assert_eq!(keys.len(), 200);
}

/// Doc 71 §6.14 (11).
#[test]
fn qrd_web_files_only_what_was_listed_and_is_still_the_same() {
    let home = Home::new();
    let path = home.put_out("a", b"abc");
    let (mut s, out, _) = store(Some(home.0.clone()));
    let old = listed(&mut s, &out).entries[0].key;
    let key = listed(&mut s, &out).entries[0].key;
    assert_ne!(old, key);
    for bad in [0, 1, key.wrapping_add(1), old] {
        s.handle(get(1, bad));
        assert_eq!(last(&out), error::CHANGED);
    }
    // Another connection has no list.
    let (mut other, other_out, _) = store(Some(home.0.clone()));
    other.handle(get(1, key));
    assert_eq!(last(&other_out), error::CHANGED);

    let changed = |s: &mut TestStore, what: &str, f: &dyn Fn()| {
        std::fs::remove_file(&path).ok();
        std::fs::write(&path, b"abc").unwrap();
        let key = listed(s, &out).entries[0].key;
        f();
        s.handle(get(1, key));
        assert_eq!(last(&out), error::CHANGED, "{what}");
        assert!(s.download.is_none());
        std::fs::remove_dir(&path).ok();
    };
    changed(&mut s, "gone", &|| std::fs::remove_file(&path).unwrap());
    changed(&mut s, "longer", &|| {
        std::fs::write(&path, b"abcd").unwrap()
    });
    changed(&mut s, "touched", &|| {
        let f = File::options().write(true).open(&path).unwrap();
        f.set_modified(std::time::UNIX_EPOCH).unwrap();
    });
    changed(&mut s, "another file with the same looks", &|| {
        let at = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::rename(&path, home.0.join("aside")).unwrap();
        std::fs::write(&path, b"xyz").unwrap();
        let f = File::options().write(true).open(&path).unwrap();
        f.set_modified(at).unwrap();
    });
    changed(&mut s, "a second name", &|| {
        std::fs::hard_link(&path, home.0.join("second")).unwrap();
    });
    changed(&mut s, "a folder", &|| {
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
    });
    #[cfg(unix)]
    {
        changed(&mut s, "a link", &|| {
            let away = home.0.join("moved");
            std::fs::rename(&path, &away).unwrap();
            std::os::unix::fs::symlink(&away, &path).unwrap();
        });
        // This must not wait for somebody to write into it.
        changed(&mut s, "a pipe", &|| {
            std::fs::remove_file(&path).unwrap();
            let p = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: the path ends with a zero.
            // 安全说明：路径以零结尾。
            assert_eq!(unsafe { hbb_common::libc::mkfifo(p.as_ptr(), 0o600) }, 0);
        });
    }
}

#[test]
fn qrd_web_files_fetch_limits() {
    let home = Home::new();
    let path = home.put_out("a", &[7; 200_000]);
    let big = File::create(home.outgoing().join("big")).unwrap();
    big.set_len(MAX_DOWNLOAD + 1).unwrap();
    let (mut s, out, shown) = store(Some(home.0.clone()));
    let list = listed(&mut s, &out);
    let key = |name: &str| list.entries.iter().find(|e| e.name == name).unwrap().key;
    s.handle(get(1, key("big")));
    assert_eq!(last(&out), error::TOO_BIG);
    // One at a time, in either direction.
    s.handle(get(1, key("a")));
    s.handle(get(2, key("a")));
    assert_eq!(last(&out), error::BUSY);
    s.handle(offer(3, "b", 1));
    assert_eq!(last(&out), error::BUSY);
    s.handle(cancel(1));
    assert_eq!(last(&out), error::CANCELLED);
    assert_eq!(shown.borrow().last().unwrap().error, error::CANCELLED);
    s.handle(offer(3, "b", 1));
    s.handle(get(2, key("a")));
    assert_eq!(last(&out), error::BUSY);
    s.handle(cancel(3));
    // Credit beyond the file, beyond the window, or for more than was sent.
    for (received, c) in [(0, 200_001), (0, u64::MAX), (1, 10)] {
        s.handle(get(1, key("a")));
        s.handle(credit(1, received, c));
        assert_eq!(last(&out), error::BAD_DATA);
        assert!(s.download.is_none());
    }
    // Shorter meanwhile.
    s.handle(get(1, key("a")));
    s.handle(credit(1, 0, 10));
    let f = File::options().write(true).open(&path).unwrap();
    f.set_len(100_000).unwrap();
    s.handle(credit(1, 10, 200_000));
    assert_eq!(last(&out), error::CHANGED);

    // Longer meanwhile: only what was announced.
    let path = home.put_out("c", b"abc");
    let list = listed(&mut s, &out);
    let c = list.entries.iter().find(|e| e.name == "c").unwrap();
    s.handle(get(1, c.key));
    std::fs::write(&path, b"abcdef").unwrap();
    assert_eq!(fetch_all(&mut s, &out, 3), b"abc");

    let (mut s, out, _) = store(None);
    s.handle(of(qrd_web_file::Union::List(Default::default())));
    assert_eq!(out.borrow().last().unwrap().list().error, error::NO_USER);
    s.handle(get(1, 1));
    assert_eq!(last(&out), error::NO_USER);
}

/// As in this version, see [`FETCHING`].
#[test]
fn qrd_web_files_nothing_is_fetched_while_that_is_off() {
    let home = Home::new();
    home.put_out("a", b"x");
    let (mut s, out, _) = store(Some(home.0.clone()));
    let key = listed(&mut s, &out).entries[0].key;
    s.fetching = false;
    s.handle(of(qrd_web_file::Union::List(Default::default())));
    assert_eq!(out.borrow().last().unwrap().list().error, error::OFF);
    s.handle(get(1, key));
    assert_eq!(last(&out), error::OFF);
    // Nor is there a folder for it, but files still arrive.
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    s.fetching = false;
    put(&mut s, "a", b"x");
    assert_eq!(saved(&out), "a");
    assert_eq!(list(&home.0.join(ROOT)), [IN]);
}

/// Given up while the last of it was being written: it is not saved after all.
#[test]
fn qrd_web_files_given_up_before_it_has_its_name() {
    let home = Home::new();
    let (mut s, out, _) = store(Some(home.0.clone()));
    s.given_up = Box::new(|id| id <= 1);
    put(&mut s, "a", b"x");
    assert_eq!(last(&out), error::CANCELLED);
    assert!(home.names().is_empty() && home.partials().is_empty());
    s.handle(offer(2, "b", 0));
    assert_eq!(saved(&out), "b");
}

#[test]
fn qrd_web_files_answers_instead_of_another_users_manager() {
    let no = |m: QrdWebFile| {
        let Data::QrdWebFs { head, .. } = to_ipc(m) else {
            panic!();
        };
        no_user(&head).map(|d| match d {
            Data::QrdWebFs { head, .. } => from_ipc(&head, Default::default()).unwrap(),
            d => panic!("{d:?}"),
        })
    };
    assert_eq!(no(offer(3, "a", 1)), Some(answer(3, error::NO_USER, 0)));
    assert_eq!(no(get(4, 1)), Some(answer(4, error::NO_USER, 0)));
    let list = no(of(qrd_web_file::Union::List(Default::default()))).unwrap();
    assert_eq!(list.list().error, error::NO_USER);
    let folder = of(qrd_web_file::Union::OpenFolder(Default::default()));
    for m in [data(3, 0, b"x"), cancel(3), folder] {
        assert_eq!(no(m), None);
    }
}
