//! Doc 89e §2: files dropped into the picture, from the session here to the folder over there. Both
//! ends are the real ones; only the login and the way between `--server` and its window are left
//! out.

use super::*;
use crate::{flutter::FlutterHandler, ipc, ui_cm_interface::handle_fs};
use hbb_common::tcp::FramedStream;
use std::sync::Mutex;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = format!("qrd-drop-{}", hbb_common::rand::random::<u64>());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(dir.join("from")).unwrap();
        std::fs::create_dir_all(dir.join("dl")).unwrap();
        Self(dir)
    }

    /// Makes a file on this side.
    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join("from").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn there(&self, name: &str) -> PathBuf {
        self.0.join("dl").join(name)
    }

    fn put(&self, name: &str, text: &str) {
        std::fs::write(self.there(name), text).unwrap();
    }

    fn text(&self, name: &str) -> String {
        std::fs::read_to_string(self.there(name)).unwrap_or_else(|e| format!("{name}: {e}"))
    }

    /// Everything in the folder over there.
    fn names(&self) -> Vec<String> {
        let dir = self.0.join("dl");
        let files = fs::get_recursive_files(&dir.to_string_lossy(), true).unwrap();
        let mut names: Vec<_> = files.iter().map(|f| f.name.replace('\\', "/")).collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// What the host said, and when to do something to it.
#[derive(Default)]
struct Seen {
    renamed: Vec<String>,
    errors: Vec<String>,
    done: Vec<i32>,
    cancelled: Vec<i32>,
    /// Before the block of this job is written.
    before_block: Option<(i32, Box<dyn FnOnce() + Send>)>,
    /// The host is gone after this many blocks.
    blocks_left: Option<usize>,
}

/// As `drop_owner` in `connection.rs`, the same in every connection of a job. With the folder of the
/// test in it: tests run at the same time.
fn owner_of(owner: Option<&str>, path: &str, id: i32) -> String {
    let test = path.split(['/', '\\']).find(|p| p.starts_with("qrd-drop-"));
    owner
        .map(|o| format!("{o} {} {id}", test.unwrap_or_default()))
        .unwrap_or_default()
}

/// `--server` and its window: `owner` as `Connection::qrd_drop_owner`, or none for an older host.
async fn host(mut stream: Stream, owner: Option<&'static str>, seen: Arc<Mutex<Seen>>) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut jobs = vec![];
    while let Some(Ok(bytes)) = stream.next().await {
        let msg = Message::parse_from_bytes(&bytes).unwrap();
        let fs = match msg.union {
            Some(message::Union::FileAction(a)) => match a.union {
                Some(file_action::Union::Receive(r)) => ipc::FS::NewWrite {
                    qrd_keep: owner_of(owner, &r.path, r.id),
                    path: r.path,
                    id: r.id,
                    file_num: r.file_num,
                    files: r
                        .files
                        .into_iter()
                        .map(|f| (f.name, f.modified_time))
                        .collect(),
                    overwrite_detection: true,
                    total_size: r.total_size,
                    conn_id: 1,
                },
                Some(file_action::Union::Cancel(c)) => {
                    seen.lock().unwrap().cancelled.push(c.id);
                    ipc::FS::CancelWrite { id: c.id }
                }
                Some(file_action::Union::SendConfirm(c)) => {
                    ipc::FS::SendConfirm(c.write_to_bytes().unwrap())
                }
                _ => continue,
            },
            Some(message::Union::FileResponse(r)) => match r.union {
                Some(file_response::Union::Block(b)) => {
                    let act = {
                        let mut seen = seen.lock().unwrap();
                        if let Some(n) = seen.blocks_left.as_mut() {
                            if *n == 0 {
                                return;
                            }
                            *n -= 1;
                        }
                        let now = matches!(&seen.before_block, Some((id, _)) if *id == b.id);
                        now.then(|| seen.before_block.take()).flatten()
                    };
                    if let Some((_, act)) = act {
                        act();
                    }
                    ipc::FS::WriteBlock {
                        id: b.id,
                        file_num: b.file_num,
                        data: b.data,
                        compressed: b.compressed,
                    }
                }
                Some(file_response::Union::Done(d)) => ipc::FS::WriteDone {
                    id: d.id,
                    file_num: d.file_num,
                },
                Some(file_response::Union::Digest(d)) => ipc::FS::CheckDigest {
                    id: d.id,
                    file_num: d.file_num,
                    file_size: d.file_size,
                    last_modified: d.last_modified,
                    is_upload: true,
                    is_resume: d.is_resume,
                },
                Some(file_response::Union::Error(e)) => ipc::FS::WriteError {
                    id: e.id,
                    file_num: e.file_num,
                    err: e.error,
                },
                _ => continue,
            },
            _ => continue,
        };
        handle_fs(fs, &mut jobs, &mut vec![], &tx, None, 1).await;
        while let Ok(ipc::Data::RawMessage(bytes)) = rx.try_recv() {
            let msg = Message::parse_from_bytes(&bytes).unwrap();
            {
                let mut seen = seen.lock().unwrap();
                match &msg.file_response().union {
                    Some(file_response::Union::QrdRenamed(r)) => seen.renamed.push(r.name.clone()),
                    Some(file_response::Union::Error(e)) => seen.errors.push(e.error.clone()),
                    Some(file_response::Union::Done(d)) => seen.done.push(d.id),
                    _ => {}
                }
            }
            stream.send(&msg).await.ok();
        }
    }
}

struct Pair {
    remote: Remote<FlutterHandler>,
    peer: Stream,
    host: hbb_common::tokio::task::JoinHandle<()>,
    seen: Arc<Mutex<Seen>>,
    most_open: usize,
}

impl Pair {
    async fn new(owner: Option<&'static str>, platform: &str) -> Self {
        let listener = hbb_common::tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = hbb_common::tokio::net::TcpStream::connect(addr)
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let host = hbb_common::tokio::spawn(host(
            Stream::Tcp(FramedStream::from(server, addr)),
            owner,
            seen.clone(),
        ));
        let handler = Session::<FlutterHandler>::default();
        {
            let mut lc = handler.lc.write().unwrap();
            lc.qrd_set_drop();
            lc.version = hbb_common::get_version_number("1.4.0");
        }
        handler.lc.write().unwrap().config.info.platform = platform.to_owned();
        let (tx, rx) = mpsc::unbounded_channel();
        let mut s = Self {
            remote: Remote::new(handler, rx, tx),
            peer: Stream::Tcp(FramedStream::from(client, addr)),
            host,
            seen,
            most_open: 0,
        };
        s.remote.is_connected = true;
        // The answer to the login.
        let mut dir = Message::new();
        dir.mut_file_response().set_dir(FileDirectory {
            path: "/dl".to_owned(),
            qrd_downloads: owner.is_some(),
            ..Default::default()
        });
        s.peer_says(&dir).await;
        s
    }

    async fn peer_says(&mut self, msg: &Message) {
        let bytes = msg.write_to_bytes().unwrap();
        self.remote
            .handle_msg_from_peer(&bytes, &mut self.peer)
            .await;
    }

    async fn ask(&mut self, data: Data) {
        self.remote.handle_msg_from_ui(data, &mut self.peer).await;
    }

    async fn send(&mut self, id: i32, from: &str, to: PathBuf) {
        let to = to.to_string_lossy().into_owned();
        self.ask(Data::SendFiles((
            id,
            fs::JobType::Generic,
            from.to_owned(),
            to,
            0,
            true,
            false,
        )))
        .await;
    }

    async fn resume(&mut self, id: i32, from: &str, to: PathBuf, file_num: i32) {
        let to = to.to_string_lossy().into_owned();
        self.ask(Data::AddJob((
            id,
            fs::JobType::Generic,
            from.to_owned(),
            to,
            file_num,
            true,
            false,
        )))
        .await;
        self.ask(Data::ResumeJob((id, false))).await;
    }

    /// As the loop does, until there is nothing more to do or the host is gone.
    async fn run(&mut self) {
        let mut quiet = 0;
        while quiet < 300 {
            let jobs = &mut self.remote.read_jobs;
            if !jobs.is_empty() && fs::handle_read_jobs(jobs, &mut self.peer).await.is_err() {
                return;
            }
            let open = jobs.iter().filter(|j| j.qrd_is_open()).count();
            self.most_open = self.most_open.max(open);
            match self.peer.next_timeout(1).await {
                Some(Ok(bytes)) => {
                    quiet = 0;
                    let peer = &mut self.peer;
                    self.remote.handle_msg_from_peer(&bytes, peer).await;
                }
                Some(Err(_)) => return,
                None if self.host.is_finished() => return,
                None => quiet += 1,
            }
        }
    }

    fn seen<T>(&self, get: impl FnOnce(&Seen) -> T) -> T {
        get(&self.seen.lock().unwrap())
    }
}

const NEW: Option<&str> = Some("me");

/// Review M1, first line of the table: somebody saves a file while the ones before it are sent.
#[tokio::test]
async fn qrd_drop_keeps_a_file_that_appears_while_others_are_sent() {
    let dir = TempDir::new();
    let (a, b) = (dir.file("big.bin", "big"), dir.file("report.txt", "mine"));
    let mut s = Pair::new(NEW, "Linux").await;
    s.send(1, &a, dir.there("big.bin")).await;
    s.send(2, &b, dir.there("report.txt")).await;
    let theirs = dir.there("report.txt");
    s.seen.lock().unwrap().before_block = Some((
        1,
        Box::new(move || std::fs::write(theirs, "theirs").unwrap()),
    ));
    s.run().await;
    assert_eq!(dir.text("report.txt"), "theirs");
    assert_eq!(dir.text("report (1).txt"), "mine");
    assert_eq!(dir.names(), ["big.bin", "report (1).txt", "report.txt"]);
    assert_eq!(s.seen(|s| s.renamed.clone()), ["report (1).txt"]);
    assert_eq!(s.seen(|s| s.done.clone()), [1, 2]);
}

/// The last moment: the name is taken when the data is there already.
#[tokio::test]
async fn qrd_drop_keeps_a_file_that_appears_before_the_last_step() {
    let dir = TempDir::new();
    let a = dir.file("a.txt", &"mine".repeat(100_000));
    let mut s = Pair::new(NEW, "Linux").await;
    s.send(1, &a, dir.there("a.txt")).await;
    let theirs = dir.there("a.txt");
    s.seen.lock().unwrap().before_block = Some((
        1,
        Box::new(move || {
            // After the first block, which makes the part.
            std::thread::spawn(move || {
                while !Path::new(&format!("{}.download", theirs.display())).exists() {
                    std::thread::yield_now();
                }
                std::fs::write(theirs, "theirs").unwrap();
            });
        }),
    ));
    s.run().await;
    assert_eq!(dir.text("a.txt"), "theirs");
    assert_eq!(dir.text("a (1).txt").len(), 400_000);
    assert_eq!(dir.names(), ["a (1).txt", "a.txt"]);
}

/// Second line: the connection is lost in the middle, and somebody saves a file before it is back.
#[tokio::test]
async fn qrd_drop_keeps_a_file_that_appears_while_disconnected() {
    let dir = TempDir::new();
    let text: String = (0..60_000).map(|i| format!("{i:06}")).collect();
    let r = dir.file("r.bin", &text);
    let mut s = Pair::new(NEW, "Linux").await;
    s.seen.lock().unwrap().blocks_left = Some(1);
    s.send(1, &r, dir.there("r.bin")).await;
    s.run().await;
    assert_eq!(dir.names(), ["r.bin.digest", "r.bin.download"]);
    dir.put("r.bin", "theirs");
    // Somebody else's part must not be taken for ours either.
    dir.put("r (1).bin.download", "x");

    let mut s = Pair::new(NEW, "Linux").await;
    s.seen.lock().unwrap().before_block = None;
    s.resume(1, &r, dir.there("r.bin"), 0).await;
    s.run().await;
    assert_eq!(dir.text("r.bin"), "theirs");
    assert_eq!(dir.text("r (1).bin"), text);
    assert_eq!(dir.text("r (1).bin.download"), "x");
    assert_eq!(s.seen(|s| s.renamed.clone()), ["r (1).bin"]);
    assert_eq!(s.seen(|s| s.done.clone()), [1]);
}

/// Third line: on Windows and macOS the second one would write over the first.
#[tokio::test]
async fn qrd_drop_keeps_names_that_differ_in_case_only() {
    let dir = TempDir::new();
    let ignores_case = {
        dir.put("probe", "");
        dir.there("PROBE").exists()
    };
    std::fs::remove_file(dir.there("probe")).unwrap();
    let mut s = Pair::new(NEW, "Mac OS").await;
    let from = dir.0.join("from/two");
    if ignores_case {
        // This side cannot hold both, so the host gets them in two transfers.
        std::fs::create_dir_all(&from).unwrap();
        let (a, b) = (dir.file("1/A.txt", "upper"), dir.file("2/a.txt", "lower"));
        s.send(1, &a, dir.there("A.txt")).await;
        s.send(2, &b, dir.there("a.txt")).await;
    } else {
        dir.file("two/A.txt", "upper");
        dir.file("two/a.txt", "lower");
        s.send(1, &from.to_string_lossy(), dir.0.join("dl")).await;
    }
    s.run().await;
    let mut texts: Vec<_> = dir.names().iter().map(|n| dir.text(n)).collect();
    texts.sort();
    assert_eq!(texts, ["lower", "upper"]);
    assert_eq!(s.seen(|s| s.errors.len()), 0);

    // An older host would say "done" with one of them gone: it does not get them.
    if !ignores_case {
        let mut s = Pair::new(None, "Mac OS").await;
        s.send(1, &from.to_string_lossy(), dir.0.join("dl/old"))
            .await;
        assert!(s.remote.read_jobs.is_empty());
        let mut s = Pair::new(None, "Linux").await;
        s.send(1, &from.to_string_lossy(), dir.0.join("dl/old"))
            .await;
        assert_eq!(s.remote.read_jobs.len(), 1);
    }
}

/// Two windows, or two controllers, drop a file of the same name at the same time.
#[tokio::test]
async fn qrd_drop_from_two_sides_does_not_mix() {
    let dir = TempDir::new();
    let one = dir.file("1/x.bin", &"1".repeat(700_000));
    let two = dir.file("2/x.bin", &"2".repeat(700_000));
    let mut a = Pair::new(Some("a"), "Linux").await;
    let mut b = Pair::new(Some("b"), "Linux").await;
    a.send(1, &one, dir.there("x.bin")).await;
    b.send(1, &two, dir.there("x.bin")).await;
    hbb_common::tokio::join!(a.run(), b.run());
    assert_eq!(dir.names(), ["x (1).bin", "x.bin"]);
    for name in dir.names() {
        let text = dir.text(&name);
        let first = &text[..1];
        assert_eq!(text, first.repeat(700_000), "{name} is mixed");
    }
}

/// Cancelling a transfer that has not begun, or began beside another part, removes only its own.
#[tokio::test]
async fn qrd_drop_removes_only_its_own_parts() {
    let dir = TempDir::new();
    dir.put("a.bin.download", "part of somebody");
    dir.put("a.bin.digest", "{}");
    let a = dir.file("a.bin", &"x".repeat(1_000_000));
    let mut s = Pair::new(NEW, "Linux").await;
    s.send(1, &a, dir.there("a.bin")).await;
    s.ask(Data::CancelJob(1)).await;
    s.run().await;
    assert_eq!(dir.names(), ["a.bin.digest", "a.bin.download"]);
    s.send(2, &a, dir.there("a.bin")).await;
    let part = dir.there("a (1).bin.download");
    while !part.exists() {
        fs::handle_read_jobs(&mut s.remote.read_jobs, &mut s.peer)
            .await
            .unwrap();
        if let Some(Ok(bytes)) = s.peer.next_timeout(10).await {
            let peer = &mut s.peer;
            s.remote.handle_msg_from_peer(&bytes, peer).await;
        }
    }
    s.ask(Data::CancelJob(2)).await;
    s.run().await;
    assert_eq!(dir.names(), ["a.bin.digest", "a.bin.download"]);
    assert_eq!(dir.text("a.bin.download"), "part of somebody");
}

/// Review M2: only the one whose turn it is may hold a file open.
#[tokio::test]
async fn qrd_drop_of_many_files_opens_one_at_a_time() {
    let dir = TempDir::new();
    let mut s = Pair::new(NEW, "Linux").await;
    for id in 1..=400 {
        let name = format!("{id}.txt");
        let from = dir.file(&name, &name);
        s.send(id, &from, dir.there(&name)).await;
    }
    s.run().await;
    assert_eq!(s.seen(|s| s.done.len()), 400);
    assert_eq!(dir.names().len(), 400);
    assert_eq!(s.most_open, 1);
}

/// Review S10: one file that cannot be read does not stop the others, and is not forgotten.
#[cfg(unix)]
#[tokio::test]
async fn qrd_drop_of_a_folder_goes_on_after_a_bad_file() {
    let dir = TempDir::new();
    for name in ["a", "b", "c"] {
        dir.file(&format!("f/{name}"), name);
    }
    let from = dir.0.join("from/f").to_string_lossy().into_owned();
    let mut s = Pair::new(NEW, "Linux").await;
    s.send(1, &from, dir.there("f")).await;
    // Listed, and gone before its turn. The order is that of the folder.
    let gone = s.remote.read_jobs[0].files()[1].name.clone();
    std::fs::remove_file(dir.0.join("from/f").join(&gone)).unwrap();
    s.run().await;
    // Beside the finished files there is nothing else (doc 92a §4).
    let mut want = vec!["f/a", "f/b", "f/c"];
    want.retain(|n| *n != format!("f/{gone}"));
    assert_eq!(dir.names(), want);
    let errors = s.seen(|s| s.errors.clone());
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains(r#""failed":1"#) && errors[0].contains(r#""written":2"#));
    assert!(s.seen(|s| s.done.is_empty()));
    assert!(s.remote.read_jobs.is_empty());
}

/// Review S11: a host before b85 tells that the name is taken, and the loop has to act on it.
#[tokio::test]
async fn qrd_drop_stops_when_an_older_host_has_the_name() {
    let dir = TempDir::new();
    let a = dir.file("a.txt", "mine");
    dir.put("a.txt", "theirs");
    let mut s = Pair::new(None, "Linux").await;
    s.send(1, &a, dir.there("a.txt")).await;
    s.run().await;
    assert_eq!(dir.text("a.txt"), "theirs");
    assert_eq!(dir.names(), ["a.txt"]);
    assert!(s.remote.read_jobs.is_empty());
    assert_eq!(s.seen(|s| s.cancelled.clone()), [1]);
}

/// And with a part of ours from the last connection it goes on with that.
#[tokio::test]
async fn qrd_drop_goes_on_with_an_older_host() {
    let dir = TempDir::new();
    let text: String = (0..60_000).map(|i| format!("{i:06}")).collect();
    let r = dir.file("r.bin", &text);
    // Review R2: the folder of this drop is not there yet, the host makes it.
    let there = "QRDesk 2026-12-25 083012-417/r.bin";
    let mut s = Pair::new(None, "Linux").await;
    s.seen.lock().unwrap().blocks_left = Some(1);
    s.send(1, &r, dir.there(there)).await;
    s.run().await;
    let mut s = Pair::new(None, "Linux").await;
    s.resume(1, &r, dir.there(there), 0).await;
    s.run().await;
    assert_eq!(dir.text(there), text);
    assert_eq!(dir.names(), [there]);
}

/// Doc 92a §4, the ends that only `handle_fs` knows. Beside the finished file nothing is left, and the
/// job is forgotten: the same owner does not find its file again. Only a lost connection keeps that.
///
/// 文档 92a §4：只有 `handle_fs` 知道的几种结束。已传完的文件旁边什么也不留，任务也被忘掉：同一个 owner
/// 再来，认不出那个文件。只有断线时才记得。
#[tokio::test]
async fn qrd_drop_leaves_nothing_behind_however_it_ends() {
    let digest = |file_num| ipc::FS::CheckDigest {
        id: 1,
        file_num,
        file_size: 4,
        last_modified: 1_700_000_001,
        is_upload: true,
        is_resume: true,
    };
    let block = |file_num, data: &'static [u8]| ipc::FS::WriteBlock {
        id: 1,
        file_num,
        data: data.into(),
        compressed: false,
    };
    let cancel = || ipc::FS::CancelWrite { id: 1 };
    let done = || ipc::FS::WriteDone { id: 1, file_num: 2 };
    let error = |file_num| ipc::FS::WriteError {
        id: 1,
        file_num,
        err: "gone".to_owned(),
    };
    for (how, end, left) in [
        ("cancelled", vec![cancel()], vec!["a"]),
        ("done", vec![block(1, b"ta"), done()], vec!["a", "b"]),
        ("failed", vec![error(1), done()], vec!["a"]),
        ("lost", vec![], vec!["a", "b.digest", "b.download"]),
    ] {
        let dir = TempDir::new();
        let new = || {
            let path = dir.there("f").to_string_lossy().into_owned();
            ipc::FS::NewWrite {
                qrd_keep: owner_of(NEW, &path, 1),
                path,
                id: 1,
                file_num: 0,
                files: vec![("a".into(), 1_700_000_001), ("b".into(), 1_700_000_001)],
                overwrite_detection: true,
                total_size: 8,
                conn_id: 1,
            }
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut jobs = vec![];
        let mut steps = vec![new(), digest(0), block(0, b"data"), block(0, b"")];
        steps.extend([digest(1), block(1, b"da")]);
        steps.extend(end);
        for fs in steps {
            handle_fs(fs, &mut jobs, &mut vec![], &tx, None, 1).await;
        }
        assert_eq!(jobs.len(), (how == "lost") as usize);
        jobs.clear();
        let left: Vec<_> = left.iter().map(|n| format!("f/{n}")).collect();
        assert_eq!(dir.names(), left, "{how}");
        while rx.try_recv().is_ok() {}
        for fs in [new(), digest(0)] {
            handle_fs(fs, &mut jobs, &mut vec![], &tx, None, 1).await;
        }
        let Ok(ipc::Data::RawMessage(bytes)) = rx.try_recv() else {
            panic!("no answer");
        };
        let msg = Message::parse_from_bytes(&bytes).unwrap();
        // A digest: "it is here already". A confirmation: "send it".
        assert_eq!(msg.file_response().has_digest(), how == "lost", "{how}");
        handle_fs(cancel(), &mut jobs, &mut vec![], &tx, None, 1).await;
    }
}

/// A single file that cannot be read any more: "Retry" makes a new job, so the part is of no use.
#[tokio::test]
async fn qrd_drop_of_one_file_that_fails_leaves_no_part() {
    let dir = TempDir::new();
    let (tx, _rx) = mpsc::unbounded_channel();
    let mut jobs = vec![];
    let path = dir.there("a.bin").to_string_lossy().into_owned();
    for fs in [
        ipc::FS::NewWrite {
            qrd_keep: owner_of(NEW, &path, 1),
            path,
            id: 1,
            file_num: 0,
            files: vec![("".into(), 1_700_000_001)],
            overwrite_detection: true,
            total_size: 8,
            conn_id: 1,
        },
        ipc::FS::WriteBlock {
            id: 1,
            file_num: 0,
            data: b"da"[..].into(),
            compressed: false,
        },
        ipc::FS::WriteError {
            id: 1,
            file_num: 0,
            err: "gone".to_owned(),
        },
    ] {
        handle_fs(fs, &mut jobs, &mut vec![], &tx, None, 1).await;
    }
    assert!(jobs.is_empty());
    assert!(dir.names().is_empty(), "{:?}", dir.names());
}

/// Doc 92 B1, from end to end: the connection is lost when the first file of a folder is there already.
/// It is not sent again, and gets no second name.
///
/// 文档 92 B1，整条路径：文件夹的首文件已经传完时断线。它不会重传，也不会多出第二个名字。
#[tokio::test]
async fn qrd_drop_goes_on_after_a_finished_first_file() {
    let dir = TempDir::new();
    let text: String = (0..60_000).map(|i| format!("{i:06}")).collect();
    for name in ["a", "a.done", "b"] {
        dir.file(&format!("f/{name}"), &format!("{name}{text}"));
    }
    let from = dir.0.join("from/f").to_string_lossy().into_owned();
    let mut s = Pair::new(NEW, "Linux").await;
    s.send(1, &from, dir.there("f")).await;
    let first = format!("f/{}", s.remote.read_jobs[0].files()[0].name);
    while !dir.there(&first).exists() {
        fs::handle_read_jobs(&mut s.remote.read_jobs, &mut s.peer)
            .await
            .unwrap();
        if let Some(Ok(bytes)) = s.peer.next_timeout(10).await {
            let peer = &mut s.peer;
            s.remote.handle_msg_from_peer(&bytes, peer).await;
        }
    }
    s.host.abort();
    let mut s = Pair::new(NEW, "Linux").await;
    s.resume(1, &from, dir.there("f"), 0).await;
    s.run().await;
    assert_eq!(s.seen(|s| s.done.clone()), [1]);
    assert_eq!(dir.names(), ["f/a", "f/a.done", "f/b"]);
    for name in ["a", "a.done", "b"] {
        assert_eq!(dir.text(&format!("f/{name}")), format!("{name}{text}"));
    }
}
