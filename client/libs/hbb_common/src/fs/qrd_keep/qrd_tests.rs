use super::*;

/// Lets a stranger act between the claim and our look at the name (doc 92 B2 tests): what he
/// does happens in the window that the claim holds the name without a guard of the system.
/// The place to act is given by the product code (`stranger_in_the_window`), so the window
/// itself is the one that the product really has.
///
/// 让一个陌生人占位与查看之间动作（文档 92 B2 测试）：他做的事发生在占位拿住名字、而系统没有护航的
/// 窗口里。动作的位置由产品代码给出（`stranger_in_the_window`），窗口就是产品真实的窗口。
thread_local! {
    pub(super) static STRANGER_IN_THE_WINDOW: std::cell::RefCell<Option<Box<dyn Fn(&Path)>>> =
        const { std::cell::RefCell::new(None) };
}
fn with_a_stranger<R>(what: impl Fn(&Path) + 'static, run: impl FnOnce() -> R) -> R {
    STRANGER_IN_THE_WINDOW.with(|s| *s.borrow_mut() = Some(Box::new(what)));
    let back = run();
    STRANGER_IN_THE_WINDOW.with(|s| *s.borrow_mut() = None);
    back
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qrd-keep-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The way that is there on every system, and the one of this system.
#[test]
fn qrd_a_file_that_is_there_is_never_replaced() {
    let dir = temp_dir();
    let (from, to) = (dir.join("part"), dir.join("a.txt"));
    let ways: [fn(&Path, &Path) -> Result<()>; 2] = [rename_new, claim_and_rename];
    for way in ways {
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "old").unwrap();
        let err = way(&from, &to).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!((text(&from), text(&to)), ("new".into(), "old".into()));
        std::fs::remove_file(&to).unwrap();
        way(&from, &to).unwrap();
        assert_eq!((from.exists(), text(&to)), (false, "new".into()));
        // Nothing is left of a name that was claimed in vain.
        let other = dir.join("b.txt");
        assert!(way(&from, &other).is_err());
        assert!(!other.exists());
        std::fs::remove_file(&to).unwrap();
    }
    #[cfg(unix)]
    {
        std::fs::write(&from, "new").unwrap();
        std::os::unix::fs::symlink("nowhere", &to).unwrap();
        for way in ways {
            assert!(way(&from, &to).is_err());
        }
        assert!(!dir.join("nowhere").exists());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review R1: when the rename fails, only the empty file that took the name may go.
#[test]
fn qrd_a_file_that_came_after_the_claim_stays() {
    let dir = temp_dir();
    let to = dir.join("a.txt");
    let failed = || Err(ErrorKind::PermissionDenied.into());
    let err = claim_and(&to, || {
        // Another program saves its own file in this moment.
        std::fs::write(&to, "theirs").unwrap();
        failed()
    });
    assert_eq!(err.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(text(&to), "theirs");
    std::fs::remove_file(&to).unwrap();
    assert!(claim_and(&to, failed).is_err());
    assert!(!is_there(&to));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review R1: a path for `MoveFileExW`, which does not lengthen it by itself.
#[test]
fn qrd_long_paths_for_windows() {
    let of = |p: &str| {
        let mut wide = wide_path(p.encode_utf16().collect())?;
        assert_eq!(wide.pop(), Some(0));
        Some(String::from_utf16(&wide).unwrap())
    };
    let long = "x".repeat(250);
    let same = [
        r"C:\a\b.txt".to_owned(),
        r"\\srv\s\b.txt".to_owned(),
        "C:/a/b.txt".to_owned(),
        format!(r"\\?\C:\{long}"),
        format!(r"\\.\C:\{long}"),
        // What the prefix would change the meaning of, or that has none.
        format!(r"C:\a\..\{long}"),
        format!(r"C:\a\\{long}"),
        format!(r"C:\a. \{long}"),
        format!(r"a\{long}"),
        format!(r"C:{long}"),
    ];
    for p in same {
        assert_eq!(of(&p), Some(p));
    }
    let to = |p: &str| of(&format!("{p}{long}")).unwrap();
    assert_eq!(to(r"C:\a\.b"), format!(r"\\?\C:\a\.b{long}"));
    assert_eq!(to("C:/a/"), format!(r"\\?\C:\a\{long}"));
    assert_eq!(to(r"\\srv\s\"), format!(r"\\?\UNC\srv\s\{long}"));
    assert_eq!(of("C:\\a\0b"), None);
}

#[test]
fn qrd_names_are_those_of_the_controller() {
    let of = |n: &str| -> Vec<_> {
        let path = PathBuf::from("/d").join(n);
        let names = names(&path).take(3);
        names.map(|p| get_file_name(&p)).collect()
    };
    assert_eq!(of("a.tar.gz"), ["a.tar.gz", "a.tar (1).gz", "a.tar (2).gz"]);
    assert_eq!(of(".rc"), [".rc", ".rc (1)", ".rc (2)"]);
    assert_eq!(of("x"), ["x", "x (1)", "x (2)"]);
}

/// In a test never the folder of the program.
fn notes(dir: &Path) -> PathBuf {
    dir.join("notes")
}

fn job(dir: &Path, owner: &str, file_num: i32) -> TransferJob {
    job_of(dir, owner, file_num, &["s/a.txt", "s/b.txt"])
}

fn job_of(dir: &Path, owner: &str, file_num: i32, files: &[&str]) -> TransferJob {
    let files: Vec<_> = files
        .iter()
        .map(|n| FileEntry {
            name: n.to_string(),
            modified_time: 1_700_000_001,
            ..Default::default()
        })
        .collect();
    let mut job = TransferJob::new_write(
        1,
        JobType::Generic,
        String::new(),
        DataSource::FilePath(dir.to_owned()),
        file_num,
        false,
        false,
        true,
    )
    .with_files(files)
    .unwrap();
    job.keep_with_notes_in(owner.to_owned(), Some(notes(dir)));
    job
}

/// Only its own part goes on, and only the file before the break can be complete already.
#[tokio::test]
async fn qrd_a_part_is_known_by_its_job() {
    let dir = temp_dir();
    let digest = |file_num: i32| FileTransferDigest {
        id: 1,
        file_num,
        file_size: 4,
        last_modified: 1_700_000_001,
        ..Default::default()
    };
    let block = |file_num: i32, data: &'static [u8]| FileTransferBlock {
        id: 1,
        file_num,
        data: data.into(),
        ..Default::default()
    };
    async fn ask(job: &mut TransferJob, d: &FileTransferDigest) -> Option<u64> {
        match job.qrd_ask(true, d).await.unwrap() {
            DigestCheckResult::NeedConfirm(d) if d.is_identical => Some(d.transferred_size),
            DigestCheckResult::NoSuchFile => None,
            _ => panic!("an answer that nobody expects"),
        }
    }
    std::fs::create_dir_all(dir.join("s")).unwrap();
    std::fs::write(dir.join("s/a.txt"), "theirs").unwrap();
    let mut first = job(&dir, "me", 0);
    assert!(ask(&mut first, &digest(0)).await.is_none());
    first.write(block(0, b"data")).await.unwrap();
    first.write(block(0, b"")).await.unwrap();
    assert!(ask(&mut first, &digest(1)).await.is_none());
    assert_eq!(first.qrd_take_renamed(), [(0, "s/a (1).txt".to_owned())]);
    first.write(block(1, b"da")).await.unwrap();
    if let Some(DataStream::FileStream(f)) = first.data_stream.as_mut() {
        f.flush().await.unwrap();
    }
    drop(first);

    let mut other = job(&dir, "you", 0);
    assert!(ask(&mut other, &digest(1)).await.is_none());
    other.remove_download_file();
    assert_eq!(text(&dir.join("s/b.txt.download")), "da");
    // Complete, and found under the name that it got. The name is told again.
    let mut again = job(&dir, "me", 0);
    assert_eq!(ask(&mut again, &digest(0)).await, Some(0));
    assert_eq!(again.qrd_take_renamed(), [(0, "s/a (1).txt".to_owned())]);
    assert_eq!(ask(&mut again, &digest(1)).await, Some(2));
    // The source has changed since: the old part goes, and all of it comes.
    let changed = FileTransferDigest {
        file_size: 5,
        ..digest(1)
    };
    let mut changed_job = job(&dir, "me", 1);
    assert!(ask(&mut changed_job, &changed).await.is_none());
    assert!(!dir.join("s/b.txt.download").exists());
    // One that never went over there is not ours, whatever it looks like.
    let mut late = job(&dir, "me", 0);
    std::fs::write(dir.join("s/b.txt"), "same").unwrap();
    let time = filetime::FileTime::from_unix_time(1_700_000_001, 0);
    filetime::set_file_mtime(dir.join("s/b.txt"), time).unwrap();
    assert!(ask(&mut late, &digest(1)).await.is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The asking of the tests below: `Some(n)` — the file is ours, `n` bytes of it are there;
/// `None` — nothing of ours, the file is sent again.
fn digest(file_num: i32) -> FileTransferDigest {
    FileTransferDigest {
        id: 1,
        file_num,
        file_size: 4,
        last_modified: 1_700_000_001,
        ..Default::default()
    }
}

fn block(file_num: i32, data: &'static [u8]) -> FileTransferBlock {
    FileTransferBlock {
        id: 1,
        file_num,
        data: data.into(),
        ..Default::default()
    }
}

async fn ask(job: &mut TransferJob, d: &FileTransferDigest) -> Option<u64> {
    match job.qrd_ask(true, d).await.unwrap() {
        DigestCheckResult::NeedConfirm(d) if d.is_identical => Some(d.transferred_size),
        DigestCheckResult::NoSuchFile => None,
        _ => panic!("an answer that nobody expects"),
    }
}

fn looks_complete(path: &Path) {
    std::fs::write(path, "same").unwrap();
    let time = filetime::FileTime::from_unix_time(1_700_000_001, 0);
    filetime::set_file_mtime(path, time).unwrap();
}

/// Doc 92 B2 (91 F3): a stranger that takes the name in the window keeps his file. His empty
/// one is not our claim, and it is not cleaned up in our name either.
///
/// 文档 92 B2（91 F3）：窗口里抢走名字的陌生人保住他的文件。他放的空文件不是我们的占位，也不会被
/// 我们顺手清掉。
#[test]
fn qrd_a_strangers_empty_file_is_not_taken_for_our_claim() {
    let dir = temp_dir();
    let (from, to) = (dir.join("part"), dir.join("a.txt"));
    std::fs::write(&from, "new").unwrap();
    let err = with_a_stranger(
        |to| {
            std::fs::remove_file(to).unwrap();
            std::fs::write(to, "").unwrap();
        },
        || claim_and(&to, || Err(ErrorKind::PermissionDenied.into())),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert!(to.exists());
    assert_eq!(text(&from), "new");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Doc 92 B2 (91 F3): what a stranger put in the window is not written over, and the file
/// that was on its way stays where it was.
///
/// 文档 92 B2（91 F3）：窗口里陌生人放上的文件不被覆盖，正在路上的文件也留在原地。
#[test]
fn qrd_what_a_stranger_put_in_the_window_is_not_written_over() {
    let dir = temp_dir();
    let (from, to) = (dir.join("part"), dir.join("a.txt"));
    std::fs::write(&from, "new").unwrap();
    let err = with_a_stranger(
        |to| {
            std::fs::remove_file(to).unwrap();
            std::fs::write(to, "theirs").unwrap();
        },
        || claim_and(&to, || std::fs::rename(&from, &to)),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert_eq!((text(&to), text(&from)), ("theirs".into(), "new".into()));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Doc 92 B1 (91 F2): a file that only looks like ours — the same name, size and time — is
/// not skipped. It is sent again, under the next free name, and nothing is written over.
///
/// 文档 92 B1（91 F2）：只是长得像我们文件的——同名、同大小、同时间——不算数，照常重传到下一个空名，
/// 绝不覆盖别人的文件。
#[tokio::test]
async fn qrd_a_stranger_that_looks_like_our_file_is_sent_again() {
    let dir = temp_dir();
    std::fs::create_dir_all(dir.join("s")).unwrap();
    // Another program put a file there while the job was on its way.
    // 传输途中，别的程序在那里放了一个文件。
    looks_complete(&dir.join("s/a.txt"));
    let mut first = job(&dir, "me", 0);
    // No mark of ours: as far as we know the first file of the resume is not there.
    // 没有我们的标记：就我们所知，续传的首文件并不在那里。
    assert!(ask(&mut first, &digest(0)).await.is_none());
    first.write(block(0, b"data")).await.unwrap();
    // The write of a tokio file only lands in the background: flush it before looking.
    // tokio 文件的写入在后台才落盘：看之前先冲下去。
    if let Some(DataStream::FileStream(f)) = first.data_stream.as_mut() {
        f.flush().await.unwrap();
    }
    drop(first);
    assert_eq!(text(&dir.join("s/a (1).txt.download")), "data");
    assert_eq!(text(&dir.join("s/a.txt")), "same");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// File `file_num` goes over whole; it gets its name with whatever comes next.
async fn send(job: &mut TransferJob, file_num: i32) {
    assert!(ask(job, &digest(file_num)).await.is_none());
    job.write(block(file_num, b"data")).await.unwrap();
    job.write(block(file_num, b"")).await.unwrap();
}

/// The names in `s`, where the files go.
fn in_folder(dir: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(dir.join("s")).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn note_count(dir: &Path) -> usize {
    std::fs::read_dir(notes(dir)).map_or(0, |d| d.count())
}

/// Doc 92 B1: what another job finished proves nothing, however much the file looks like ours. Nor
/// does a `.done` that b86 left there, even with our name in it.
///
/// 文档 92 B1：别的任务传完的什么也证明不了，文件再像我们的也不行。b86 留在那里的 `.done` 也一样，即使里面
/// 写着我们的名字。
#[tokio::test]
async fn qrd_what_another_job_finished_proves_nothing() {
    let dir = temp_dir();
    let mut other = job(&dir, "you", 0);
    send(&mut other, 0).await;
    assert!(other.finish().await);
    drop(other);
    let b86 = r#"{"size":4,"modified":1700000001,"qrd_owner":"me"}"#;
    std::fs::write(dir.join("s/a.txt.done"), b86).unwrap();
    let mut first = job(&dir, "me", 0);
    assert!(ask(&mut first, &digest(0)).await.is_none());
    first.qrd_keep_end();
    assert_eq!(text(&dir.join("s/a.txt.done")), b86);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Doc 92 B1: our own finished file is skipped on every resume, until somebody changes it.
///
/// 文档 92 B1：自己传完的文件每次续传都照旧跳过，直到有人改了它。
#[tokio::test]
async fn qrd_our_finished_file_is_skipped_for_as_long_as_the_job_may_return() {
    let dir = temp_dir();
    let mut first = job(&dir, "me", 0);
    send(&mut first, 0).await;
    // The ask for the next file finishes this one.
    assert!(ask(&mut first, &digest(1)).await.is_none());
    drop(first);
    assert_eq!(in_folder(&dir), ["a.txt"]);
    // Two more breaks, two more resumes: the same first file is asked, and skipped, again.
    // 又断了两次、续了两次：同一个首文件再被询问、再被跳过。
    for _ in 0..2 {
        let mut again = job(&dir, "me", 0);
        assert_eq!(ask(&mut again, &digest(0)).await, Some(0));
    }
    // Somebody puts another one there, of the same name and size, saved a second later.
    looks_complete(&dir.join("s/a.txt"));
    let time = filetime::FileTime::from_unix_time(1_700_000_002, 0);
    filetime::set_file_mtime(dir.join("s/a.txt"), time).unwrap();
    let mut again = job(&dir, "me", 0);
    assert!(ask(&mut again, &digest(0)).await.is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H1: a file `a.txt.done` of the user is neither written over nor removed, nor written through
/// if it is a link.
///
/// 审查 H1：用户自己的 `a.txt.done` 不被覆盖、不被删除；它是链接时，也不会顺着写出去。
#[tokio::test]
async fn qrd_a_file_of_the_user_named_done_stays() {
    let dir = temp_dir();
    std::fs::create_dir_all(dir.join("s")).unwrap();
    std::fs::write(dir.join("s/a.txt.done"), "theirs").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../outside", dir.join("s/b.txt.done")).unwrap();
    let mut job = job(&dir, "me", 0);
    send(&mut job, 0).await;
    send(&mut job, 1).await;
    assert_eq!(text(&dir.join("s/a.txt.done")), "theirs");
    job.qrd_keep_end();
    assert!(job.finish().await);
    assert_eq!(text(&dir.join("s/a.txt.done")), "theirs");
    assert_eq!(text(&dir.join("s/a.txt")), "data");
    assert_eq!(text(&dir.join("s/b.txt")), "data");
    assert!(!dir.join("outside").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H1: a folder with `x` and `x.done` arrives as it is, in whatever order.
///
/// 审查 H1：同时含有 `x` 和 `x.done` 的文件夹原样到达，不管先后。
#[tokio::test]
async fn qrd_a_folder_with_x_and_x_done_keeps_both_names() {
    for files in [["s/x", "s/x.done"], ["s/x.done", "s/x"]] {
        let dir = temp_dir();
        let mut job = job_of(&dir, "me", 0, &files);
        for (i, data) in [(0, &b"0000"[..]), (1, &b"1111"[..])] {
            assert!(ask(&mut job, &digest(i)).await.is_none());
            job.write(block(i, data)).await.unwrap();
            job.write(block(i, b"")).await.unwrap();
        }
        job.qrd_keep_end();
        assert!(job.finish().await);
        assert_eq!(job.qrd_take_renamed(), []);
        assert_eq!(in_folder(&dir), ["x", "x.done"], "{files:?}");
        assert_eq!(text(&dir.join(files[0])), "0000");
        assert_eq!(text(&dir.join(files[1])), "1111");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Review M1: nothing is left beside the finished files, however the job goes: done, cancelled, failed,
/// or lost and never back. What it noted elsewhere goes as well, in the last case after some days.
///
/// 审查 M1：不管任务怎样收场——完成、取消、失败、断线后不再回来——已传完的文件旁边什么也不留。记在别处的也会
/// 删掉，最后一种情况是过几天再删。
#[tokio::test]
async fn qrd_nothing_is_left_beside_finished_files() {
    for how in ["done", "cancelled", "failed", "lost"] {
        let dir = temp_dir();
        let mut job = job(&dir, "me", 0);
        send(&mut job, 0).await;
        assert!(ask(&mut job, &digest(1)).await.is_none());
        job.write(block(1, b"da")).await.unwrap();
        assert_eq!(note_count(&dir), 1);
        let mut left = vec!["a.txt"];
        match how {
            "done" => {
                job.write(block(1, b"ta")).await.unwrap();
                job.qrd_keep_end();
                assert!(job.finish().await);
                left.push("b.txt");
            }
            "cancelled" => {
                job.qrd_keep_end();
                job.remove_download_file();
            }
            "failed" => {
                job.fail_by_peer("gone").await;
                job.qrd_keep_end();
                assert!(!job.finish().await);
            }
            // The part stays for the resume, as before.
            _ => left.extend(["b.txt.digest", "b.txt.download"]),
        }
        drop(job);
        assert_eq!(in_folder(&dir), left, "{how}");
        assert_eq!(note_count(&dir), (how == "lost") as usize, "{how}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The notes stay small, few and private, and old ones go when the next job begins.
#[test]
fn qrd_notes_have_limits() {
    let dir = temp_dir();
    let folder = notes(&dir);
    let open = |owner: &str| qrd_done::DoneFiles::open(Some(folder.clone()), owner);
    let file = |i: usize| dir.join(format!("{i}"));
    let mut done = open("me");
    for i in 0..20 {
        std::fs::write(file(i), "x").unwrap();
        done.add(&file(i));
    }
    let done = open("me");
    assert!(!done.has(&file(3)) && done.has(&file(4)) && done.has(&file(19)));
    let note = qrd_done::note_of(&folder, "me");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&folder), mode(&note)), (0o700, 0o600));
        // A link in its place is replaced, not followed.
        std::fs::write(dir.join("theirs"), "theirs").unwrap();
        std::fs::remove_file(&note).unwrap();
        std::os::unix::fs::symlink(dir.join("theirs"), &note).unwrap();
        let mut done = open("me");
        assert!(!done.has(&file(19)));
        done.add(&file(19));
        assert_eq!(text(&dir.join("theirs")), "theirs");
        assert!(open("me").has(&file(19)));
    }
    // An owner is not a path.
    assert_eq!(
        qrd_done::note_of(&folder, "../../x").parent(),
        Some(&*folder)
    );
    let age = |days: u64| {
        let time = SystemTime::now() - Duration::from_secs(days * 24 * 3600);
        filetime::set_file_mtime(&note, time.into()).unwrap();
        open("you");
        note.exists()
    };
    assert!(age(6));
    assert!(!age(8));
    for i in 0..70 {
        std::fs::write(folder.join(format!("{i}.json")), "").unwrap();
    }
    open("you");
    assert_eq!(note_count(&dir), 64);
    // Broken, or no folder at all: nothing is known, and nothing goes wrong.
    std::fs::write(&note, "{").unwrap();
    assert!(!open("me").has(&file(19)));
    let mut none = qrd_done::DoneFiles::open(None, "me");
    none.add(&file(19));
    assert!(!none.has(&file(19)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Tests of the client use the folder of the program, which is another one then.
#[test]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn qrd_notes_of_tests_are_not_in_the_real_folder() {
    let root = std::env::var_os("QRD_TEST_CONFIG_ROOT").expect("set by .cargo/config.toml");
    assert!(qrd_done::folder().unwrap().starts_with(root));
}

/// Review L5: the file has its new name by a hard link, and the old one could not be removed. It is
/// tried again, and only while both are the same file.
///
/// 审查 L5：靠硬链接有了新名，旧名却没删掉：之后会再删，而且只在两个名字仍是同一个文件时才删。
#[cfg(unix)]
#[test]
fn qrd_an_old_name_that_stayed_is_removed_later() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir();
    let locked = dir.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let (from, to) = (locked.join("a.download"), dir.join("a"));
    std::fs::write(&from, "data").unwrap();
    let allow = |mode| {
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    allow(0o500);
    claim_and_rename(&from, &to).unwrap();
    // Root can always remove it.
    let stayed = from.exists();
    let mut left = OldNames(vec![(from.clone(), to.clone())]);
    left.remove();
    assert_eq!((from.exists(), left.0.len()), (stayed, stayed as usize));
    allow(0o700);
    drop(left);
    assert!(!from.exists());
    assert_eq!(text(&to), "data");
    // Somebody else's file by now.
    std::fs::write(&from, "theirs").unwrap();
    drop(OldNames(vec![(from.clone(), to.clone())]));
    assert_eq!(text(&from), "theirs");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One that cannot be opened now is kept for later, and a pipe in its place holds nobody up.
///
/// 现在打不开的留着以后再试；原处换成了命名管道，也不会卡住。
#[cfg(unix)]
#[test]
fn qrd_an_old_name_that_cannot_be_looked_at_waits() {
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
    let dir = temp_dir();
    let (old, new) = (dir.join("a.download"), dir.join("a"));
    std::fs::write(&old, "data").unwrap();
    std::fs::hard_link(&old, &new).unwrap();
    let allow = |mode| {
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    allow(0);
    let root = std::fs::File::open(&new).is_ok();
    let mut left = OldNames(vec![(old.clone(), new.clone())]);
    left.remove();
    assert!(root || (old.exists() && left.0.len() == 1));
    allow(0o600);
    left.remove();
    assert!(!old.exists() && left.0.is_empty());
    assert_eq!(text(&new), "data");

    let name = std::ffi::CString::new(old.as_os_str().as_bytes()).unwrap();
    // SAFETY: a string that ends with a zero and lives until the call returns.
    // 安全性：以零结尾的字符串，在调用返回之前一直有效。
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let (tell, told) = std::sync::mpsc::channel();
    let pair = (old.clone(), new.clone());
    std::thread::spawn(move || {
        drop(OldNames(vec![pair]));
        tell.send(()).ok();
    });
    told.recv_timeout(Duration::from_secs(10))
        .expect("it waits for the pipe");
    assert!(is_there(&old));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review L4: nothing holds the claim open while it is replaced.
#[cfg(windows)]
#[test]
fn qrd_the_claim_is_closed_when_it_is_replaced() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = temp_dir();
    let (from, to) = (dir.join("part"), dir.join("a.txt"));
    std::fs::write(&from, "new").unwrap();
    claim_and(&to, || {
        // Shared with nobody: fails if anyone has it open.
        let alone = std::fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(&to);
        drop(alone?);
        std::fs::rename(&from, &to)
    })
    .unwrap();
    assert_eq!(text(&to), "new");
    std::fs::remove_dir_all(&dir).unwrap();
}
