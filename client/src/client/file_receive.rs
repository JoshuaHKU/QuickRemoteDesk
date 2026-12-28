//! Files this side downloads: a file that cannot be written must never look finished.
//!
//! What `io_loop` does with the data and the end of a job is decided here, apart from the
//! connection, so that it can be tested.
//!
//! 本端下载文件：写不进去的文件绝不能显示为“完成”。数据到达和任务结束时怎么处理都在这里决定，
//! 与连接本身分开，便于测试。

use hbb_common::{
    anyhow,
    fs::{self, JobType, TransferJob, WriteFailure},
    log,
    message_proto::*,
};
use std::collections::{HashMap, HashSet};

/// A job that ends here although the peer is still sending: it has to be told to stop.
#[derive(Debug)]
pub struct Ended {
    pub id: i32,
    pub file_num: i32,
    pub job_type: JobType,
    /// For the window, see `fs::WRITE_FAILED`.
    pub error: String,
}

impl Ended {
    /// Tells the peer.
    pub fn message(&self) -> Message {
        cancel_message(self.id)
    }
}

pub fn cancel_message(id: i32) -> Message {
    let mut msg = Message::new();
    msg.mut_file_action().set_cancel(FileTransferCancel {
        id,
        ..Default::default()
    });
    msg
}

/// What the peer's "done" means for this side: only that everything was sent, not that it was
/// written.
///
/// 对方的“完成”只说明已经发完，不说明本端都写成了。
pub enum Done {
    /// The job had ended with an error already, which must stay visible.
    Stale,
    /// Not a download: an upload, or a deletion.
    Other,
    Job(TransferJob, Option<String>),
}

/// What to do after an error of the peer.
#[derive(Debug)]
pub enum PeerError {
    /// The window knows, or it is about one file and the peer goes on with the next.
    Nothing,
    /// The job has ended. The peer is told as well, or it might wait for an answer to the next
    /// file, and with it every later job.
    Ended(Ended),
    /// The peer ends a job at the first file it cannot open: these messages ask for the rest.
    AskAgain([Message; 2]),
    /// Not a transfer that is known here.
    Other(String),
}

/// How often a job is asked for again: the peer lists the whole folder each time.
const MAX_ASK_AGAIN: usize = 100;

#[derive(Default)]
pub struct FileReceiver {
    /// Jobs that ended with an error; the peer may not know yet.
    ended: HashSet<i32>,
    /// Jobs asked for again: what comes before the new list belongs to the old request.
    asked_again: HashSet<i32>,
    times_asked: HashMap<i32, usize>,
}

impl FileReceiver {
    pub fn started(&mut self, id: i32) {
        self.ended.remove(&id);
        self.asked_again.remove(&id);
        self.times_asked.remove(&id);
    }

    pub fn ended(&mut self, id: i32) {
        self.ended.insert(id);
        self.asked_again.remove(&id);
    }

    pub fn has_ended(&self, id: i32) -> bool {
        self.ended.contains(&id)
    }

    /// Ends a job of which nothing can be written.
    pub fn refuse(
        &mut self,
        jobs: &mut Vec<TransferJob>,
        id: i32,
        failure: &WriteFailure,
    ) -> Ended {
        let job_type = fs::remove_job(id, jobs).map(|j| j.r#type);
        self.ended(id);
        Ended {
            id,
            file_num: -1,
            job_type: job_type.unwrap_or_default(),
            error: fs::write_refused_text(failure),
        }
    }

    /// A list of files has come. True if the job goes on with the list it has.
    pub fn list_again(
        &mut self,
        jobs: &mut Vec<TransferJob>,
        id: i32,
        files: &[FileEntry],
    ) -> (bool, Option<Ended>) {
        if !self.asked_again.remove(&id) {
            return (false, None);
        }
        let Some(job) = fs::get_job(id, jobs) else {
            return (false, None);
        };
        if !job.has_same_files(files) {
            log::error!("Job {}: the folder has changed, the rest is left out", id);
            job.give_up();
        }
        (true, self.stop_if_useless(jobs, id))
    }

    /// The peer asks about a file. False if the question is out of date.
    pub fn asked(&mut self, jobs: &mut Vec<TransferJob>, id: i32, file_num: i32) -> bool {
        if self.asked_again.contains(&id) {
            return false;
        }
        if let Some(job) = fs::get_job(id, jobs) {
            job.asked(file_num);
        }
        true
    }

    pub async fn block(
        &mut self,
        jobs: &mut Vec<TransferJob>,
        block: FileTransferBlock,
    ) -> Option<Ended> {
        let id = block.id;
        if self.asked_again.contains(&id) {
            return None;
        }
        // An error is kept in the job.
        fs::get_job(id, jobs)?.write(block).await.err()?;
        self.stop_if_useless(jobs, id)
    }

    /// The question about file `file_num` cannot be answered, because it cannot be examined.
    /// The peer waits for the answer before it goes on: the message that leaves the file out.
    pub async fn fail_file(
        &mut self,
        jobs: &mut Vec<TransferJob>,
        id: i32,
        file_num: i32,
        err: &anyhow::Error,
    ) -> Result<Message, Ended> {
        if let Some(job) = fs::get_job(id, jobs) {
            job.fail_file(file_num, err).await;
        }
        if let Some(ended) = self.stop_if_useless(jobs, id) {
            return Err(ended);
        }
        Ok(fs::new_send_confirm(FileTransferSendConfirmRequest {
            id,
            file_num,
            union: Some(file_transfer_send_confirm_request::Union::Skip(true)),
            ..Default::default()
        }))
    }

    fn stop_if_useless(&mut self, jobs: &mut Vec<TransferJob>, id: i32) -> Option<Ended> {
        if !fs::get_job(id, jobs)?.must_stop() {
            return None;
        }
        let job = fs::remove_job(id, jobs)?;
        self.ended(id);
        Some(Ended {
            id,
            file_num: job.file_num(),
            job_type: job.r#type,
            error: job.failure_text().unwrap_or_default(),
        })
    }

    pub async fn done(&mut self, jobs: &mut Vec<TransferJob>, id: i32) -> Done {
        if self.has_ended(id) || self.asked_again.contains(&id) {
            return Done::Stale;
        }
        let Some(mut job) = fs::remove_job(id, jobs) else {
            return Done::Other;
        };
        let err = if job.finish().await {
            job.job_error()
        } else {
            job.failure_text()
        };
        Done::Job(job, err)
    }

    /// An error of the peer: about one file of a download, or about a whole job. `goes_on`: this
    /// peer continues by itself after a file that it could open but not read to its end.
    pub async fn peer_error(
        &mut self,
        write_jobs: &mut Vec<TransferJob>,
        read_jobs: &mut Vec<TransferJob>,
        id: i32,
        file_num: i32,
        error: String,
        goes_on: bool,
    ) -> PeerError {
        let again = self.asked_again.contains(&id);
        // The new request itself failed only if no file is named.
        if self.has_ended(id) || (again && file_num > 0) {
            log::debug!("Job {}: out of date, ignored: {}", id, error);
            return PeerError::Nothing;
        }
        let skipped = error == "skipped";
        if let Some(job) = fs::get_job(id, write_jobs) {
            if again {
                log::error!("Job {}: the rest cannot be had: {}", id, error);
                job.give_up();
            } else if !skipped && job.is_file_error(file_num) {
                let opened = job.fail_by_peer(&error).await;
                match job.next_file() {
                    Some(_) if job.must_stop() => {}
                    Some(_) if opened && goes_on => return PeerError::Nothing,
                    Some(file_num) => {
                        let times = self.times_asked.entry(id).or_default();
                        *times += 1;
                        if *times <= MAX_ASK_AGAIN {
                            let path = job.remote.clone();
                            let hidden = job.show_hidden;
                            self.asked_again.insert(id);
                            return PeerError::AskAgain([
                                // In case it has not ended the job after all.
                                cancel_message(id),
                                fs::new_send(id, JobType::Generic, path, file_num, hidden),
                            ]);
                        }
                        job.give_up();
                    }
                    None => job.give_up(),
                }
            }
            if let Some(ended) = self.stop_if_useless(write_jobs, id) {
                return PeerError::Ended(ended);
            }
        }
        let Some(job) = fs::remove_job(id, write_jobs).or_else(|| fs::remove_job(id, read_jobs))
        else {
            return PeerError::Other(error);
        };
        // An upload: the peer may still answer "done" to what was on its way.
        self.ended(id);
        // Skipping the only file is also how a file is left out that we could not examine.
        let own = skipped.then(|| job.failure_text()).flatten();
        PeerError::Ended(Ended {
            id,
            file_num,
            job_type: job.r#type,
            error: own.unwrap_or(error),
        })
    }
}

#[cfg(test)]
mod qrd_tests {
    use super::*;
    use hbb_common::tokio;
    #[cfg(unix)]
    use hbb_common::{protobuf::Message as _, tcp::FramedStream, Stream};
    use std::path::{Path, PathBuf};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("qrd-receive-{}", hbb_common::rand::random::<u64>());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn job(target: &Path, names: &[&str]) -> TransferJob {
        let files = names
            .iter()
            .map(|n| FileEntry {
                name: n.to_string(),
                ..Default::default()
            })
            .collect();
        TransferJob::new_write(
            1,
            JobType::Generic,
            "/remote".to_owned(),
            fs::DataSource::FilePath(target.to_owned()),
            0,
            false,
            true,
            true,
        )
        .with_files(files)
        .unwrap()
    }

    fn block(file_num: i32, data: &'static [u8]) -> FileTransferBlock {
        FileTransferBlock {
            id: 1,
            file_num,
            data: data.into(),
            ..Default::default()
        }
    }

    async fn error_at_the_end(r: &mut FileReceiver, jobs: &mut Vec<TransferJob>) -> Option<String> {
        match r.done(jobs, 1).await {
            Done::Job(_, err) => err,
            _ => panic!("the job is gone"),
        }
    }

    async fn error_of(
        r: &mut FileReceiver,
        write_jobs: &mut Vec<TransferJob>,
        read_jobs: &mut Vec<TransferJob>,
        id: i32,
        error: &str,
    ) -> Option<String> {
        let error = error.to_owned();
        match r
            .peer_error(write_jobs, read_jobs, id, 0, error, true)
            .await
        {
            PeerError::Nothing => None,
            PeerError::Ended(e) => Some(e.error),
            PeerError::Other(e) => Some(e),
            PeerError::AskAgain { .. } => panic!("asked again"),
        }
    }

    #[tokio::test]
    async fn qrd_done_says_what_was_not_written() {
        let dir = TempDir::new();
        // The name of the second file is taken by a folder.
        std::fs::create_dir_all(dir.0.join("b/x")).unwrap();
        let mut r = FileReceiver::default();
        let mut jobs = vec![job(&dir.0, &["a", "b", "c"])];
        for i in 0..3 {
            assert!(r.block(&mut jobs, block(i, b"data")).await.is_none());
        }
        let err = error_at_the_end(&mut r, &mut jobs).await.unwrap();
        assert!(err.starts_with(fs::WRITE_FAILED), "{err}");
        assert!(err.contains(r#""failed":1"#) && err.contains(r#""written":2"#));
        assert!(dir.0.join("a").is_file() && dir.0.join("c").is_file());

        let mut jobs = vec![job(&dir.0, &["d"])];
        assert!(r.block(&mut jobs, block(0, b"data")).await.is_none());
        assert_eq!(error_at_the_end(&mut r, &mut jobs).await, None);
    }

    #[tokio::test]
    async fn qrd_a_useless_job_is_stopped_and_stays_failed() {
        let dir = TempDir::new();
        let file = dir.0.join("file");
        let mut r = FileReceiver::default();
        let mut jobs = vec![job(&file, &["a", "b"])];
        // Not a folder: nothing can be put there.
        std::fs::write(&file, b"x").unwrap();
        let ended = r.block(&mut jobs, block(0, b"data")).await.unwrap();
        assert!(ended.error.contains(r#""end":"stopped""#), "{ended:?}");
        assert_eq!(ended.message().file_action().cancel().id, 1);
        assert!(jobs.is_empty());
        // What was on its way.
        assert!(r.block(&mut jobs, block(0, b"data")).await.is_none());
        assert!(matches!(r.done(&mut jobs, 1).await, Done::Stale));
        let late = error_of(&mut r, &mut jobs, &mut vec![], 1, "late").await;
        assert_eq!(late, None);
        r.started(1);
        assert!(matches!(r.done(&mut jobs, 1).await, Done::Other));
    }

    #[tokio::test]
    async fn qrd_a_file_that_cannot_be_examined_is_not_skipped_silently() {
        let dir = TempDir::new();
        let mut r = FileReceiver::default();
        let err = anyhow::anyhow!("cannot look at it");
        let mut jobs = vec![job(&dir.0, &["a", "b"])];
        let answer = r.fail_file(&mut jobs, 1, 0, &err).await.unwrap();
        let confirm = answer.file_action().send_confirm();
        assert!(confirm.skip() && (confirm.id, confirm.file_num) == (1, 0));
        let skipped = error_of(&mut r, &mut jobs, &mut vec![], 1, "skipped").await;
        assert!(skipped.unwrap().contains("cannot look at it"));

        // The choice of the user stays what it is.
        r.started(1);
        let mut jobs = vec![job(&dir.0, &["a"])];
        let skipped = error_of(&mut r, &mut jobs, &mut vec![], 1, "skipped").await;
        assert_eq!(skipped.unwrap(), "skipped");
    }

    #[tokio::test]
    async fn qrd_done_after_the_error_of_an_upload_is_ignored() {
        let dir = TempDir::new();
        let mut r = FileReceiver::default();
        let mut uploads = vec![job(&dir.0, &["a"])];
        let e = error_of(&mut r, &mut vec![], &mut uploads, 1, "denied").await;
        assert_eq!(e.unwrap(), "denied");
        assert!(matches!(r.done(&mut vec![], 1).await, Done::Stale));
        // Deletions have no job here and may have several errors.
        for _ in 0..2 {
            let e = error_of(&mut r, &mut vec![], &mut vec![], 2, "x").await;
            assert_eq!(e.unwrap(), "x");
        }
        assert!(matches!(r.done(&mut vec![], 2).await, Done::Other));
    }

    #[tokio::test]
    async fn qrd_a_peer_that_ends_at_every_error_is_asked_for_the_rest() {
        let dir = TempDir::new();
        let mut r = FileReceiver::default();
        let names = ["a", "b", "c"];
        let mut jobs = vec![job(&dir.0, &names)];
        assert!(r.asked(&mut jobs, 1, 0));
        r.block(&mut jobs, block(0, b"half")).await;
        // `a` breaks off; Windows counts on and ends the job.
        let mut none = vec![];
        let res = r
            .peer_error(&mut jobs, &mut none, 1, 1, "bad disk".to_owned(), false)
            .await;
        let PeerError::AskAgain([cancel, ask]) = res else {
            panic!("{res:?}");
        };
        assert_eq!(cancel.file_action().cancel().id, 1);
        let ask = ask.file_action().send();
        assert_eq!((ask.id, ask.file_num, ask.path.as_str()), (1, 1, "/remote"));
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
        // Everything of the old request is ignored.
        assert!(!r.asked(&mut jobs, 1, 1));
        assert!(matches!(r.done(&mut jobs, 1).await, Done::Stale));
        let old = r
            .peer_error(&mut jobs, &mut none, 1, 2, "x".to_owned(), false)
            .await;
        assert!(matches!(old, PeerError::Nothing));

        let list = jobs[0].files().clone();
        let (again, ended) = r.list_again(&mut jobs, 1, &list);
        assert!(again && ended.is_none());
        for i in 1..3 {
            assert!(r.asked(&mut jobs, 1, i));
            r.block(&mut jobs, block(i, b"data")).await;
            r.block(&mut jobs, block(i, b"")).await;
        }
        let err = error_at_the_end(&mut r, &mut jobs).await.unwrap();
        assert!(err.contains(r#""reason":"peer""#), "{err}");
        assert!(err.contains(r#""failed":1"#) && err.contains(r#""written":2"#));

        // The numbers may mean other files now.
        let mut jobs = vec![job(&dir.0, &names)];
        r.started(1);
        r.peer_error(&mut jobs, &mut none, 1, 1, "x".to_owned(), false)
            .await;
        let (again, ended) = r.list_again(&mut jobs, 1, &list[1..]);
        assert!(again && ended.unwrap().error.contains(r#""end":"stopped""#));
        assert!(jobs.is_empty());
    }

    /// The side that is asked for files, as `Connection` does it on macOS and Linux.
    #[cfg(unix)]
    async fn host(mut peer: Stream) {
        let mut jobs = vec![];
        let mut blocks = 0;
        loop {
            while let Some(Ok(bytes)) = peer.next_timeout(2).await {
                let msg = Message::parse_from_bytes(&bytes).unwrap();
                match msg.file_action().union.clone() {
                    Some(file_action::Union::Send(s)) => {
                        let source = fs::DataSource::FilePath(PathBuf::from(&s.path));
                        let kind = JobType::Generic;
                        let to = String::new();
                        let job = TransferJob::new_read(
                            s.id, kind, to, source, s.file_num, false, false, true,
                        )
                        .unwrap();
                        let files = job.files().clone();
                        for f in files.iter().filter(|f| f.name.starts_with("breaks")) {
                            // A folder can be opened like a file, but not read.
                            let path = Path::new(&s.path).join(&f.name);
                            std::fs::remove_file(&path).unwrap();
                            std::fs::create_dir(&path).unwrap();
                        }
                        let dir = fs::new_dir(s.id, s.path.clone(), files);
                        peer.send(&dir).await.unwrap();
                        jobs.push(job);
                    }
                    Some(file_action::Union::Cancel(c)) => {
                        fs::remove_job(c.id, &mut jobs);
                    }
                    Some(file_action::Union::SendConfirm(c)) => {
                        if let Some(job) = fs::get_job(c.id, &mut jobs) {
                            job.confirm(&c).await;
                        }
                    }
                    _ => {}
                }
            }
            // Whole and small ones by turns, as when files make way for the picture (doc 74, A4).
            blocks += 1;
            let most = if blocks % 3 == 0 {
                fs::READ_BLOCK
            } else {
                7_000
            };
            let res = fs::handle_read_jobs_at_most(&mut jobs, &mut peer, most).await;
            if res.is_err() {
                return;
            }
        }
    }

    /// The end of every job, asked for one after the other as the window does.
    #[cfg(unix)]
    async fn download(jobs: &mut Vec<TransferJob>) -> HashMap<i32, Option<String>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let mut peer = Stream::Tcp(FramedStream::from(client, addr));
        let serving = tokio::spawn(host(Stream::Tcp(FramedStream::from(server, addr))));
        for j in jobs.iter() {
            let msg = fs::new_send(j.id, j.r#type, j.remote.clone(), 0, false);
            peer.send(&msg).await.unwrap();
        }
        let count = jobs.len();
        let mut ends = HashMap::new();
        let mut r = FileReceiver::default();
        while ends.len() < count {
            // Nothing comes any more if the peer waits for an answer.
            let Some(Ok(bytes)) = peer.next_timeout(2_000).await else {
                break;
            };
            let msg = Message::parse_from_bytes(&bytes).unwrap();
            let mut ended = None;
            match msg.file_response().union.clone() {
                Some(file_response::Union::Dir(d)) => {
                    let (again, end) = r.list_again(jobs, d.id, &d.entries);
                    ended = end;
                    if !again {
                        fs::get_job(d.id, jobs)
                            .unwrap()
                            .set_files(d.entries)
                            .unwrap();
                    }
                }
                Some(file_response::Union::Digest(d)) => {
                    if r.asked(jobs, d.id, d.file_num) && fs::get_job(d.id, jobs).is_some() {
                        let yes = FileTransferSendConfirmRequest {
                            id: d.id,
                            file_num: d.file_num,
                            union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(0)),
                            ..Default::default()
                        };
                        peer.send(&fs::new_send_confirm(yes)).await.unwrap();
                    }
                }
                Some(file_response::Union::Block(b)) => ended = r.block(jobs, b).await,
                Some(file_response::Union::Done(d)) => {
                    if let Done::Job(_, err) = r.done(jobs, d.id).await {
                        ends.insert(d.id, err);
                    }
                }
                Some(file_response::Union::Error(e)) => {
                    let mut none = vec![];
                    match r
                        .peer_error(jobs, &mut none, e.id, e.file_num, e.error, true)
                        .await
                    {
                        PeerError::Ended(e) => ended = Some(e),
                        PeerError::AskAgain(messages) => {
                            for msg in messages {
                                peer.send(&msg).await.unwrap();
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            if let Some(e) = ended {
                ends.insert(e.id, Some(e.error));
            }
        }
        serving.abort();
        ends
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qrd_files_the_peer_cannot_read_do_not_hold_up_the_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let (from, to) = (dir.0.join("from"), dir.0.join("to"));
        for name in ["locked", "breaks", "last", "two"] {
            std::fs::create_dir_all(from.join(name)).unwrap();
        }
        for name in ["a", "locked1", "locked2", "z"] {
            std::fs::write(from.join("locked").join(name), name).unwrap();
        }
        for name in ["a", "breaks1", "breaks2", "z"] {
            std::fs::write(from.join("breaks").join(name), name).unwrap();
        }
        std::fs::write(from.join("two/b"), "b").unwrap();
        std::fs::write(from.join("last/locked"), "x").unwrap();
        for name in ["locked/locked1", "locked/locked2", "last/locked"] {
            let none = std::fs::Permissions::from_mode(0);
            std::fs::set_permissions(from.join(name), none).unwrap();
        }
        let mut jobs: Vec<_> = ["locked", "breaks", "last", "two"]
            .iter()
            .enumerate()
            .map(|(i, name)| {
                TransferJob::new_write(
                    i as i32 + 1,
                    JobType::Generic,
                    from.join(name).to_string_lossy().into_owned(),
                    fs::DataSource::FilePath(to.join(name)),
                    0,
                    false,
                    true,
                    true,
                )
            })
            .collect();
        let ends = download(&mut jobs).await;
        assert_eq!(ends.len(), 4, "{ends:?}");
        assert_eq!(ends[&4], None);
        assert_eq!(std::fs::read(to.join("two/b")).unwrap(), b"b");
        for (id, name) in [(1, "locked"), (2, "breaks")] {
            let end = ends[&id].as_deref().unwrap();
            assert!(end.contains(r#""end":"partial""#), "{end}");
            assert!(end.contains(r#""reason":"peer""#), "{end}");
            assert!(end.contains(r#""failed":2"#) && end.contains(r#""written":2"#));
            let mut got: Vec<_> = std::fs::read_dir(to.join(name))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            got.sort();
            assert_eq!(got, ["a", "z"]);
            assert_eq!(std::fs::read(to.join(name).join("z")).unwrap(), b"z");
        }
        assert!(ends[&3].as_deref().unwrap().contains(r#""failed":1"#));
    }

    /// Of what is compressed and what is not, with ends that fall on a block and between two.
    #[cfg(unix)]
    #[tokio::test]
    async fn qrd_blocks_of_any_size_make_the_same_file() {
        let dir = TempDir::new();
        let (from, to) = (dir.0.join("from"), dir.0.join("to"));
        std::fs::create_dir_all(&from).unwrap();
        let mut x = 1u32;
        let mut noise = |n: usize| -> Vec<u8> {
            let mut next = || {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            };
            (0..n).map(|_| next()).collect()
        };
        let mut mixed = noise(300_001);
        mixed.extend(vec![7; 400_000]);
        mixed.extend(noise(1_000));
        let files = [
            ("empty", vec![]),
            ("exact", noise(3 * fs::READ_BLOCK)),
            ("mixed", mixed),
            ("one", vec![1]),
        ];
        for (name, data) in &files {
            std::fs::write(from.join(name), data).unwrap();
        }
        let mut jobs = vec![TransferJob::new_write(
            1,
            JobType::Generic,
            from.to_string_lossy().into_owned(),
            fs::DataSource::FilePath(to.clone()),
            0,
            false,
            true,
            true,
        )];
        assert_eq!(download(&mut jobs).await.get(&1), Some(&None));
        for (name, data) in &files {
            assert!(std::fs::read(to.join(name)).unwrap() == *data, "{name}");
        }
    }
}
