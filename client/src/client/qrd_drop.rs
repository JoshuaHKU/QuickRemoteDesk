//! Doc 89e §2: files dragged into the remote picture. They go through a file transfer session of
//! their own, without a window: its jobs stay in memory, and it never writes over a file.
//!
//! 文档 89e §2：拖进远程画面的文件。它们走一条没有窗口的传文件会话：任务只放在内存里，并且绝不
//! 覆盖对方的文件。

use super::LoginConfigHandler;
use hbb_common::{
    config::TransferSerde,
    message_proto::{FileEntry, FileTransfer},
};
use std::collections::HashSet;

/// What such a session has to do again after a lost connection.
#[derive(Debug, Default)]
pub struct DropJobs {
    unfinished: TransferSerde,
    /// Cancelled while there was no connection, or while one ended: they must not come back.
    cancelled: HashSet<i32>,
}

impl DropJobs {
    fn set(&mut self, mut jobs: TransferSerde) {
        jobs.read_jobs = jobs.read_jobs.iter().map(|j| one_back(j)).collect();
        self.unfinished = jobs;
    }

    fn get(&self) -> TransferSerde {
        let wanted = |job: &String| {
            let id = serde_json::from_str::<serde_json::Value>(job)
                .ok()
                .and_then(|j| j["id"].as_i64());
            !matches!(id, Some(id) if self.cancelled.contains(&(id as i32)))
        };
        let mut jobs = self.unfinished.clone();
        jobs.read_jobs.retain(wanted);
        jobs.write_jobs.retain(wanted);
        jobs
    }
}

/// The last file that was read here may not have arrived, so the job goes on with that one. If it
/// did arrive, [`answer`] skips it.
fn one_back(job: &str) -> String {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(job) else {
        return job.to_owned();
    };
    if let Some(n @ 1..) = v["file_num"].as_i64() {
        v["file_num"] = (n - 1).into();
    }
    v.to_string()
}

impl LoginConfigHandler {
    /// Makes this the session of dropped files. Before it is started.
    pub fn qrd_set_drop(&mut self) {
        self.qrd_drop_jobs = Some(Default::default());
    }

    pub fn qrd_is_drop(&self) -> bool {
        self.qrd_drop_jobs.is_some()
    }

    /// The unfinished transfers of the last connection.
    pub fn qrd_transfers(&self) -> TransferSerde {
        match &self.qrd_drop_jobs {
            Some(jobs) => jobs.get(),
            None => self.load_config().transfer,
        }
    }

    /// Stores the unfinished transfers: in memory while the drop session runs, in the config
    /// otherwise, for the next start to go on from.
    ///
    /// 保存未完成的传输：拖放会话进行中记在内存的 `DropJobs`（`set` 会把正在读的文件退一格，
    /// 见 `one_back`），没有拖放会话时落到配置文件供下次启动恢复。保存的是调用方给的快照，
    /// 可能晚于一次取消到达——取消的任务靠 `qrd_note_cancelled` 的标记在 `get()` 时滤掉，
    /// 不会因旧快照复活。
    pub fn qrd_save_transfers(&mut self, jobs: TransferSerde) {
        if let Some(drop) = &mut self.qrd_drop_jobs {
            drop.set(jobs);
            return;
        }
        let mut config = self.load_config();
        if config.transfer != jobs {
            config.transfer = jobs;
            self.save_config(config);
        }
    }

    /// Only the connection loop cancels a job, and while there is no connection there is no loop.
    ///
    /// 只有连接循环会取消任务，而没有连接时就没有循环。取消先记进 `cancelled` 集合：
    /// 断线后迟到的 `qrd_save_transfers` 旧快照若仍含该任务，恢复时会被 `get()` 滤掉，
    /// 已取消的任务不会借旧快照复活。
    pub fn qrd_note_cancelled(&mut self, id: i32) {
        if let Some(drop) = &mut self.qrd_drop_jobs {
            drop.cancelled.insert(id);
        }
    }

    pub(super) fn qrd_file_login(&self) -> FileTransfer {
        if self.qrd_is_drop() {
            // `dir` stays empty: an older host lists the home directory then.
            return FileTransfer {
                show_hidden: true,
                qrd_downloads: true,
                ..Default::default()
            };
        }
        FileTransfer {
            dir: self.get_remote_dir(),
            show_hidden: !self.get_option("remote_show_hidden").is_empty(),
            ..Default::default()
        }
    }
}

/// What to do about a file that is there already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Send the rest of it.
    GoOnAt(u32),
    /// It is this file, and complete.
    Skip,
    /// Somebody else's: stop the job.
    Stop,
}

/// Shown for [`Answer::Stop`]. Of a transfer that goes on we do not know what happened: another
/// file has the name, or this one was changed, or the disk over there keeps other times.
pub fn why_stopped(is_resume: bool) -> &'static str {
    match is_resume {
        true => "qrd_drop_not_resumed",
        false => "qrd_drop_appeared",
    }
}

/// Names in a folder that are the same but for the case. A host before b85 on Windows or macOS
/// would write one of them over the other, and say that all went well.
///
/// 文件夹里只差大小写的名字。b85 以前的 Windows、macOS 被控端会让后一个盖掉前一个，还报告全部成功。
pub fn same_but_for_case(files: &[FileEntry]) -> Option<&str> {
    let mut seen = HashSet::new();
    let mut names = files.iter().map(|f| &*f.name);
    names.find(|n| !seen.insert(n.to_lowercase()))
}

/// The host has a file with the name of the one we send. The name was free when the job began, so
/// it is ours only if the job goes on after a lost connection. Never write over it.
///
/// 对方已有同名文件。开始时这个名字是空着的，所以只有断线后续传时它才可能是我们的。绝不覆盖。
pub fn answer(is_resume: bool, is_identical: bool, transferred_size: u64) -> Answer {
    match (is_resume && is_identical, transferred_size) {
        (false, _) => Answer::Stop,
        (true, 0) => Answer::Skip,
        // The message has 32 bits for it; what is sent twice then is the same.
        (true, n) => Answer::GoOnAt(n.try_into().unwrap_or(u32::MAX)),
    }
}

#[cfg(test)]
mod qrd_tests {
    use super::*;
    use crate::client::ConnType;

    fn job(id: i32, file_num: i32) -> String {
        format!(r#"{{"id":{id},"remote":"/dl/x","to":"/x","file_num":{file_num}}}"#)
    }

    fn ids(jobs: &[String]) -> Vec<(i64, i64)> {
        let of = |j: &String| {
            let v: serde_json::Value = serde_json::from_str(j).unwrap();
            (v["id"].as_i64().unwrap(), v["file_num"].as_i64().unwrap())
        };
        jobs.iter().map(of).collect()
    }

    /// T5: the only cases in which something is sent are a part and a whole file of our own.
    #[test]
    fn qrd_drop_never_writes_over_a_file() {
        assert_eq!(answer(true, true, 5), Answer::GoOnAt(5));
        assert_eq!(answer(true, true, 0), Answer::Skip);
        for (resume, identical) in [(false, false), (false, true), (true, false)] {
            for size in [0, 5] {
                assert_eq!(answer(resume, identical, size), Answer::Stop);
            }
        }
        assert_eq!(answer(true, true, 1 << 33), Answer::GoOnAt(u32::MAX));
    }

    #[test]
    fn qrd_drop_finds_names_that_differ_in_case_only() {
        let files = |names: &[&str]| -> Vec<FileEntry> {
            let of = |n: &&str| FileEntry {
                name: n.to_string(),
                ..Default::default()
            };
            names.iter().map(of).collect()
        };
        assert_eq!(same_but_for_case(&files(&["a/x", "b/x", "xy"])), None);
        assert_eq!(same_but_for_case(&files(&["a/X", "b", "A/x"])), Some("A/x"));
    }

    /// T7, T13: jobs stay out of the device's file, and a cancelled one does not come back.
    #[test]
    fn qrd_drop_jobs_stay_in_memory_and_cancelled_ones_stay_away() {
        let mut lc = LoginConfigHandler {
            id: "qrd-drop-test".to_owned(),
            conn_type: ConnType::FILE_TRANSFER,
            ..Default::default()
        };
        lc.qrd_set_drop();
        let jobs = |read: &[String]| TransferSerde {
            read_jobs: read.to_vec(),
            ..Default::default()
        };
        // Cancelled without a connection: after the jobs were saved.
        lc.qrd_save_transfers(jobs(&[job(1, 0), job(2, 3)]));
        assert_eq!(ids(&lc.qrd_transfers().read_jobs), [(1, 0), (2, 2)]);
        lc.qrd_note_cancelled(1);
        assert_eq!(ids(&lc.qrd_transfers().read_jobs), [(2, 2)]);
        // Cancelled while the connection ended: the loop still had the job.
        lc.qrd_save_transfers(jobs(&[job(1, 0), job(4, 1)]));
        assert_eq!(ids(&lc.qrd_transfers().read_jobs), [(4, 0)]);
        assert_eq!(lc.load_config().transfer, Default::default());
    }

    #[test]
    fn qrd_drop_asks_for_the_downloads_folder_only() {
        let mut lc = LoginConfigHandler::default();
        lc.config
            .options
            .insert("remote_dir".to_owned(), r#"{"":"/last/opened"}"#.to_owned());
        let ft = lc.qrd_file_login();
        assert_eq!((&*ft.dir, ft.qrd_downloads), ("/last/opened", false));
        lc.qrd_set_drop();
        let ft = lc.qrd_file_login();
        assert_eq!(
            (&*ft.dir, ft.show_hidden, ft.qrd_downloads),
            ("", true, true)
        );
    }
}
