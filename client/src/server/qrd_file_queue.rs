//! On Windows the connection manager reads the files a controller asks for, and does not wait for the
//! network. What it has read waits here until `qrd_yield` lets it go, in the order it came, instead of in
//! the channel, where it would also keep back what the person at this computer clicks. Beyond [`FULL`] the
//! connection manager is told to stop reading.
//!
//! Windows 上由连接管理进程读取控制端要的文件，它不等网络。读出的内容按原来的顺序在这里排队，等
//! `qrd_yield` 放行；不再堆在通道里，免得连本机用户的点击也被挡在后面。超过 [`FULL`] 就让连接管理进程
//! 暂停读取。

use crate::ipc::Data;
use hbb_common::bytes::Bytes;
use std::collections::{HashSet, VecDeque};

const FULL: usize = 8 << 20;
const LOW: usize = 4 << 20;

#[derive(Default)]
pub struct FileQueue {
    waiting: VecDeque<Data>,
    bytes: usize,
    paused: bool,
    /// Nothing may go before the timer.
    held: bool,
}

impl FileQueue {
    /// Takes what belongs to a file job of connection `id`, returns anything else. What is of a job that
    /// is no longer among `jobs` goes nowhere.
    ///
    /// All kinds of it: the list and the end of a job must not overtake its content.
    ///
    /// 收下连接 `id` 的文件任务消息，其余原样返回。各种消息都要收：任务的列表和结束都不能越过它的内容。
    /// 任务已不在 `jobs` 里的，直接丢弃。
    pub fn take(&mut self, id: i32, jobs: &HashSet<i32>, data: Data) -> Option<Data> {
        let Some((job, conn_id)) = job(&data) else {
            return Some(data);
        };
        if conn_id == id && jobs.contains(&job) {
            if let Data::FileBlockFromCM { data, .. } = &data {
                self.bytes += data.len();
            }
            self.waiting.push_back(data);
        }
        None
    }

    /// Job `id` was cancelled: what is left of it must not keep the others waiting. Ask [`Self::pause`]
    /// after this.
    ///
    /// 任务 `id` 已取消：它剩下的内容不能再拖住别的任务。之后要再问一次 [`Self::pause`]。
    pub fn forget(&mut self, id: i32) {
        self.waiting.retain(|d| job(d).map_or(true, |j| j.0 != id));
        let left = self.waiting.iter().filter_map(content);
        self.bytes = left.map(|b| b.len()).sum();
    }

    /// Nothing more goes before [`Self::go`].
    pub fn hold(&mut self) {
        self.held = true;
    }

    pub fn go(&mut self) {
        self.held = false;
    }

    /// Whether the next one may go at once. Not while there is more to take: only then is it known how much
    /// waits, and until then there is always something else to wake the connection.
    ///
    /// No timer: on Windows it comes only every 15 ms or so.
    ///
    /// 下一条能不能马上发。`more` 表示通道里还有没收的：先收完才知道积压了多少，而且有东西可收时，主循环
    /// 总会再转过来。不靠定时器：Windows 上它大约 15 毫秒才来一次。
    pub fn ready(&self, more: bool) -> bool {
        !self.held && !self.waiting.is_empty() && (!more || self.is_full())
    }

    /// The next one, a block with no more than `most` bytes of content. A compressed one cannot be cut and
    /// stays whole; the wait after it is as much longer (`qrd_yield::Lane::sent`).
    pub fn next(&mut self, most: usize) -> Option<Data> {
        if let Some(Data::FileBlockFromCM {
            id,
            file_num,
            data,
            compressed: false,
            conn_id,
        }) = self.waiting.front_mut().filter(|_| most > 0)
        {
            if data.len() > most {
                self.bytes -= most;
                return Some(Data::FileBlockFromCM {
                    id: *id,
                    file_num: *file_num,
                    data: data.split_to(most),
                    compressed: false,
                    conn_id: *conn_id,
                });
            }
        }
        let next = self.waiting.pop_front();
        self.bytes -= next.as_ref().and_then(content).map_or(0, |b| b.len());
        next
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.bytes >= FULL
    }

    /// Whether the connection manager has to be told to stop reading, or to go on.
    pub fn pause(&mut self) -> Option<bool> {
        let want = if self.paused {
            self.bytes > LOW
        } else {
            self.is_full()
        };
        (want != self.paused).then(|| {
            self.paused = want;
            want
        })
    }
}

/// The job and the connection it is of.
fn job(data: &Data) -> Option<(i32, i32)> {
    match data {
        Data::ReadJobInitResult { id, conn_id, .. }
        | Data::FileBlockFromCM { id, conn_id, .. }
        | Data::FileReadDone { id, conn_id, .. }
        | Data::FileReadError { id, conn_id, .. }
        | Data::FileDigestFromCM { id, conn_id, .. } => Some((*id, *conn_id)),
        _ => None,
    }
}

pub fn content(data: &Data) -> Option<&Bytes> {
    match data {
        Data::FileBlockFromCM { data, .. } => Some(data),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(data: Vec<u8>, compressed: bool) -> Data {
        block_of(1, data, compressed)
    }

    fn block_of(id: i32, data: Vec<u8>, compressed: bool) -> Data {
        Data::FileBlockFromCM {
            id,
            file_num: 0,
            data: data.into(),
            compressed,
            conn_id: 7,
        }
    }

    #[test]
    fn qrd_file_queue_keeps_order_and_content() {
        let mut q = FileQueue::default();
        let jobs = HashSet::from([1]);
        assert!(q.take(7, &jobs, Data::Close).is_some());
        let all: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        let list = Data::ReadJobInitResult {
            id: 1,
            file_num: 0,
            include_hidden: false,
            conn_id: 7,
            result: Ok(vec![]),
        };
        let done = Data::FileReadDone {
            id: 1,
            file_num: 1,
            conn_id: 7,
        };
        let end = block(vec![], false); // of a file
        for d in [
            list,
            block(all.clone(), false),
            end,
            block(all[..40_000].to_vec(), true),
            done,
        ] {
            assert!(q.take(7, &jobs, d).is_none());
        }
        // Another connection's is nobody's.
        assert!(q
            .take(
                8,
                &jobs,
                Data::FileReadDone {
                    id: 1,
                    file_num: 1,
                    conn_id: 7
                }
            )
            .is_none());
        assert!(matches!(
            q.next(16_384),
            Some(Data::ReadJobInitResult { .. })
        ));
        let mut got = vec![];
        while got.len() < all.len() {
            let d = q.next(16_384).unwrap();
            let part = content(&d).unwrap();
            assert!(part.len() <= 16_384 && !part.is_empty());
            got.extend_from_slice(part);
        }
        assert_eq!(got, all);
        assert_eq!(content(&q.next(16_384).unwrap()).unwrap().len(), 0);
        assert_eq!(content(&q.next(16_384).unwrap()).unwrap().len(), 40_000);
        assert!(matches!(q.next(16_384), Some(Data::FileReadDone { .. })));
        assert!(q.is_empty() && q.next(1).is_none() && q.bytes == 0);
    }

    #[test]
    fn qrd_file_queue_forgets_a_cancelled_job() {
        let mut q = FileQueue::default();
        let mut jobs = HashSet::from([1, 2]);
        let done = |id| Data::FileReadDone {
            id,
            file_num: 0,
            conn_id: 7,
        };
        for i in 0..64u8 {
            q.take(7, &jobs, block_of(1, vec![1; 128 * 1024], i % 2 == 0));
            if i % 16 == 0 {
                q.take(7, &jobs, block_of(2, vec![i; 1000], false));
            }
        }
        q.take(7, &jobs, done(1));
        q.take(7, &jobs, done(2));
        assert_eq!(q.pause(), Some(true));
        // It is cancelled in the middle of a block.
        q.next(5000);
        jobs.remove(&1);
        q.forget(1);
        // The connection manager may go on, for the other job.
        assert_eq!((q.pause(), q.bytes), (Some(false), 4000));
        // What was still on its way counts for nothing, not even as something that waits.
        q.take(7, &jobs, block_of(1, vec![1; 128 * 1024], false));
        q.take(7, &jobs, done(1));
        assert_eq!(q.bytes, 4000);
        // The other job has all it had, in order, and at once.
        for i in [0, 16, 32, 48] {
            let d = q.next(16_384).unwrap();
            assert_eq!(job(&d), Some((2, 7)));
            assert_eq!(content(&d).unwrap()[..], [i; 1000]);
        }
        assert!(matches!(
            q.next(16_384),
            Some(Data::FileReadDone { id: 2, .. })
        ));
        assert!(q.is_empty());
        q.forget(2);
        assert_eq!((q.pause(), q.bytes), (None, 0));
    }

    #[test]
    fn qrd_file_queue_waits_for_no_timer() {
        let mut q = FileQueue::default();
        let jobs = HashSet::from([1]);
        assert!(!q.ready(false) && !q.ready(true));
        q.take(7, &jobs, block(vec![0; 1000], false));
        // At once, unless there is more to take first, but for a full queue.
        assert!(q.ready(false) && !q.ready(true));
        q.hold();
        assert!(!q.ready(false));
        for _ in 0..64 {
            q.take(7, &jobs, block(vec![0; 128 * 1024], false));
        }
        assert!(!q.ready(true));
        q.go();
        assert!(q.ready(true));
    }

    #[test]
    fn qrd_file_queue_stops_the_reading() {
        let mut q = FileQueue::default();
        let mut asked = vec![];
        for i in 0..100 {
            q.take(7, &HashSet::from([1]), block(vec![0; 128 * 1024], false));
            asked.extend(q.pause().map(|p| (i, p)));
        }
        assert_eq!(asked, [(63, true)]);
        while q.next(64 * 1024).is_some() {
            asked.extend(q.pause().map(|p| (q.bytes >> 20, p)));
        }
        assert_eq!(asked[1..], [(4, false)]);
    }
}
