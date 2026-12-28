//! A picture and a file of the same controller over one narrow link, with the real `VideoQoS` and the
//! real `Lane`, in simulated time (doc 74, A4). Shows what making way costs the file and gives the
//! picture:
//!
//!   cargo test --lib --features flutter -- qrd_yield_sim --nocapture
//!
//! The link is one queue with a limited buffer; what the file sends beyond it is lost and sent again,
//! and its window grows and shrinks as TCP's does. Simplified: the picture loses nothing, only waits.
//!
//! What comes out depends on moments: a trouble that begins half a second later may meet the file at
//! another speed. So one run proves nothing. Every case runs [`SEEDS`] times, each a little different
//! ([`Shake`]), and is judged by the middle one and the worst one. For the same seed the result is the same
//! on any computer, however busy.
//!
//! 结果取决于时机：拥塞晚半秒开始，文件可能就处在另一个速度上，所以跑一次说明不了什么。每种情况跑
//! [`SEEDS`] 次，每次略有不同（[`Shake`]），按中位数和最差值判断。同一个种子在任何机器上结果都一样。

use super::*;
use crate::server::qrd_yield::{worst, Change, Lane, Turn, BLOCK};

const ID: i32 = 1;
const PACKET: usize = 1460;
/// What the encoder makes of ratio 1.
const FULL_KBPS: f32 = 6000.0;

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    kbps: u64,
    /// There and back, ms.
    rtt: u64,
    /// The queue holds this much, in ms at full rate.
    buffer: u64,
    file: usize,
    moving: fn(u64) -> bool,
    /// Only so many kbps for so many ms, from [`DIP_AT`] after the file has started.
    dip: Option<(u64, u64)>,
    /// And again at this interval, for [`AGAIN_FOR`].
    every: Option<u64>,
    /// The file cannot be read for the last so many ms of every so many.
    disk: Option<(u64, u64)>,
}

/// The picture is there for this long before the file starts.
const FILE_AT: u64 = 15_000;
const DIP_AT: u64 = 10_000;
const AGAIN_FOR: u64 = 40_000;

#[derive(Debug, Default)]
struct Outcome {
    /// Until all of the file had arrived, ms.
    file: u64,
    kbps: u64,
    fps: f32,
    /// Of the time, not of the frames: were it by frames, more of them in a slower minute would count
    /// as a slower picture.
    p50: u32,
    p95: u32,
    steps: usize,
    /// After the dip, until the file has for a second gone at four fifths of what it did before, ms.
    back: Option<u64>,
    /// When the last limit ended, ms after the file began; with dips the limit that came of the last one,
    /// ms after it. What the picture needs long after that is another matter.
    free: u64,
}

enum Item {
    File(usize),
    Frame(usize, u64),
    Ping(u64),
}

const SEEDS: u64 = 9;

/// What is different from one run to the next, from its seed alone.
struct Shake(u64);

impl Shake {
    /// 0 to `most`.
    fn upto(&mut self, most: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) % (most + 1)
    }

    /// Up to so many percent more or less.
    fn about(&mut self, x: u64, percent: u64) -> u64 {
        x * (100 - percent) / 100 + self.upto(x * percent / 50)
    }
}

/// From when to when the link is bad.
fn dips(c: &Case, file_at: u64, shake: &mut Shake) -> Vec<(u64, u64, u64)> {
    let Some((kbps, ms)) = c.dip else {
        return vec![];
    };
    let end = file_at + DIP_AT + AGAIN_FOR;
    let mut all = vec![];
    let mut t = file_at + DIP_AT;
    while t < end {
        all.push((t, t + shake.about(ms, 30), kbps));
        let Some(every) = c.every else { break };
        t += shake.about(every, 20);
    }
    all
}

fn run(c: Case, yields: bool, seed: u64) -> Outcome {
    let mut shake = Shake(seed);
    let file_at = FILE_AT + shake.upto(2000);
    let dips = dips(&c, file_at, &mut shake);
    let last_dip = dips.last().map(|d| d.1);
    // So far from the real time that this has no part in it, however long the run takes.
    let began = Instant::now() + Duration::from_secs(3600);
    let at = |t: u64| began + Duration::from_millis(t);
    let mut q = VideoQoS::default();
    q.on_connection_open(ID);
    q.new_user_instant = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    q.adjust_ratio_instant = began;
    // The first delay changes the ratio, but not on Linux: here by the seed, on every system.
    q.users.get_mut(&ID).unwrap().delay.fps = Some(q.highest_fps());
    let mut first = seed % 2 == 0;
    q.abr_config = true;
    q.new_display("d".to_owned());
    q.set_support_changing_quality("d", true);
    q.link.period_start = began;
    q.link.fps_changed = began;
    q.link.last_increase = began;
    q.link.scale_changed = began;

    let mut lane = Lane::default();
    let mut line: VecDeque<Item> = VecDeque::new();
    let (mut queued, mut credit) = (0usize, 0f64);
    // On the way back, by time of arrival.
    let mut back: VecDeque<(u64, Item)> = VecDeque::new();
    // The file: not yet read, in the socket, on its way, arrived.
    let (mut left, mut socket, mut flying, mut arrived) = (c.file, 0usize, 0usize, 0usize);
    let (mut cwnd, mut slow_start, mut lost_at) = (10.0 * PACKET as f64, true, 0u64);
    let (mut asked, mut next_frame, mut frames) = (0u64, 0u64, 0usize);
    let (mut sent_frames, mut n, mut waits) = (0usize, 0u64, None);
    let mut out = Outcome::default();
    let mut latency: Vec<u32> = vec![];
    let mut pictured = 0;
    let (mut shown, mut bytes, mut last_ack) = (0u64, 0u64, 0u64);
    // What had arrived a second ago, and before the dip.
    let (mut history, mut before) = (VecDeque::new(), 0);

    // The way takes longer now and then, but nothing overtakes on it.
    let (mut way, mut arrives) = (c.rtt, 0);
    let mut limited = 0;
    let mut full = None;

    for t in 0..600_000u64 {
        if t % 100 == 0 {
            way = c.rtt + shake.upto(c.rtt / 5 + 2);
        }
        let with_file = t >= file_at;
        if t == file_at {
            pictured = t / 100;
        }
        let dip = dips.iter().find(|d| (d.0..d.1).contains(&t));
        let line_kbps = dip.map_or(c.kbps, |d| d.2);
        let limit = (line_kbps * c.buffer / 8) as usize;
        if t % 1000 == 0 {
            line.push_back(Item::Ping(t));
            queued += 100;
            q.update_display_data_at(at(t), "d", std::mem::take(&mut sent_frames));
        }
        q.store_bitrate((FULL_KBPS * q.ratio) as u32);
        // The picture.
        if t >= next_frame {
            let moving = (c.moving)(t);
            let tight = matches!(q.link.last_congested, Some(x) if at(t).saturating_duration_since(x) < TIGHT_INFLIGHT_FOR);
            if frames >= if tight { 1 } else { 3 } {
                q.link_blocked(Duration::from_millis(1));
                q.link_blocked_by(ID, Duration::from_millis(1));
                let since = *waits.get_or_insert(t);
                if t >= since + 200 {
                    q.link_waiting_at(at(t), &[ID], at(since));
                }
            } else {
                if waits.take().is_some() {
                    q.link_waiting_at(at(t), &[], at(t));
                }
                let fps = q.fps() as u64;
                n += 1;
                let size = if moving {
                    q.bitrate() as u64 * 125 / fps * (80 + n * 37 % 41) / 100
                } else {
                    300
                };
                line.push_back(Item::Frame(size as usize, t));
                queued += size as usize;
                frames += 1;
                sent_frames += moving as usize;
                next_frame = t + if moving { 1000 / fps } else { 500 };
            }
        }
        // The file: the connection's loop, then TCP.
        let read = c
            .disk
            .map_or(true, |(every, stop)| t % every < every - stop);
        // Sending waits as long as nothing more fits in.
        let fits = socket < 512 * 1024;
        if !fits {
            full.get_or_insert(t);
        } else if let Some(since) = full.take() {
            lane.waited(t, t - since);
        }
        if read && with_file && left > 0 && fits && t >= asked {
            let look = |room| {
                if room && yields {
                    q.files_have_room(ID, at(t));
                }
                let p = q.picture_at(at(t), ID).filter(|_| yields);
                worst(p.into_iter(), |f| {
                    Some(f.saturating_duration_since(began).as_millis() as u64)
                })
            };
            let (turn, change) = lane.turn(t, look);
            out.steps += change.is_some() as usize;
            if matches!(change, Some(Change::On(_))) {
                limited = t;
            } else if change.is_some() && last_dip.map_or(true, |d| limited < d + 2000) {
                out.free = t.saturating_sub(last_dip.unwrap_or(file_at));
            }
            match turn {
                Turn::Send(most) => {
                    let n = most.min(BLOCK).min(left);
                    left -= n;
                    socket += n;
                    lane.sent(t, n);
                }
                Turn::Wait(d) => asked = t + d.as_millis() as u64,
            }
        }
        while socket > 0 && ((flying + PACKET) as f64) < cwnd {
            let n = PACKET.min(socket);
            if queued + n > limit {
                slow_start = false;
                if t >= lost_at + c.rtt + c.buffer {
                    lost_at = t;
                    cwnd = (cwnd * 0.7).max(4.0 * PACKET as f64);
                }
                break;
            }
            socket -= n;
            flying += n;
            queued += n;
            line.push_back(Item::File(n));
        }
        // The link.
        credit += line_kbps as f64 / 8.0;
        while let Some(first) = line.front() {
            let n = match first {
                Item::File(n) | Item::Frame(n, _) => *n,
                Item::Ping(_) => 100,
            };
            if credit < n as f64 {
                break;
            }
            credit -= n as f64;
            queued -= n;
            arrives = arrives.max(t + way);
            back.extend(line.pop_front().map(|i| (arrives, i)));
        }
        if line.is_empty() {
            credit = 0.0;
        }
        while back.front().is_some_and(|b| b.0 <= t) {
            match back.pop_front().unwrap().1 {
                Item::File(n) => {
                    // As in TCP the window does not grow while the file does not fill it, or the end of
                    // a limit would come with a burst that is not there in truth.
                    let used = (flying + 2 * PACKET) as f64;
                    if slow_start && used * 2.0 > cwnd {
                        cwnd += n as f64;
                    } else if !slow_start && used > cwnd {
                        cwnd += (PACKET * n) as f64 / cwnd;
                    }
                    flying -= n;
                    arrived += n;
                }
                Item::Frame(n, sent) => {
                    frames -= 1;
                    let ms = (t - sent) as u32;
                    let rate = n as u64 * 8 / (t - last_ack).max(10);
                    let rate = (sent < last_ack).then_some(rate as u32);
                    last_ack = t;
                    q.link_ack_at(at(t), ID, rate, ms, n);
                    if with_file {
                        // Once for every tenth of a second it took to come.
                        latency.extend((pictured..t / 100).map(|_| ms));
                        pictured = t / 100;
                        shown += 1;
                        bytes += n as u64;
                    }
                }
                Item::Ping(sent) => {
                    q.user_network_delay_at(at(t), ID, (t - sent) as u32);
                    if std::mem::take(&mut first) {
                        q.adjust_ratio(false, at(t));
                    }
                }
            }
        }
        history.push_back(arrived);
        let second = arrived - history[0];
        if history.len() == 1000 {
            history.pop_front();
        }
        if t == file_at + DIP_AT {
            before = arrived * 1000 / DIP_AT as usize;
        }
        let over = last_dip.and_then(|d| t.checked_sub(d));
        if out.back.is_none() && over.is_some() && second >= before / 5 * 4 {
            out.back = over;
        }
        if arrived == c.file {
            out.file = t - file_at;
            break;
        }
    }
    assert_eq!(arrived, c.file, "{}: the file never got there", c.name);
    latency.sort_unstable();
    let part = |p: usize| latency.get(latency.len() * p / 100).copied().unwrap_or(0);
    out.kbps = bytes * 8 / out.file;
    out.fps = shown as f32 * 1000.0 / out.file as f32;
    (out.p50, out.p95) = (part(50), part(95));
    out
}

const MB: usize = 1 << 20;

fn cases() -> Vec<Case> {
    let case = |name, kbps, rtt, buffer, file, moving| Case {
        name,
        kbps,
        rtt,
        buffer,
        file,
        moving,
        dip: None,
        every: None,
        disk: None,
    };
    let (moves, still): (fn(u64) -> bool, fn(u64) -> bool) = (|_| true, |_| false);
    let at_times: fn(u64) -> bool = |t| t / 10_000 % 2 == 0;
    vec![
        case("5M moving", 5_000, 40, 300, 20 * MB, moves),
        case("10M moving", 10_000, 40, 300, 40 * MB, moves),
        case("10M deep buffer", 10_000, 40, 1000, 40 * MB, moves),
        case("10M short buffer", 10_000, 40, 50, 40 * MB, moves),
        case("20M moving", 20_000, 40, 300, 80 * MB, moves),
        case("10M long way", 10_000, 200, 300, 40 * MB, moves),
        case("10M moves at times", 10_000, 40, 300, 40 * MB, at_times),
        case("10M still", 10_000, 40, 300, 40 * MB, still),
        case("200M moving", 200_000, 5, 50, 400 * MB, moves),
        Case {
            dip: Some((8_000, 20_000)),
            ..case("50M, 8M for 20 s", 50_000, 40, 300, 250 * MB, moves)
        },
    ]
}

/// Without and with making way, for every seed.
struct Runs(Vec<(Outcome, Outcome)>);

impl Runs {
    fn of(c: Case) -> Self {
        Self(std::thread::scope(|s| {
            let one = |seed| s.spawn(move || (run(c, false, seed), run(c, true, seed)));
            let all: Vec<_> = (0..SEEDS).map(one).collect();
            all.into_iter().map(|r| r.join().unwrap()).collect()
        }))
    }

    /// Least, middle and most.
    fn sorted(&self, of: impl Fn(&(Outcome, Outcome)) -> f32) -> [f32; 3] {
        let mut all: Vec<f32> = self.0.iter().map(of).collect();
        all.sort_by(f32::total_cmp);
        [all[0], all[all.len() / 2], all[all.len() - 1]]
    }

    /// The middle ones, before and after.
    fn mid(&self, of: impl Fn(&Outcome) -> f32) -> (f32, f32) {
        (self.sorted(|r| of(&r.0))[1], self.sorted(|r| of(&r.1))[1])
    }

    /// What it costs the file, s.
    fn cost(&self) -> [f32; 3] {
        self.sorted(|(a, b)| (b.file as f32 - a.file as f32) / 1000.0)
    }

    fn print(&self, name: &str) {
        let (file, kbps) = (
            self.mid(|o| o.file as f32 / 1000.0),
            self.mid(|o| o.kbps as f32),
        );
        let (fps, worst) = (self.mid(|o| o.fps), self.sorted(|r| r.1.fps)[0]);
        let (p50, p95) = (self.mid(|o| o.p50 as f32), self.mid(|o| o.p95 as f32));
        let free = self.sorted(|r| r.1.free as f32 / 1000.0);
        println!(
            "{name:18} | {:5.1} -> {:5.1} (+{:4.1}) | {:4.0} -> {:4.0} | {:4.1} -> {:4.1} ({:4.1}) | {:3.0} -> {:3.0} | {:3.0} -> {:3.0} | {:4.1} ({:4.1})",
            file.0, file.1, self.cost()[2], kbps.0, kbps.1, fps.0, fps.1, worst, p50.0, p50.1, p95.0, p95.1, free[1], free[2],
        );
    }
}

/// In brackets the worst of all seeds.
fn head() {
    println!("                   | file s                 | picture kbps | fps                 | ms p50     | ms p95     | last limit over, s");
}

#[test]
fn qrd_yield_sim() {
    head();
    for c in cases() {
        let r = Runs::of(c);
        r.print(c.name);
        for (a, b) in &r.0 {
            // A picture that is not forced down costs the file nothing.
            if c.name.contains("still") || b.steps == 0 {
                assert_eq!((b.steps, a.file), (0, b.file), "{}", c.name);
            } else {
                assert!(b.file < a.file * 2, "{}", c.name);
                assert!(b.p50 <= a.p50, "{}", c.name);
                assert!(b.fps >= a.fps, "{}: {} {}", c.name, a.fps, b.fps);
            }
        }
    }
}

const LINKS: [(u64, u64, u64); 5] = [
    (5, 40, 300),
    (10, 40, 300),
    (20, 40, 300),
    (50, 40, 50),
    (200, 5, 50),
];

/// Five speeds, four situations. After a link that was bad for a moment the file is soon as fast as it
/// was: that the picture gets its bitrate back only slowly does not count (review of doc 74, A4).
#[test]
fn qrd_yield_sim_short_trouble() {
    let moves: fn(u64) -> bool = |_| true;
    let at_times: fn(u64) -> bool = |t| t / 10_000 % 2 == 0;
    head();
    let mut late = vec![];
    for (mbps, rtt, buffer) in LINKS {
        for (what, moving, dip) in [
            ("moving", moves, None),
            ("1 s bad", moves, Some((1000, 1000))),
            ("5 s bad", moves, Some((1000, 5000))),
            ("at times", at_times, None),
        ] {
            let r = Runs::of(Case {
                name: what,
                kbps: mbps * 1000,
                rtt,
                buffer,
                // For a minute.
                file: mbps as usize * 1_000_000 / 8 * 60,
                moving,
                dip,
                every: None,
                disk: None,
            });
            r.print(&format!("{mbps:3}M {what}"));
            // Where there is room for both, nothing else is in the way of the file.
            if mbps >= 50 && r.cost()[2] > 5.0 {
                late.push((mbps, what, r.cost()));
            }
        }
    }
    assert!(late.is_empty(), "{late:?}");
}

/// The same with other links and other bad moments.
#[test]
fn qrd_yield_sim_bad_moments_cost_little() {
    let mut late = vec![];
    for (kbps, rtt) in [(50_000, 40), (200_000, 5)] {
        for buffer in [50, 300] {
            let c = Case {
                name: "bad moment",
                kbps,
                rtt,
                buffer,
                file: kbps as usize / 8 * 1000 * 40,
                moving: |_| true,
                dip: None,
                every: None,
                disk: None,
            };
            // Where picture and file are in each other's way all the time, that has its price without a
            // bad moment, too.
            let usual = Runs::of(c).cost();
            for dip in [(1000, 500), (1000, 1000), (3000, 1000), (1000, 5000)] {
                let cost = Runs::of(Case {
                    dip: Some(dip),
                    ..c
                })
                .cost();
                println!("{kbps} kbps, buffer {buffer}, {dip:?}: {cost:.1?}, without {usual:.1?}");
                if cost[1] > usual[1] + 5.0 || cost[2] > usual[2] + 10.0 {
                    late.push((kbps / 1000, buffer, dip, cost, usual));
                }
            }
        }
    }
    assert!(late.is_empty(), "{late:?}");
}

/// Bad for a second, over and over.
#[test]
fn qrd_yield_sim_bad_again_and_again() {
    head();
    let mut late = vec![];
    for (mbps, rtt, buffer) in [(30, 30, 80), (50, 40, 50), (100, 10, 50), (200, 5, 50)] {
        for every in [3, 5, 8, 12, 20] {
            let r = Runs::of(Case {
                name: "again and again",
                kbps: mbps * 1000,
                rtt,
                buffer,
                file: mbps as usize * 1_000_000 / 8 * 60,
                moving: |_| true,
                dip: Some((1000, 1000)),
                every: Some(every * 1000),
                disk: None,
            });
            r.print(&format!("{mbps:3}M every {every:2} s"));
            let (cost, free) = (r.cost(), r.sorted(|r| r.1.free as f32 / 1000.0));
            println!("      cost {cost:.1?} free {free:.1?}");
            // The files are not held back for long after what is over.
            let most = if every < 12 {
                (10.0, 20.0)
            } else {
                (8.0, 10.0)
            };
            if cost[1] > most.0 || cost[2] > most.1 || free[1] > 10.0 {
                late.push((mbps, every, cost, free));
            }
        }
    }
    assert!(late.is_empty(), "{late:?}");
}

/// The time it really takes has no part in it, nor has another run beside it.
#[test]
fn qrd_yield_sim_is_always_the_same() {
    let c = *cases().last().unwrap();
    let one = || format!("{:?}", run(c, true, 3));
    let first = one();
    std::thread::sleep(Duration::from_millis(1100));
    std::thread::scope(|s| {
        let all: Vec<_> = (0..8).map(|_| s.spawn(one)).collect();
        for x in all {
            assert_eq!(first, x.join().unwrap());
        }
    });
}

/// A disk that stops now and then is not a link that does (review of doc 74, A4): the files make way as
/// they do with a quick one.
#[test]
fn qrd_yield_sim_slow_disk() {
    head();
    let mut bad = vec![];
    for (mbps, rtt, buffer) in [(10, 40, 300), (10, 40, 1000), (20, 40, 300), (50, 40, 300)] {
        let run = |disk| {
            let c = Case {
                name: "disk",
                kbps: mbps * 1000,
                rtt,
                buffer,
                file: mbps as usize * 1_000_000 / 8 * 60,
                moving: |_| true,
                dip: None,
                every: None,
                disk,
            };
            let r = Runs::of(c);
            r.print(&match disk {
                None => format!("{mbps:3}M/{buffer} quick"),
                Some((every, stop)) => format!("{mbps:3}M/{buffer} {every}/{stop}"),
            });
            let steps = r.sorted(|r| r.1.steps as f32);
            println!("      on/off {steps:?}");
            (
                r.mid(|o| o.fps).1,
                steps[1],
                r.mid(|o| o.file as f32 / 1000.0).1,
            )
        };
        let quick = run(None);
        for disk in [
            (3000, 600),
            (3000, 1000),
            (5000, 1000),
            (1000, 600),
            (10_000, 1000),
            (400, 60),
        ] {
            let slow = run(Some(disk));
            // No more than six times a minute.
            if slow.0 < quick.0 * 0.8 || slow.1 * 10.0 > slow.2 {
                bad.push((mbps, buffer, disk, quick, slow));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:.1?}");
}

/// Links as they are at home, in one city or over Wi-Fi: fast, near, with a short queue. The picture is
/// never worse than without making way; with a queue of up to 50 ms there is no need to.
#[test]
fn qrd_yield_sim_home() {
    head();
    let mut bad = vec![];
    for mbps in [30, 50, 100] {
        for rtt in [5, 10, 15] {
            for buffer in [50, 100, 200] {
                let r = Runs::of(Case {
                    name: "home",
                    kbps: mbps * 1000,
                    rtt,
                    buffer,
                    file: mbps as usize * 1_000_000 / 8 * 90,
                    moving: |_| true,
                    dip: None,
                    every: None,
                    disk: None,
                });
                let name = format!("{mbps}M {rtt} ms/{buffer}");
                r.print(&name);
                for (a, b) in &r.0 {
                    if b.fps < a.fps || b.p50 > a.p50 || b.file >= a.file * 2 {
                        bad.push((name.clone(), a.fps, b.fps));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:.1?}");
}
