//! Ports for tests that start something which must be told its port. Shared by the unit tests
//! and the programs in `tests/`.

use hbb_common::sodiumoxide::randombytes::randombytes_uniform;
use std::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicU32, Ordering},
        OnceLock,
    },
};

/// How many ports from [`Ports::base`] on may be used.
pub const USABLE: u16 = 9;
/// Below 10000 other services are likelier. 32000 is under where Linux (32768) and macOS (49152)
/// begin to take ports for outgoing connections by themselves.
const FROM: u16 = 10_000;
const TO: u16 = 32_000;

/// Ports in a row that were free, TCP and UDP. The one after them is listened on for as long as
/// this lives: whoever else takes ports this way, in this program or another, finds that one in
/// use and goes on to others.
pub struct Ports {
    pub base: u16,
    _claim: TcpListener,
}

/// Where the system takes the ports of outgoing connections, if it can be told: it may have been
/// set to begin lower. Only Linux says so in a file.
fn outgoing() -> (u16, u16) {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut n = s.split_whitespace().map(|x| x.parse().ok());
            Some((n.next()??, n.next()??))
        })
        .unwrap_or((u16::MAX, u16::MAX))
}

/// The first ports of all groups between [`FROM`] and [`TO`] that are clear of `outgoing`; of
/// all groups if none is, as trying is then all that can be done.
fn groups(outgoing: (u16, u16)) -> Vec<u16> {
    let all = || (FROM..TO).step_by(USABLE as usize + 1);
    let clear: Vec<u16> = all()
        .filter(|b| b + USABLE < outgoing.0 || *b > outgoing.1)
        .collect();
    if clear.is_empty() {
        all().collect()
    } else {
        clear
    }
}

fn is_free(port: u16) -> bool {
    let at = ("127.0.0.1", port);
    // macOS lets this address be bound beside a listener on all of them, so that one is asked for.
    TcpListener::bind(at).is_ok() && UdpSocket::bind(at).is_ok() && TcpStream::connect(at).is_err()
}

pub fn take() -> Ports {
    // Its random numbers are only safe among threads after this.
    hbb_common::sodiumoxide::init().unwrap();
    static GROUPS: OnceLock<Vec<u16>> = OnceLock::new();
    static NEXT: OnceLock<AtomicU32> = OnceLock::new();
    let groups = GROUPS.get_or_init(|| groups(outgoing()));
    // Not all programs begin with the same ones.
    let next = NEXT.get_or_init(|| AtomicU32::new(randombytes_uniform(groups.len() as u32)));
    for _ in 0..groups.len() {
        let base = groups[next.fetch_add(1, Ordering::Relaxed) as usize % groups.len()];
        // First the claim: the trial must not be in the way of somebody who has it.
        let Ok(claim) = TcpListener::bind(("127.0.0.1", base + USABLE)) else {
            continue;
        };
        if (base..base + USABLE).all(is_free) {
            return Ports {
                base,
                _claim: claim,
            };
        }
    }
    panic!("no {USABLE} free ports in a row between {FROM} and {TO}");
}

#[test]
fn ports_are_clear_of_outgoing_ones_and_taken_once() {
    let clear = |out: (u16, u16)| {
        let g = groups(out);
        assert!(g.iter().all(|b| *b >= FROM && b + USABLE < TO), "{out:?}");
        g.iter().all(|b| b + USABLE < out.0 || *b > out.1)
    };
    assert!(clear((32_768, 60_999)) && clear((15_000, 60_999)) && clear((1024, 20_000)));
    assert_eq!(groups((32_768, 60_999)).len(), 2200);
    // Nothing is left: better any than none.
    assert_eq!(groups((1024, 65_535)).len(), 2200);

    let held: Vec<Ports> = (0..20).map(|_| take()).collect();
    let mut bases: Vec<u16> = held.iter().map(|p| p.base).collect();
    bases.sort();
    bases.dedup();
    assert_eq!(bases.len(), held.len());
    // What keeps another program away.
    for p in &held {
        assert!(TcpListener::bind(("127.0.0.1", p.base + USABLE)).is_err());
    }
}
