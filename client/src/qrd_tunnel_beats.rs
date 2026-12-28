//! Signs of life inside a tunnel that carries nothing at the moment. A device that lost its power
//! closes nothing, and an idle tunnel would look alive for hours.
//!
//! They are empty frames, which every version passes on as nothing. The controller sends one when the
//! tunnel starts; a device that knows what it means answers from then on every [`BEAT`]. One that
//! does not (up to b76) never sends any, and then silence means nothing. Only encrypted tunnels
//! have frames that can be empty.
//!
//! A relay up to b83 keeps the controller's empty frame to itself if a leg is a WebSocket, so a device
//! whose signs are not empty ([`sign_for`]) does not wait to be asked.
//!
//! The device's end uses [`Beats`]; the controller's is `port_forward::run_forward`.
//!
//! 隧道空闲时的存活信号。断电的设备不会关闭连接，空闲的隧道会好几个小时看起来都正常。信号是空帧，各个
//! 版本都会当作没有内容放过。控制端在隧道开始时先发一个；认得它的设备从此每隔 [`BEAT`] 发一个。不认得的
//! （b76 及以前）从不发，这时安静不说明什么。只有加密的隧道才有帧，也才有空帧。b83 及以前的中继，只要有一段是
//! WebSocket，就会吞掉控制端的空帧，所以信号不是空帧的设备（[`sign_for`]）不等对方询问。被控端用 [`Beats`]，
//! 控制端是 `port_forward::run_forward`。

use crate::client::{QRD_CAP_TUNNEL_END, QRD_CAP_TUNNEL_SIGN};
use hbb_common::{
    stream::Sign,
    tokio::time::{interval, Interval, MissedTickBehavior},
};
use std::time::Duration;

/// How often the device sends one.
const BEAT: Duration = Duration::from_secs(15);
/// After this long without a sign the controller waits a fifth of it more. Two minutes in all, so that a short break of the network or a computer that has just woken
/// up does not end a tunnel that TCP would have saved.
///
/// 这么久没有收到信号后，控制端再等它的五分之一。合计两分钟，短时断网或电脑刚唤醒时，不会
/// 断掉 TCP 本来能恢复的隧道。
pub const SILENCE: Duration = Duration::from_secs(100);

/// The one to send to a controller with these `LoginRequest.qrd_caps`: if possible one that also keeps
/// an older relay from ending the tunnel. `sealed`: the tunnel is encrypted from end to end
/// (`Stream::can_say_end`), without that there is only the empty one.
///
/// 对 `LoginRequest.qrd_caps` 为此值的控制端应该发哪一种：尽量用能让旧中继也不断开隧道的。`sealed` 表示隧道是
/// 端到端加密的（`Stream::can_say_end`），否则只能发空帧。
pub fn sign_for(caps: u32, sealed: bool) -> Sign {
    if !sealed {
        Sign::Empty
    } else if caps & QRD_CAP_TUNNEL_SIGN != 0 {
        Sign::Byte
    } else if caps & QRD_CAP_TUNNEL_END == 0 {
        Sign::Sealed
    } else {
        // b83.
        Sign::Empty
    }
}

/// The device's end.
pub struct Beats {
    timer: Interval,
    wanted: bool,
    asked: bool,
}

impl Beats {
    pub fn new() -> Self {
        Self::every(BEAT)
    }

    pub fn every(d: Duration) -> Self {
        let mut timer = interval(d);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            timer,
            wanted: false,
            asked: false,
        }
    }

    /// Sends them without being asked, the first one a [`BEAT`] from now.
    pub fn unasked(&mut self) {
        self.wanted = true;
        self.timer.reset();
    }

    /// The controller has sent one. The first one asks for ours.
    pub fn asked(&mut self) {
        if !self.asked {
            self.asked = true;
            self.wanted = true;
            self.timer.reset_immediately();
        }
    }

    /// Ends when the next one is to be sent; never if none are wanted.
    pub async fn due(&mut self) {
        if !self.wanted {
            std::future::pending::<()>().await;
        }
        self.timer.tick().await;
    }
}

/// For tests that stand for one end.
#[cfg(test)]
pub async fn send_beat(stream: &mut hbb_common::Stream) {
    hbb_common::timeout(200, stream.send_bytes(Default::default()))
        .await
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{timeout, tokio};

    #[test]
    fn qrd_beats_each_controller_gets_one_it_knows() {
        let b84 = QRD_CAP_TUNNEL_END | QRD_CAP_TUNNEL_SIGN;
        assert_eq!(sign_for(0, true), Sign::Sealed);
        assert_eq!(sign_for(QRD_CAP_TUNNEL_END, true), Sign::Empty);
        assert_eq!(sign_for(b84, true), Sign::Byte);
        for caps in [0, QRD_CAP_TUNNEL_END, b84] {
            assert_eq!(sign_for(caps, false), Sign::Empty);
        }
    }

    #[tokio::test]
    async fn qrd_beats_only_when_asked() {
        let mut b = Beats::every(Duration::from_millis(50));
        assert!(timeout(300, b.due()).await.is_err());
        b.asked();
        for _ in 0..3 {
            timeout(1_000, b.due()).await.unwrap();
        }
        // Asked again and again, as a hostile end might: no answer to each.
        // 对方不断发送也不会逐个应答。
        let mut slow = Beats::every(Duration::from_secs(60));
        slow.asked();
        slow.due().await;
        slow.asked();
        assert!(timeout(200, slow.due()).await.is_err());
        // Without being asked not at once, and the first question still gets its answer.
        // 不等询问时不是立即发；第一次询问仍会得到应答。
        let mut own = Beats::every(Duration::from_secs(60));
        own.unasked();
        assert!(timeout(200, own.due()).await.is_err());
        own.asked();
        timeout(1_000, own.due()).await.unwrap();
    }
}
