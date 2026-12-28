//! "Type it there": a text sent as if typed, for computers that do not share their clipboard
//! (doc 71 §4.2). In small pieces, so that it can be stopped and does not flood the other side.
//!
//! “逐字输入”：不碰剪贴板，把文字当作键盘输入发送。分成小段，可以中途停下。

use std::collections::VecDeque;

/// Characters at once, at most.
pub const LONGEST: usize = 2000;
const PIECE: usize = 50;
const EVERY: u64 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    Text(String),
    Enter,
    Tab,
}

/// Line breaks as one character each, and no other control characters: some of them would be
/// commands to whatever is in front over there.
/// 换行统一成一个字符，去掉其他控制字符：有的控制字符对远端最前面的程序来说是命令。
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| if c == '\r' { '\n' } else { c })
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// How many characters it would be, and how often Enter is pressed.
pub fn plan(text: &str) -> (usize, usize) {
    let t = clean(text);
    (t.chars().count(), t.matches('\n').count())
}

pub struct Typing {
    left: VecDeque<char>,
    all: usize,
    next_at: u64,
}

impl Typing {
    /// `None`: nothing to type, or too much.
    pub fn new(now: u64, text: &str) -> Option<Self> {
        let left: VecDeque<char> = clean(text).chars().collect();
        (1..=LONGEST).contains(&left.len()).then_some(Self {
            all: left.len(),
            left,
            next_at: now,
        })
    }

    /// Characters sent, of how many.
    pub fn progress(&self) -> (usize, usize) {
        (self.all - self.left.len(), self.all)
    }

    pub fn next(&mut self, now: u64) -> Vec<Piece> {
        let mut out = vec![];
        if now < self.next_at {
            return out;
        }
        self.next_at = now + EVERY;
        let n = self.left.len().min(PIECE);
        for c in self.left.drain(..n) {
            match (c, out.last_mut()) {
                ('\n', _) => out.push(Piece::Enter),
                ('\t', _) => out.push(Piece::Tab),
                (c, Some(Piece::Text(t))) => t.push(c),
                (c, _) => out.push(Piece::Text(c.into())),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_pieces_with_keys_between() {
        let text = format!("a\tb\r\n{}\u{1b}\u{7}\rend", "长".repeat(100));
        assert_eq!(plan(&text), (108, 2));
        let mut t = Typing::new(500, &text).unwrap();
        let mut out = vec![];
        let mut times = vec![];
        for now in (500..2000).step_by(50) {
            let p = t.next(now);
            if !p.is_empty() {
                times.push(now);
                out.push(p);
            }
        }
        assert_eq!(times, [500, 600, 700]);
        assert_eq!(t.progress(), (108, 108));
        let text = |s: &str| Piece::Text(s.into());
        assert_eq!(
            out[0],
            [
                text("a"),
                Piece::Tab,
                text("b"),
                Piece::Enter,
                text(&"长".repeat(46))
            ]
        );
        assert_eq!(out[2], [text(&"长".repeat(4)), Piece::Enter, text("end")]);
    }

    #[test]
    fn limits() {
        assert!(Typing::new(0, "").is_none());
        assert!(Typing::new(0, "\u{1}\u{2}").is_none());
        assert!(Typing::new(0, &"x".repeat(LONGEST)).is_some());
        assert!(Typing::new(0, &"x".repeat(LONGEST + 1)).is_none());
        // Counted after cleaning.
        assert!(Typing::new(0, &"x\u{1}".repeat(LONGEST)).is_some());
    }
}
