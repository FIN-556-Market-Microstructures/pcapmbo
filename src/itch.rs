//! Nasdaq TotalView-ITCH 5.0 messages.
//!
//! Every message starts with an 11-byte header: type (1), stock locate (2),
//! tracking number (2), timestamp (6, nanoseconds since midnight Eastern
//! Time). All integers are big-endian. Prices are integers with 4 implied
//! decimals (1234500 = $123.45).

use std::fmt;
use std::path::Path;

use crate::clock::{self, Date};
use crate::mold::{self, Session};
use crate::pcap;

/// Byte length of each ITCH 5.0 message type; 0 for types that don't exist.
pub const MESSAGE_LENGTHS: [u8; 256] = {
    let mut t = [0u8; 256];
    let types: [(u8, u8); 23] = [
        (b'S', 12),
        (b'R', 39),
        (b'H', 25),
        (b'Y', 20),
        (b'L', 26),
        (b'V', 35),
        (b'W', 12),
        (b'K', 28),
        (b'J', 35),
        (b'h', 21),
        (b'A', 36),
        (b'F', 40),
        (b'E', 31),
        (b'C', 36),
        (b'X', 23),
        (b'D', 19),
        (b'U', 35),
        (b'P', 44),
        (b'Q', 40),
        (b'B', 19),
        (b'I', 50),
        (b'N', 20),
        (b'O', 48),
    ];
    let mut i = 0;
    while i < types.len() {
        t[types[i].0 as usize] = types[i].1;
        i += 1;
    }
    t
};

/// A stock symbol, space-padded to 8 bytes as on the wire.
pub type Stock = [u8; 8];

/// The symbol without its padding.
pub fn stock_str(s: &Stock) -> &str {
    std::str::from_utf8(s).unwrap_or("").trim_end_matches(' ')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub msg_type: u8,
    pub locate: u16,
    pub tracking: u16,
    /// Nanoseconds since midnight, Eastern Time.
    pub timestamp: u64,
}

/// The fields of the message types a decoder needs. Other types are kept as
/// [`Body::Other`] with their type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// S: start/end of messages, system hours, market hours.
    SystemEvent { code: u8 },
    /// R: the day's mapping of a stock locate code to a symbol.
    StockDirectory {
        stock: Stock,
        market_category: u8,
        financial_status: u8,
        round_lot: u32,
    },
    /// H: halted, paused, quotation only, or trading.
    TradingAction {
        stock: Stock,
        state: u8,
        reason: [u8; 4],
    },
    /// A, or F when `mpid` is set.
    AddOrder {
        order_ref: u64,
        side: u8,
        shares: u32,
        stock: Stock,
        price: u32,
        mpid: Option<[u8; 4]>,
    },
    /// E: executed at the order's own price.
    OrderExecuted {
        order_ref: u64,
        shares: u32,
        match_number: u64,
    },
    /// C: executed at `price`, which differs from the order's.
    OrderExecutedWithPrice {
        order_ref: u64,
        shares: u32,
        match_number: u64,
        printable: bool,
        price: u32,
    },
    /// X: `shares` removed from the order.
    OrderCancel { order_ref: u64, shares: u32 },
    /// D: the whole order removed.
    OrderDelete { order_ref: u64 },
    /// U: `old_ref` cancelled, `new_ref` added on the same side.
    OrderReplace {
        old_ref: u64,
        new_ref: u64,
        shares: u32,
        price: u32,
    },
    /// P: execution against a non-displayed order.
    Trade {
        order_ref: u64,
        side: u8,
        shares: u32,
        stock: Stock,
        price: u32,
        match_number: u64,
    },
    /// Q: an auction (cross) print.
    CrossTrade {
        shares: u64,
        stock: Stock,
        price: u32,
        match_number: u64,
        cross_type: u8,
    },
    /// B: an execution was broken.
    BrokenTrade { match_number: u64 },
    /// Any other valid type (NOII, LULD, MWCB, IPO, RPII, ...).
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Msg {
    pub header: Header,
    pub body: Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Empty,
    UnknownType(u8),
    WrongLength {
        msg_type: u8,
        expected: usize,
        got: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Empty => write!(f, "empty message"),
            DecodeError::UnknownType(t) => write!(f, "unknown message type {t:#04x}"),
            DecodeError::WrongLength {
                msg_type,
                expected,
                got,
            } => write!(
                f,
                "message type {} should be {expected} bytes, got {got}",
                *msg_type as char
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}
fn u48_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v[2..].copy_from_slice(&b[at..at + 6]);
    u64::from_be_bytes(v)
}
fn stock_at(b: &[u8], at: usize) -> Stock {
    b[at..at + 8].try_into().unwrap()
}

/// Decodes one ITCH 5.0 message. The length must match the specification
/// exactly; anything else is an error, never a guess.
pub fn decode(m: &[u8]) -> Result<Msg, DecodeError> {
    let &t = m.first().ok_or(DecodeError::Empty)?;
    let expected = usize::from(MESSAGE_LENGTHS[usize::from(t)]);
    if expected == 0 {
        return Err(DecodeError::UnknownType(t));
    }
    if m.len() != expected {
        return Err(DecodeError::WrongLength {
            msg_type: t,
            expected,
            got: m.len(),
        });
    }
    let header = Header {
        msg_type: t,
        locate: u16_at(m, 1),
        tracking: u16_at(m, 3),
        timestamp: u48_at(m, 5),
    };
    let body = match t {
        b'S' => Body::SystemEvent { code: m[11] },
        b'R' => Body::StockDirectory {
            stock: stock_at(m, 11),
            market_category: m[19],
            financial_status: m[20],
            round_lot: u32_at(m, 21),
        },
        b'H' => Body::TradingAction {
            stock: stock_at(m, 11),
            state: m[19],
            reason: m[21..25].try_into().unwrap(),
        },
        b'A' | b'F' => Body::AddOrder {
            order_ref: u64_at(m, 11),
            side: m[19],
            shares: u32_at(m, 20),
            stock: stock_at(m, 24),
            price: u32_at(m, 32),
            mpid: (t == b'F').then(|| m[36..40].try_into().unwrap()),
        },
        b'E' => Body::OrderExecuted {
            order_ref: u64_at(m, 11),
            shares: u32_at(m, 19),
            match_number: u64_at(m, 23),
        },
        b'C' => Body::OrderExecutedWithPrice {
            order_ref: u64_at(m, 11),
            shares: u32_at(m, 19),
            match_number: u64_at(m, 23),
            printable: m[31] == b'Y',
            price: u32_at(m, 32),
        },
        b'X' => Body::OrderCancel {
            order_ref: u64_at(m, 11),
            shares: u32_at(m, 19),
        },
        b'D' => Body::OrderDelete {
            order_ref: u64_at(m, 11),
        },
        b'U' => Body::OrderReplace {
            old_ref: u64_at(m, 11),
            new_ref: u64_at(m, 19),
            shares: u32_at(m, 27),
            price: u32_at(m, 31),
        },
        b'P' => Body::Trade {
            order_ref: u64_at(m, 11),
            side: m[19],
            shares: u32_at(m, 20),
            stock: stock_at(m, 24),
            price: u32_at(m, 32),
            match_number: u64_at(m, 36),
        },
        b'Q' => Body::CrossTrade {
            shares: u64_at(m, 11),
            stock: stock_at(m, 19),
            price: u32_at(m, 27),
            match_number: u64_at(m, 31),
            cross_type: m[39],
        },
        b'B' => Body::BrokenTrade {
            match_number: u64_at(m, 11),
        },
        _ => Body::Other,
    };
    Ok(Msg { header, body })
}

/// The day's stock locate codes. Filled from Stock Directory (R) messages,
/// and, for captures that start after those were sent, from the symbol on
/// Add (A/F) and Trade (P) messages.
#[derive(Debug, Default, Clone)]
pub struct Symbols {
    by_locate: std::collections::HashMap<u16, Stock>,
}

impl Symbols {
    pub fn learn(&mut self, msg: &Msg) {
        let loc = msg.header.locate;
        match msg.body {
            Body::StockDirectory { stock, .. } => {
                self.by_locate.insert(loc, stock);
            }
            Body::AddOrder { stock, .. } | Body::Trade { stock, .. } => {
                self.by_locate.entry(loc).or_insert(stock);
            }
            _ => {}
        }
    }

    pub fn get(&self, locate: u16) -> Option<&Stock> {
        self.by_locate.get(&locate)
    }

    pub fn clear(&mut self) {
        self.by_locate.clear();
    }

    pub fn len(&self) -> usize {
        self.by_locate.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_locate.is_empty()
    }
}

/// One decoded message with both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    /// Capture time, ns since the UNIX epoch.
    pub ts_recv: u64,
    /// Exchange time, ns since the UNIX epoch: the trading day's Eastern
    /// midnight plus the ITCH timestamp.
    pub ts_event: u64,
    pub session: Session,
    pub seq: u64,
    pub msg: Msg,
    /// The symbol for the message's locate code, if known.
    pub stock: Option<&'a Stock>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItchStats {
    pub mold: mold::Stats,
    /// Decoded messages per type byte.
    pub by_type: Vec<(u8, u64)>,
    pub unknown_type: u64,
    pub wrong_length: u64,
    pub empty: u64,
    /// Trading dates used for timestamps, one per MoldUDP64 session.
    pub dates: Vec<Date>,
}

/// Reads capture files and calls `emit` for every ITCH message, decoded and
/// with both timestamps. Messages that don't decode are counted and skipped.
///
/// The trading date (for turning ITCH timestamps into epoch time) is the
/// Eastern Time date of each session's first packet, unless `date` is given.
pub fn read_itch<P: AsRef<Path>>(
    paths: &[P],
    date: Option<Date>,
    mut emit: impl FnMut(Event<'_>),
) -> pcap::Result<ItchStats> {
    let mut counts = [0u64; 256];
    let (mut unknown, mut wrong, mut empty) = (0, 0, 0);
    let mut symbols = Symbols::default();
    let mut session: Option<Session> = None;
    let mut midnight: u64 = 0;
    let mut dates = Vec::new();
    let mold = mold::read_messages(paths, |m| {
        if session != Some(m.session) {
            session = Some(m.session);
            symbols.clear();
            let d = date.unwrap_or_else(|| clock::eastern_date(m.ts_recv));
            midnight = clock::eastern_midnight_ns(d);
            dates.push(d);
        }
        let msg = match decode(m.data) {
            Ok(msg) => msg,
            Err(DecodeError::Empty) => return empty += 1,
            Err(DecodeError::UnknownType(_)) => return unknown += 1,
            Err(DecodeError::WrongLength { .. }) => return wrong += 1,
        };
        counts[usize::from(msg.header.msg_type)] += 1;
        symbols.learn(&msg);
        emit(Event {
            ts_recv: m.ts_recv,
            ts_event: midnight + msg.header.timestamp,
            session: m.session,
            seq: m.seq,
            msg,
            stock: symbols.get(msg.header.locate),
        });
    })?;
    Ok(ItchStats {
        mold,
        by_type: (0..=255u8)
            .filter(|&t| counts[usize::from(t)] > 0)
            .map(|t| (t, counts[usize::from(t)]))
            .collect(),
        unknown_type: unknown,
        wrong_length: wrong,
        empty,
        dates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(t: u8, locate: u16, ts: u64) -> Vec<u8> {
        let mut v = vec![t];
        v.extend(locate.to_be_bytes());
        v.extend(7u16.to_be_bytes());
        v.extend(&ts.to_be_bytes()[2..]);
        v
    }

    #[test]
    fn length_table_has_23_types() {
        assert_eq!(MESSAGE_LENGTHS.iter().filter(|&&n| n > 0).count(), 23);
        assert_eq!(MESSAGE_LENGTHS[b'A' as usize], 36);
        assert_eq!(MESSAGE_LENGTHS[b'h' as usize], 21);
    }

    #[test]
    fn decodes_add_with_mpid() {
        let mut m = header(b'F', 9, 34_200_000_000_123);
        m.extend(42u64.to_be_bytes());
        m.push(b'S');
        m.extend(300u32.to_be_bytes());
        m.extend(b"NVDA    ");
        m.extend(1_234_500u32.to_be_bytes());
        m.extend(b"ABCD");
        let msg = decode(&m).unwrap();
        assert_eq!(
            msg.header,
            Header {
                msg_type: b'F',
                locate: 9,
                tracking: 7,
                timestamp: 34_200_000_000_123
            }
        );
        assert_eq!(
            msg.body,
            Body::AddOrder {
                order_ref: 42,
                side: b'S',
                shares: 300,
                stock: *b"NVDA    ",
                price: 1_234_500,
                mpid: Some(*b"ABCD"),
            }
        );
    }

    #[test]
    fn decodes_replace_and_execute_with_price() {
        let mut u = header(b'U', 1, 5);
        for x in [42u64, 43] {
            u.extend(x.to_be_bytes());
        }
        u.extend(100u32.to_be_bytes());
        u.extend(1_234_600u32.to_be_bytes());
        assert_eq!(
            decode(&u).unwrap().body,
            Body::OrderReplace {
                old_ref: 42,
                new_ref: 43,
                shares: 100,
                price: 1_234_600
            }
        );
        let mut c = header(b'C', 1, 6);
        c.extend(43u64.to_be_bytes());
        c.extend(5u32.to_be_bytes());
        c.extend(9u64.to_be_bytes());
        c.push(b'N');
        c.extend(1_230_000u32.to_be_bytes());
        assert_eq!(
            decode(&c).unwrap().body,
            Body::OrderExecutedWithPrice {
                order_ref: 43,
                shares: 5,
                match_number: 9,
                printable: false,
                price: 1_230_000
            }
        );
    }

    #[test]
    fn rejects_wrong_lengths_and_unknown_types() {
        let mut d = header(b'D', 1, 1);
        d.extend(42u64.to_be_bytes());
        assert!(decode(&d).is_ok());
        d.push(0);
        assert_eq!(
            decode(&d),
            Err(DecodeError::WrongLength {
                msg_type: b'D',
                expected: 19,
                got: 20
            })
        );
        assert_eq!(decode(b"Z1234567890"), Err(DecodeError::UnknownType(b'Z')));
        assert_eq!(decode(b""), Err(DecodeError::Empty));
    }

    #[test]
    fn other_types_decode_header_only() {
        let mut i = header(b'I', 3, 99);
        i.extend([0u8; 39]);
        let msg = decode(&i).unwrap();
        assert_eq!(
            (msg.header.locate, msg.header.timestamp, msg.body),
            (3, 99, Body::Other)
        );
    }

    #[test]
    fn symbols_prefer_the_directory() {
        let mut s = Symbols::default();
        let add = |stock: &[u8; 8]| Msg {
            header: Header {
                msg_type: b'A',
                locate: 1,
                tracking: 0,
                timestamp: 0,
            },
            body: Body::AddOrder {
                order_ref: 1,
                side: b'B',
                shares: 1,
                stock: *stock,
                price: 1,
                mpid: None,
            },
        };
        s.learn(&add(b"FROMADD "));
        assert_eq!(s.get(1), Some(b"FROMADD "));
        s.learn(&Msg {
            header: Header {
                msg_type: b'R',
                locate: 1,
                tracking: 0,
                timestamp: 0,
            },
            body: Body::StockDirectory {
                stock: *b"NVDA    ",
                market_category: b'Q',
                financial_status: b'N',
                round_lot: 100,
            },
        });
        s.learn(&add(b"OTHER   "));
        assert_eq!(s.get(1).map(stock_str), Some("NVDA"));
    }
}
