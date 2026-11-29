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

/// Pads a symbol to the 8-byte wire form. `None` if it's longer than 8 bytes.
pub fn stock_from_str(s: &str) -> Option<Stock> {
    let b = s.as_bytes();
    if b.len() > 8 {
        return None;
    }
    let mut out = *b"        ";
    out[..b.len()].copy_from_slice(b);
    Some(out)
}

/// Message types that name their stock, so a locate code can be learned
/// from them: Stock Directory, Add (A/F), Trade, Trading Action, Cross Trade.
const NAMES_STOCK: [bool; 256] = {
    let mut t = [false; 256];
    let types = *b"RAFPHQ";
    let mut i = 0;
    while i < types.len() {
        t[types[i] as usize] = true;
        i += 1;
    }
    t
};

const LOCATES: usize = 1 << 16;

/// The day's stock locate codes, in flat tables indexed by locate code (no
/// hashing on the per-message path).
///
/// Filled from Stock Directory (R) messages, which always win. Captures that
/// start after the directory was sent learn a locate from the first message
/// that names its stock: Add (A/F), Trade (P), Trading Action (H) or Cross
/// Trade (Q).
///
/// With a set of wanted symbols, each locate is also marked wanted or not
/// when it is learned.
#[derive(Debug, Clone)]
pub struct Symbols {
    names: Box<[Option<Stock>]>,
    wanted_locate: Box<[bool]>,
    wanted: Option<std::collections::HashSet<Stock>>,
    known: usize,
}

impl Default for Symbols {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Symbols {
    /// `wanted`: only these symbols count as wanted; `None` means all do.
    pub fn new(wanted: Option<&[Stock]>) -> Self {
        Symbols {
            names: vec![None; LOCATES].into_boxed_slice(),
            wanted_locate: vec![false; LOCATES].into_boxed_slice(),
            wanted: wanted.map(|w| w.iter().copied().collect()),
            known: 0,
        }
    }

    fn set(&mut self, locate: u16, stock: Stock) {
        let i = usize::from(locate);
        if self.names[i].is_none() {
            self.known += 1;
        }
        self.names[i] = Some(stock);
        self.wanted_locate[i] = self.wanted.as_ref().is_none_or(|w| w.contains(&stock));
    }

    pub fn learn(&mut self, msg: &Msg) {
        let loc = msg.header.locate;
        match msg.body {
            Body::StockDirectory { stock, .. } => self.set(loc, stock),
            Body::AddOrder { stock, .. }
            | Body::Trade { stock, .. }
            | Body::TradingAction { stock, .. }
            | Body::CrossTrade { stock, .. }
                if !self.is_known(loc) =>
            {
                self.set(loc, stock);
            }
            _ => {}
        }
    }

    pub fn get(&self, locate: u16) -> Option<&Stock> {
        self.names[usize::from(locate)].as_ref()
    }

    pub fn is_known(&self, locate: u16) -> bool {
        self.names[usize::from(locate)].is_some()
    }

    /// Known, and one of the wanted symbols (or no filter is set).
    pub fn is_wanted(&self, locate: u16) -> bool {
        self.wanted_locate[usize::from(locate)]
    }

    /// `(locate, symbol)` of every known, wanted locate, in locate order.
    pub fn wanted_symbols(&self) -> Vec<(u16, Stock)> {
        (0..=u16::MAX)
            .filter(|&l| self.is_wanted(l))
            .filter_map(|l| self.get(l).map(|s| (l, *s)))
            .collect()
    }

    pub fn has_filter(&self) -> bool {
        self.wanted.is_some()
    }

    /// Forgets every locate (a new session); keeps the wanted symbols.
    pub fn clear(&mut self) {
        self.names.fill(None);
        self.wanted_locate.fill(false);
        self.known = 0;
    }

    pub fn len(&self) -> usize {
        self.known
    }

    pub fn is_empty(&self) -> bool {
        self.known == 0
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
///
/// With `symbols`, only System Events and messages for those symbols are
/// emitted. Messages for other symbols are then skipped after reading their
/// type and locate code, as long as they can't teach a new locate code; they
/// are still length-checked and counted, so the statistics are the same
/// with or without a filter.
pub fn read_itch<P: AsRef<Path>>(
    paths: &[P],
    date: Option<Date>,
    symbols: Option<&[Stock]>,
    mut emit: impl FnMut(Event<'_>),
) -> pcap::Result<ItchStats> {
    let mut decoder = ItchDecoder::new(date, symbols);
    let mold = mold::read_messages(paths, |m| decoder.handle(m, &mut emit))?;
    Ok(decoder.stats(mold))
}

/// The symbols of one trading date: `(locate, symbol)` pairs.
pub type DaySymbols = (Date, Vec<(u16, Stock)>);

/// The state behind [`read_itch`], usable message by message.
#[derive(Debug)]
pub struct ItchDecoder {
    date: Option<Date>,
    table: Symbols,
    filter: bool,
    session: Option<Session>,
    session_date: Option<Date>,
    midnight: u64,
    counts: [u64; 256],
    unknown: u64,
    wrong: u64,
    empty: u64,
    dates: Vec<Date>,
    history: Vec<DaySymbols>,
}

impl ItchDecoder {
    pub fn new(date: Option<Date>, symbols: Option<&[Stock]>) -> Self {
        let table = Symbols::new(symbols);
        ItchDecoder {
            date,
            filter: table.has_filter(),
            table,
            session: None,
            session_date: None,
            midnight: 0,
            counts: [0; 256],
            unknown: 0,
            wrong: 0,
            empty: 0,
            dates: Vec::new(),
            history: Vec::new(),
        }
    }

    /// The current session's locate codes.
    pub fn symbols(&self) -> &Symbols {
        &self.table
    }

    /// The wanted symbols of every session so far, by trading date,
    /// including the current one.
    pub fn symbol_history(&self) -> Vec<DaySymbols> {
        let mut h = self.history.clone();
        if let Some(d) = self.session_date {
            h.push((d, self.table.wanted_symbols()));
        }
        h
    }

    pub fn handle(&mut self, m: mold::Message<'_>, emit: &mut impl FnMut(Event<'_>)) {
        if self.session != Some(m.session) {
            if let Some(d) = self.session_date {
                self.history.push((d, self.table.wanted_symbols()));
            }
            self.session = Some(m.session);
            self.table.clear();
            let d = self.date.unwrap_or_else(|| clock::eastern_date(m.ts_recv));
            self.midnight = clock::eastern_midnight_ns(d);
            self.session_date = Some(d);
            self.dates.push(d);
        }
        let data = m.data;
        if self.filter && data.len() >= 3 {
            let t = data[0];
            let loc = u16::from_be_bytes([data[1], data[2]]);
            let skip = t != b'S'
                && if self.table.is_known(loc) {
                    // a known locate only changes on a new Stock Directory entry
                    !self.table.is_wanted(loc) && t != b'R'
                } else {
                    !NAMES_STOCK[usize::from(t)]
                };
            if skip {
                match usize::from(MESSAGE_LENGTHS[usize::from(t)]) {
                    0 => self.unknown += 1,
                    n if n != data.len() => self.wrong += 1,
                    _ => self.counts[usize::from(t)] += 1,
                }
                return;
            }
        }
        let msg = match decode(data) {
            Ok(msg) => msg,
            Err(DecodeError::Empty) => return self.empty += 1,
            Err(DecodeError::UnknownType(_)) => return self.unknown += 1,
            Err(DecodeError::WrongLength { .. }) => return self.wrong += 1,
        };
        self.counts[usize::from(msg.header.msg_type)] += 1;
        self.table.learn(&msg);
        let loc = msg.header.locate;
        if self.filter && msg.header.msg_type != b'S' && !self.table.is_wanted(loc) {
            return;
        }
        emit(Event {
            ts_recv: m.ts_recv,
            ts_event: self.midnight + msg.header.timestamp,
            session: m.session,
            seq: m.seq,
            msg,
            stock: self.table.get(loc),
        });
    }

    pub fn stats(&self, mold: mold::Stats) -> ItchStats {
        ItchStats {
            mold,
            by_type: (0..=255u8)
                .filter(|&t| self.counts[usize::from(t)] > 0)
                .map(|t| (t, self.counts[usize::from(t)]))
                .collect(),
            unknown_type: self.unknown,
            wrong_length: self.wrong,
            empty: self.empty,
            dates: self.dates.clone(),
        }
    }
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

    fn msg(t: u8, locate: u16, body: Body) -> Msg {
        Msg {
            header: Header {
                msg_type: t,
                locate,
                tracking: 0,
                timestamp: 0,
            },
            body,
        }
    }

    #[test]
    fn learns_locates_from_trading_actions_and_crosses() {
        let mut s = Symbols::new(Some(&[*b"NVDA    "]));
        s.learn(&msg(
            b'H',
            4,
            Body::TradingAction {
                stock: *b"NVDA    ",
                state: b'T',
                reason: *b"    ",
            },
        ));
        assert_eq!(s.get(4), Some(b"NVDA    "));
        assert!(s.is_wanted(4));
        s.learn(&msg(
            b'Q',
            5,
            Body::CrossTrade {
                shares: 1,
                stock: *b"AAPL    ",
                price: 1,
                match_number: 1,
                cross_type: b'O',
            },
        ));
        assert!(s.is_known(5) && !s.is_wanted(5));
        assert_eq!(s.len(), 2);
        s.clear();
        assert!(s.is_empty() && !s.is_wanted(4) && s.has_filter());
    }

    #[test]
    fn stock_from_str_pads() {
        assert_eq!(stock_from_str("NVDA"), Some(*b"NVDA    "));
        assert_eq!(stock_from_str("ABCDEFGH"), Some(*b"ABCDEFGH"));
        assert_eq!(stock_from_str("ABCDEFGHI"), None);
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
