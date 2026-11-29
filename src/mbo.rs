//! ITCH 5.0 to market-by-order (MBO) records in Databento's DBN layout.
//!
//! The mapping follows Databento's normalization of Nasdaq TotalView-ITCH
//! (dataset XNAS.ITCH), so the output can be read by DBN tools:
//!
//! | ITCH | MBO records |
//! |---|---|
//! | Add (A), Add with MPID (F) | Add |
//! | Order Executed (E) | Trade, Fill, Cancel |
//! | Order Executed with Price (C) | Trade, Fill, Cancel; no Trade if non-printable |
//! | Order Cancel (X) | Cancel (the shares removed) |
//! | Order Delete (D) | Cancel (the shares left) |
//! | Order Replace (U) | Cancel (old order), Add (new order) |
//! | Trade, non-cross (P) | Trade, side None |
//! | Cross Trade (Q) | Trade, side None, only if shares matched |
//! | anything else | nothing |
//!
//! Conventions:
//! - Trade and Fill records carry the aggressor's side (the opposite of the
//!   resting order's) and the execution price. The Cancel that follows an
//!   execution carries the resting order's side and price; it is the only one
//!   of the three that changes the book.
//! - Trade records have `order_id` 0: Nasdaq doesn't identify the aggressor.
//! - Records from one ITCH message share `sequence` (the MoldUDP64 sequence
//!   number, truncated to 32 bits) and the last one has `F_LAST`.
//! - `instrument_id` is the stock locate code. `publisher_id` is DBN's id for
//!   XNAS.ITCH (Nasdaq TotalView-ITCH), describing the feed, not the source of
//!   the capture.
//! - `ts_in_delta` is `ts_recv - ts_event`, clamped to the i32 range.
//! - An execute, cancel, delete or replace of an order the capture never saw
//!   added (it started mid-session) can't know side or price: those records get
//!   side None, `UNDEF_PRICE` and `F_MAYBE_BAD_BOOK`.
//! - A new MoldUDP64 session forgets every order.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::path::Path;

use dbn::{FlagSet, MboMsg, RecordHeader};

use crate::clock::Date;
use crate::itch::{self, Body, Event, Stock};
use crate::mold::{self, Session};
use crate::pcap;

pub use dbn::{flags, UNDEF_PRICE};

/// DBN publisher id for Nasdaq TotalView-ITCH (XNAS.ITCH.XNAS).
pub const PUBLISHER_XNAS_ITCH: u16 = dbn::Publisher::XnasItchXnas as u16;

/// ITCH prices have 4 implied decimals; DBN prices are in units of 1e-9.
pub const PRICE_SCALE: i64 = 100_000;

/// A Fibonacci-hashing hasher for order reference numbers, which are
/// already well spread integers: far cheaper than the default SipHash.
#[derive(Default)]
pub struct RefHasher(u64);

impl Hasher for RefHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(b)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

type RefMap<V> = HashMap<u64, V, BuildHasherDefault<RefHasher>>;

/// A resting order as the book knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Order {
    pub locate: u16,
    /// ITCH side, `B` or `S`; 0 if unknown (the order replaced one the
    /// capture never saw).
    pub side: u8,
    pub price: u32,
    pub shares: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MboStats {
    pub records: u64,
    pub adds: u64,
    pub cancels: u64,
    pub trades: u64,
    pub fills: u64,
    /// Executes, cancels, deletes and replaces of orders never seen added.
    pub unknown_orders: u64,
    /// Executions or cancels for more shares than the order had left.
    pub oversized: u64,
    /// Messages whose MoldUDP64 sequence number didn't fit in 32 bits.
    pub sequence_overflow: u64,
    /// Records whose `ts_recv - ts_event` didn't fit in an i32.
    pub ts_in_delta_clamped: u64,
    /// Orders still resting when the input ended.
    pub resting_at_end: u64,
}

/// Turns decoded ITCH messages into MBO records, keeping the resting orders.
#[derive(Debug, Default)]
pub struct Mapper {
    orders: RefMap<Order>,
    session: Option<Session>,
    pub stats: MboStats,
}

fn side_char(side: u8) -> u8 {
    match side {
        b'B' => b'B',
        b'S' => b'A',
        _ => b'N',
    }
}

fn opposite(side: u8) -> u8 {
    match side {
        b'B' => b'A',
        b'A' => b'B',
        _ => b'N',
    }
}

impl Mapper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn resting_orders(&self) -> usize {
        self.orders.len()
    }

    pub fn order(&self, order_ref: u64) -> Option<&Order> {
        self.orders.get(&order_ref)
    }

    /// Maps one decoded message, calling `out` for each MBO record (0 to 3).
    pub fn map(&mut self, ev: &Event<'_>, mut out: impl FnMut(&MboMsg)) {
        if self.session != Some(ev.session) {
            self.session = Some(ev.session);
            self.orders.clear();
        }
        let loc = ev.msg.header.locate;
        let mut recs: [Option<Rec>; 3] = [None, None, None];
        match ev.msg.body {
            Body::AddOrder {
                order_ref,
                side,
                shares,
                price,
                ..
            } => {
                self.orders.insert(
                    order_ref,
                    Order {
                        locate: loc,
                        side,
                        price,
                        shares,
                    },
                );
                recs[0] = Some(Rec::new(
                    b'A',
                    side_char(side),
                    order_ref,
                    px(price),
                    shares,
                ));
            }
            Body::OrderExecuted {
                order_ref, shares, ..
            } => {
                recs = self.execute(order_ref, shares, None, true);
            }
            Body::OrderExecutedWithPrice {
                order_ref,
                shares,
                price,
                printable,
                ..
            } => {
                recs = self.execute(order_ref, shares, Some(price), printable);
            }
            Body::OrderCancel { order_ref, shares } => {
                recs[0] = Some(self.reduce(order_ref, Some(shares)));
            }
            Body::OrderDelete { order_ref } => {
                recs[0] = Some(self.reduce(order_ref, None));
            }
            Body::OrderReplace {
                old_ref,
                new_ref,
                shares,
                price,
            } => {
                let cancel = self.reduce(old_ref, None);
                // If the old order was never seen its side is unknown (0), but the
                // new order's price and size are in the message: keep it.
                let side = cancel.book_side;
                self.orders.insert(
                    new_ref,
                    Order {
                        locate: loc,
                        side,
                        price,
                        shares,
                    },
                );
                let mut add = Rec::new(b'A', side_char(side), new_ref, px(price), shares);
                add.flags |= cancel.flags & flags::MAYBE_BAD_BOOK;
                recs = [Some(cancel), Some(add), None];
            }
            Body::Trade { shares, price, .. } => {
                recs[0] = Some(Rec::new(b'T', b'N', 0, px(price), shares));
            }
            Body::CrossTrade { shares, price, .. } if shares > 0 => {
                let size = u32::try_from(shares).unwrap_or(u32::MAX);
                recs[0] = Some(Rec::new(b'T', b'N', 0, px(price), size));
            }
            _ => {}
        }
        let n = recs.iter().filter(|r| r.is_some()).count();
        if n == 0 {
            return;
        }
        let sequence = u32::try_from(ev.seq).unwrap_or_else(|_| {
            self.stats.sequence_overflow += 1;
            ev.seq as u32
        });
        let delta = ev.ts_recv as i128 - ev.ts_event as i128;
        let ts_in_delta = i32::try_from(delta).unwrap_or_else(|_| {
            self.stats.ts_in_delta_clamped += 1;
            delta.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32
        });
        for (i, r) in recs.iter().flatten().enumerate() {
            let mut flags = r.flags;
            if i == n - 1 {
                flags |= flags::LAST;
            }
            match r.action {
                b'A' => self.stats.adds += 1,
                b'C' => self.stats.cancels += 1,
                b'T' => self.stats.trades += 1,
                b'F' => self.stats.fills += 1,
                _ => {}
            }
            self.stats.records += 1;
            out(&MboMsg {
                hd: RecordHeader::new::<MboMsg>(
                    dbn::rtype::MBO,
                    PUBLISHER_XNAS_ITCH,
                    u32::from(loc),
                    ev.ts_event,
                ),
                order_id: r.order_id,
                price: r.price,
                size: r.size,
                flags: FlagSet::new(flags),
                channel_id: 0,
                action: r.action as std::ffi::c_char,
                side: r.side as std::ffi::c_char,
                ts_recv: ev.ts_recv,
                ts_in_delta,
                sequence,
            });
        }
    }

    /// Execution of `shares` of a resting order: Trade (unless non-printable),
    /// Fill, Cancel.
    fn execute(
        &mut self,
        order_ref: u64,
        shares: u32,
        exec_price: Option<u32>,
        printable: bool,
    ) -> [Option<Rec>; 3] {
        let resting = self.orders.get(&order_ref).copied();
        let cancel = self.reduce(order_ref, Some(shares));
        let (aggressor, price) = match resting {
            Some(o) => (
                opposite(side_char(o.side)),
                px(exec_price.unwrap_or(o.price)),
            ),
            None => (b'N', exec_price.map_or(UNDEF_PRICE, px)),
        };
        let mut trade = Rec::new(b'T', aggressor, 0, price, shares);
        let mut fill = Rec::new(b'F', aggressor, order_ref, price, shares);
        trade.flags |= cancel.flags & flags::MAYBE_BAD_BOOK;
        fill.flags |= cancel.flags & flags::MAYBE_BAD_BOOK;
        if printable {
            [Some(trade), Some(fill), Some(cancel)]
        } else {
            [Some(fill), Some(cancel), None]
        }
    }

    /// Removes `shares` (or the whole order when `None`) from a resting
    /// order and returns the Cancel record.
    fn reduce(&mut self, order_ref: u64, shares: Option<u32>) -> Rec {
        let Some(o) = self.orders.get_mut(&order_ref) else {
            self.stats.unknown_orders += 1;
            let mut r = Rec::new(b'C', b'N', order_ref, UNDEF_PRICE, shares.unwrap_or(0));
            r.flags |= flags::MAYBE_BAD_BOOK;
            return r;
        };
        let removed = match shares {
            Some(n) if n <= o.shares => n,
            Some(n) => {
                self.stats.oversized += 1;
                n.min(o.shares)
            }
            None => o.shares,
        };
        o.shares -= removed;
        let mut r = Rec::new(b'C', side_char(o.side), order_ref, px(o.price), removed);
        r.book_side = o.side;
        if o.side == 0 {
            r.flags |= flags::MAYBE_BAD_BOOK;
        }
        if o.shares == 0 {
            self.orders.remove(&order_ref);
        }
        r
    }
}

fn px(price: u32) -> i64 {
    i64::from(price) * PRICE_SCALE
}

/// A record before the shared header fields are filled in.
#[derive(Debug, Clone, Copy)]
struct Rec {
    action: u8,
    side: u8,
    order_id: u64,
    price: i64,
    size: u32,
    flags: u8,
    /// For Cancels: the resting order's ITCH side (B/S), 0 if unknown.
    book_side: u8,
}

impl Rec {
    fn new(action: u8, side: u8, order_id: u64, price: i64, size: u32) -> Self {
        Rec {
            action,
            side,
            order_id,
            price,
            size,
            flags: 0,
            book_side: 0,
        }
    }
}

/// Reads capture files and calls `emit` for every MBO record, in order.
/// `date` and `symbols` work as in [`itch::read_itch`].
pub fn read_mbo<P: AsRef<Path>>(
    paths: &[P],
    date: Option<Date>,
    symbols: Option<&[Stock]>,
    mut emit: impl FnMut(&MboMsg),
) -> pcap::Result<(itch::ItchStats, MboStats)> {
    let mut stream = MboStream::new(paths, date, symbols);
    while stream.next_records(1 << 16, &mut emit)? > 0 {}
    Ok(stream.stats())
}

/// MBO records from capture files, a batch at a time.
pub struct MboStream {
    files: mold::FileStream,
    itch: itch::ItchDecoder,
    mapper: Mapper,
}

impl MboStream {
    pub fn new<P: AsRef<Path>>(paths: &[P], date: Option<Date>, symbols: Option<&[Stock]>) -> Self {
        MboStream {
            files: mold::FileStream::new(paths),
            itch: itch::ItchDecoder::new(date, symbols),
            mapper: Mapper::new(),
        }
    }

    /// Emits records until at least `min_records` were emitted (finishing
    /// the current pcap record) or the input ends. Returns how many were
    /// emitted: 0 means the end.
    pub fn next_records(
        &mut self,
        min_records: usize,
        mut emit: impl FnMut(&MboMsg),
    ) -> pcap::Result<usize> {
        let mut n = 0usize;
        let (files, itch, mapper) = (&mut self.files, &mut self.itch, &mut self.mapper);
        while n < min_records {
            let more = files.step(&mut |m| {
                itch.handle(m, &mut |ev| {
                    mapper.map(&ev, |r| {
                        n += 1;
                        emit(r)
                    })
                })
            })?;
            if !more {
                break;
            }
        }
        Ok(n)
    }

    /// The current session's locate codes.
    pub fn symbols(&self) -> &itch::Symbols {
        self.itch.symbols()
    }

    /// Wanted symbols per trading date, for DBN symbol mappings.
    pub fn symbol_history(&self) -> Vec<itch::DaySymbols> {
        self.itch.symbol_history()
    }

    pub fn stats(&self) -> (itch::ItchStats, MboStats) {
        let mut mbo = self.mapper.stats.clone();
        mbo.resting_at_end = self.mapper.resting_orders() as u64;
        (self.itch.stats(self.files.tracker.stats.clone()), mbo)
    }
}

/// MBO records as columns (struct of arrays), for Arrow.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Columns {
    pub ts_recv: Vec<u64>,
    pub ts_event: Vec<u64>,
    pub instrument_id: Vec<u32>,
    pub publisher_id: Vec<u16>,
    pub action: Vec<u8>,
    pub side: Vec<u8>,
    pub price: Vec<i64>,
    pub size: Vec<u32>,
    pub order_id: Vec<u64>,
    pub flags: Vec<u8>,
    pub channel_id: Vec<u8>,
    pub ts_in_delta: Vec<i32>,
    pub sequence: Vec<u32>,
}

impl Columns {
    pub fn with_capacity(n: usize) -> Self {
        Columns {
            ts_recv: Vec::with_capacity(n),
            ts_event: Vec::with_capacity(n),
            instrument_id: Vec::with_capacity(n),
            publisher_id: Vec::with_capacity(n),
            action: Vec::with_capacity(n),
            side: Vec::with_capacity(n),
            price: Vec::with_capacity(n),
            size: Vec::with_capacity(n),
            order_id: Vec::with_capacity(n),
            flags: Vec::with_capacity(n),
            channel_id: Vec::with_capacity(n),
            ts_in_delta: Vec::with_capacity(n),
            sequence: Vec::with_capacity(n),
        }
    }

    pub fn len(&self) -> usize {
        self.ts_recv.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ts_recv.is_empty()
    }

    pub fn push(&mut self, r: &MboMsg) {
        self.ts_recv.push(r.ts_recv);
        self.ts_event.push(r.hd.ts_event);
        self.instrument_id.push(r.hd.instrument_id);
        self.publisher_id.push(r.hd.publisher_id);
        self.action.push(r.action as u8);
        self.side.push(r.side as u8);
        self.price.push(r.price);
        self.size.push(r.size);
        self.order_id.push(r.order_id);
        self.flags.push(r.flags.raw());
        self.channel_id.push(r.channel_id);
        self.ts_in_delta.push(r.ts_in_delta);
        self.sequence.push(r.sequence);
    }
}

/// Writes the MBO records of capture files to a DBN file, zstd-compressed if
/// `compress`. The metadata names dataset XNAS.ITCH and schema mbo, covers
/// the records' `ts_event` range and maps each symbol to its locate code
/// (`instrument_id`) per trading date.
///
/// Records go to a temporary file next to `out` first, because DBN puts the
/// symbol mappings in the header and they are only known at the end.
pub fn write_dbn<P: AsRef<Path>>(
    paths: &[P],
    out: &Path,
    date: Option<Date>,
    symbols: Option<&[Stock]>,
    compress: bool,
) -> pcap::Result<(itch::ItchStats, MboStats)> {
    use std::io::{BufWriter, Write};

    let tmp = out.with_file_name(format!(
        ".{}.records.tmp",
        out.file_name().and_then(|n| n.to_str()).unwrap_or("out")
    ));
    let result = (|| {
        let mut stream = MboStream::new(paths, date, symbols);
        let mut w = BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp)?);
        let (mut first, mut last) = (u64::MAX, 0u64);
        let mut err = None;
        while stream.next_records(1 << 16, |r| {
            first = first.min(r.hd.ts_event);
            last = last.max(r.hd.ts_event);
            if err.is_none() {
                if let Err(e) = w.write_all(r.as_ref()) {
                    err = Some(e);
                }
            }
        })? > 0
        {}
        if let Some(e) = err {
            return Err(e.into());
        }
        w.flush()?;
        drop(w);

        let start = if first == u64::MAX { 0 } else { first };
        let end = std::num::NonZeroU64::new(last.saturating_add(1).max(start + 1));
        let history = stream.symbol_history();
        let requested: Vec<String> = match symbols {
            Some(s) => s.iter().map(|x| itch::stock_str(x).to_string()).collect(),
            None => {
                let mut all: Vec<String> = history
                    .iter()
                    .flat_map(|(_, v)| v.iter().map(|(_, s)| itch::stock_str(s).to_string()))
                    .collect();
                all.sort();
                all.dedup();
                all
            }
        };
        let metadata = dbn::Metadata::builder()
            .dataset("XNAS.ITCH")
            .schema(Some(dbn::Schema::Mbo))
            .start(start)
            .end(end)
            .stype_in(Some(dbn::SType::RawSymbol))
            .stype_out(dbn::SType::InstrumentId)
            .symbols(requested)
            .mappings(mappings(&history)?)
            .build();

        let file = BufWriter::with_capacity(1 << 20, std::fs::File::create(out)?);
        let compression = if compress {
            dbn::Compression::Zstd
        } else {
            dbn::Compression::None
        };
        let mut writer = dbn::encode::DynWriter::new(file, compression).map_err(encode_err)?;
        dbn::encode::dbn::MetadataEncoder::new(&mut writer)
            .encode(&metadata)
            .map_err(encode_err)?;
        let mut records = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&tmp)?);
        std::io::copy(&mut records, &mut writer)?;
        writer.flush()?;
        drop(writer);
        Ok(stream.stats())
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

fn encode_err(e: dbn::Error) -> pcap::Error {
    pcap::Error::Io(std::io::Error::other(e.to_string()))
}

/// DBN symbol mappings: for each symbol, the trading dates it was seen and
/// its locate code on each.
fn mappings(history: &[itch::DaySymbols]) -> pcap::Result<Vec<dbn::SymbolMapping>> {
    use std::collections::BTreeMap;
    let mut by_symbol: BTreeMap<String, Vec<dbn::MappingInterval>> = BTreeMap::new();
    for (date, syms) in history {
        let d0 = to_time_date(*date)?;
        let d1 = d0.next_day().unwrap_or(d0);
        for (locate, stock) in syms {
            let intervals = by_symbol
                .entry(itch::stock_str(stock).to_string())
                .or_default();
            // the same date twice (several sessions in one day): keep the first
            if !intervals.iter().any(|i| i.start_date == d0) {
                intervals.push(dbn::MappingInterval {
                    start_date: d0,
                    end_date: d1,
                    symbol: locate.to_string(),
                });
            }
        }
    }
    Ok(by_symbol
        .into_iter()
        .map(|(raw_symbol, intervals)| dbn::SymbolMapping {
            raw_symbol,
            intervals,
        })
        .collect())
}

fn to_time_date(d: Date) -> pcap::Result<time::Date> {
    let month = time::Month::try_from(d.month as u8)
        .map_err(|e| pcap::Error::Io(std::io::Error::other(e)))?;
    time::Date::from_calendar_date(d.year, month, d.day as u8)
        .map_err(|e| pcap::Error::Io(std::io::Error::other(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::itch::{Header, Msg};

    const S: &Session = b"0000000001";

    fn ev(seq: u64, locate: u16, body: Body) -> Event<'static> {
        Event {
            ts_recv: 1_000_000_167_000,
            ts_event: 1_000_000_000_000,
            session: *S,
            seq,
            msg: Msg {
                header: Header {
                    msg_type: 0,
                    locate,
                    tracking: 0,
                    timestamp: 0,
                },
                body,
            },
            stock: None,
        }
    }

    fn run(m: &mut Mapper, e: Event<'static>) -> Vec<(char, char, u64, i64, u32, u8)> {
        let mut out = Vec::new();
        m.map(&e, |r| {
            out.push((
                r.action as u8 as char,
                r.side as u8 as char,
                r.order_id,
                r.price,
                r.size,
                r.flags.raw(),
            ))
        });
        out
    }

    fn add(order_ref: u64, side: u8, shares: u32, price: u32) -> Body {
        Body::AddOrder {
            order_ref,
            side,
            shares,
            stock: *b"NVDA    ",
            price,
            mpid: None,
        }
    }

    const L: u8 = flags::LAST;
    const BAD: u8 = flags::MAYBE_BAD_BOOK;

    #[test]
    fn add_execute_cancel_delete() {
        let mut m = Mapper::new();
        assert_eq!(
            run(&mut m, ev(1, 7, add(5, b'S', 300, 1_000_000))),
            [('A', 'A', 5, 100_000_000_000, 300, L)]
        );
        // a buyer lifts 100 of the resting sell
        let p = 100_000_000_000;
        assert_eq!(
            run(
                &mut m,
                ev(
                    2,
                    7,
                    Body::OrderExecuted {
                        order_ref: 5,
                        shares: 100,
                        match_number: 1
                    }
                )
            ),
            [
                ('T', 'B', 0, p, 100, 0),
                ('F', 'B', 5, p, 100, 0),
                ('C', 'A', 5, p, 100, L)
            ]
        );
        assert_eq!(
            run(
                &mut m,
                ev(
                    3,
                    7,
                    Body::OrderCancel {
                        order_ref: 5,
                        shares: 50
                    }
                )
            ),
            [('C', 'A', 5, p, 50, L)]
        );
        assert_eq!(
            run(&mut m, ev(4, 7, Body::OrderDelete { order_ref: 5 })),
            [('C', 'A', 5, p, 150, L)]
        );
        assert_eq!(m.resting_orders(), 0);
    }

    #[test]
    fn execute_with_price_and_non_printable() {
        let mut m = Mapper::new();
        run(&mut m, ev(1, 7, add(5, b'B', 300, 1_000_000)));
        let exec = |shares, printable| Body::OrderExecutedWithPrice {
            order_ref: 5,
            shares,
            match_number: 1,
            printable,
            price: 999_900,
        };
        let e = 99_990_000_000;
        let book = 100_000_000_000;
        assert_eq!(
            run(&mut m, ev(2, 7, exec(100, true))),
            [
                ('T', 'A', 0, e, 100, 0),
                ('F', 'A', 5, e, 100, 0),
                ('C', 'B', 5, book, 100, L)
            ]
        );
        assert_eq!(
            run(&mut m, ev(3, 7, exec(10, false))),
            [('F', 'A', 5, e, 10, 0), ('C', 'B', 5, book, 10, L)]
        );
        assert_eq!(m.order(5).unwrap().shares, 190);
    }

    #[test]
    fn replace_is_cancel_then_add_on_the_same_side() {
        let mut m = Mapper::new();
        run(&mut m, ev(1, 7, add(5, b'S', 300, 1_000_000)));
        let u = Body::OrderReplace {
            old_ref: 5,
            new_ref: 6,
            shares: 200,
            price: 1_000_100,
        };
        assert_eq!(
            run(&mut m, ev(2, 7, u)),
            [
                ('C', 'A', 5, 100_000_000_000, 300, 0),
                ('A', 'A', 6, 100_010_000_000, 200, L)
            ]
        );
        assert!(m.order(5).is_none());
        assert_eq!(m.order(6).unwrap().side, b'S');
    }

    #[test]
    fn hidden_and_cross_trades() {
        let mut m = Mapper::new();
        let p = Body::Trade {
            order_ref: 0,
            side: b'B',
            shares: 75,
            stock: *b"NVDA    ",
            price: 1_000_000,
            match_number: 3,
        };
        assert_eq!(
            run(&mut m, ev(1, 7, p)),
            [('T', 'N', 0, 100_000_000_000, 75, L)]
        );
        let q = |shares| Body::CrossTrade {
            shares,
            stock: *b"NVDA    ",
            price: 1_000_000,
            match_number: 4,
            cross_type: b'O',
        };
        assert_eq!(
            run(&mut m, ev(2, 7, q(1000))),
            [('T', 'N', 0, 100_000_000_000, 1000, L)]
        );
        assert!(run(&mut m, ev(3, 7, q(0))).is_empty());
    }

    #[test]
    fn unknown_orders_are_flagged() {
        let mut m = Mapper::new();
        assert_eq!(
            run(
                &mut m,
                ev(
                    1,
                    7,
                    Body::OrderExecuted {
                        order_ref: 9,
                        shares: 10,
                        match_number: 1
                    }
                )
            ),
            [
                ('T', 'N', 0, UNDEF_PRICE, 10, BAD),
                ('F', 'N', 9, UNDEF_PRICE, 10, BAD),
                ('C', 'N', 9, UNDEF_PRICE, 10, BAD | L)
            ]
        );
        let u = Body::OrderReplace {
            old_ref: 9,
            new_ref: 10,
            shares: 5,
            price: 1,
        };
        assert_eq!(
            run(&mut m, ev(2, 7, u)),
            [
                ('C', 'N', 9, UNDEF_PRICE, 0, BAD),
                ('A', 'N', 10, 100_000, 5, BAD | L)
            ]
        );
        assert_eq!(m.stats.unknown_orders, 2);
        // the new order is kept: price and size known, side not
        let kept = Order {
            locate: 7,
            side: 0,
            price: 1,
            shares: 5,
        };
        assert_eq!(m.order(10), Some(&kept));
        let e = Body::OrderExecuted {
            order_ref: 10,
            shares: 2,
            match_number: 2,
        };
        assert_eq!(
            run(&mut m, ev(3, 7, e)),
            [
                ('T', 'N', 0, 100_000, 2, BAD),
                ('F', 'N', 10, 100_000, 2, BAD),
                ('C', 'N', 10, 100_000, 2, BAD | L)
            ]
        );
        assert_eq!(m.stats.unknown_orders, 2);
    }

    #[test]
    fn header_fields_and_new_session() {
        let mut m = Mapper::new();
        let mut recs = Vec::new();
        m.map(&ev(u64::from(u32::MAX) + 5, 7, add(5, b'B', 1, 1)), |r| {
            recs.push(r.clone())
        });
        let r = &recs[0];
        assert_eq!(
            (r.hd.publisher_id, r.hd.instrument_id, r.hd.ts_event),
            (2, 7, 1_000_000_000_000)
        );
        assert_eq!(
            (r.ts_recv, r.ts_in_delta, r.sequence),
            (1_000_000_167_000, 167_000, 4)
        );
        assert_eq!(m.stats.sequence_overflow, 1);
        let mut other = ev(1, 7, Body::OrderDelete { order_ref: 5 });
        other.session = *b"0000000002";
        assert_eq!(run(&mut m, other)[0].5, BAD | L); // the new session forgot order 5
    }
}
