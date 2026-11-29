//! Python module `pcapmbo._pcapmbo`. Everything here starting with `_` is
//! internal and unstable: it exists for tests and checks while the public
//! API is built.

use std::path::PathBuf;

use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::clock::{self, Date};
use crate::itch::{self, stock_str, Body};
use crate::{mbo, mold, pcap};

fn to_py_err(e: pcap::Error) -> PyErr {
    match e {
        pcap::Error::Io(e) => PyOSError::new_err(e.to_string()),
        other => PyValueError::new_err(other.to_string()),
    }
}

fn parse_date(date: Option<&str>) -> PyResult<Option<Date>> {
    date.map(|s| s.parse::<Date>().map_err(PyValueError::new_err))
        .transpose()
}

fn ch(b: u8) -> String {
    (b as char).to_string()
}

fn mold_stats<'py>(py: Python<'py>, stats: &mold::Stats) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    for (k, v) in [
        ("files", stats.files),
        ("frames", stats.frames),
        ("other_frames", stats.other_frames),
        ("fragments", stats.fragments),
        ("truncated_frames", stats.truncated_frames),
        ("not_mold", stats.not_mold),
        ("packets", stats.packets),
        ("heartbeats", stats.heartbeats),
        ("end_of_session", stats.end_of_session),
        ("duplicate_packets", stats.duplicate_packets),
        ("partial_duplicates", stats.partial_duplicates),
        ("malformed_packets", stats.malformed_packets),
        ("messages", stats.messages),
    ] {
        d.set_item(k, v)?;
    }
    let gaps = PyList::empty(py);
    for g in &stats.gaps {
        gaps.append((
            PyBytes::new(py, &g.session),
            g.first_missing,
            g.count,
            g.ts_recv,
        ))?;
    }
    d.set_item("gaps", gaps)?;
    let sessions = PyList::empty(py);
    for s in &stats.sessions {
        sessions.append((PyBytes::new(py, &s.session), s.first_seq))?;
    }
    d.set_item("sessions", sessions)?;
    Ok(d)
}

/// Every MoldUDP64 message in the files, in order, as
/// ``(session, seq, ts_recv, data)``, plus a dict of counts.
#[pyfunction]
fn _read_messages<'py>(
    py: Python<'py>,
    paths: Vec<PathBuf>,
) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyDict>)> {
    let out = PyList::empty(py);
    let mut err = None;
    let stats = mold::read_messages(&paths, |m| {
        if err.is_none() {
            let item = (
                PyBytes::new(py, &m.session),
                m.seq,
                m.ts_recv,
                PyBytes::new(py, m.data),
            );
            if let Err(e) = out.append(item) {
                err = Some(e);
            }
        }
    })
    .map_err(to_py_err)?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok((out, mold_stats(py, &stats)?))
}

/// The decoded fields of one message, as a dict. Prices stay integers with
/// 4 implied decimals; single characters become 1-character strings.
fn fields<'py>(py: Python<'py>, body: &Body) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    match *body {
        Body::SystemEvent { code } => d.set_item("code", ch(code))?,
        Body::StockDirectory {
            stock,
            market_category,
            financial_status,
            round_lot,
        } => {
            d.set_item("stock", stock_str(&stock))?;
            d.set_item("market_category", ch(market_category))?;
            d.set_item("financial_status", ch(financial_status))?;
            d.set_item("round_lot", round_lot)?;
        }
        Body::TradingAction {
            stock,
            state,
            reason,
        } => {
            d.set_item("stock", stock_str(&stock))?;
            d.set_item("state", ch(state))?;
            d.set_item(
                "reason",
                String::from_utf8_lossy(&reason).trim_end().to_string(),
            )?;
        }
        Body::AddOrder {
            order_ref,
            side,
            shares,
            stock,
            price,
            mpid,
        } => {
            d.set_item("order_ref", order_ref)?;
            d.set_item("side", ch(side))?;
            d.set_item("shares", shares)?;
            d.set_item("stock", stock_str(&stock))?;
            d.set_item("price", price)?;
            if let Some(m) = mpid {
                d.set_item("mpid", String::from_utf8_lossy(&m).trim_end().to_string())?;
            }
        }
        Body::OrderExecuted {
            order_ref,
            shares,
            match_number,
        } => {
            d.set_item("order_ref", order_ref)?;
            d.set_item("shares", shares)?;
            d.set_item("match", match_number)?;
        }
        Body::OrderExecutedWithPrice {
            order_ref,
            shares,
            match_number,
            printable,
            price,
        } => {
            d.set_item("order_ref", order_ref)?;
            d.set_item("shares", shares)?;
            d.set_item("match", match_number)?;
            d.set_item("printable", printable)?;
            d.set_item("price", price)?;
        }
        Body::OrderCancel { order_ref, shares } => {
            d.set_item("order_ref", order_ref)?;
            d.set_item("shares", shares)?;
        }
        Body::OrderDelete { order_ref } => d.set_item("order_ref", order_ref)?,
        Body::OrderReplace {
            old_ref,
            new_ref,
            shares,
            price,
        } => {
            d.set_item("old_ref", old_ref)?;
            d.set_item("new_ref", new_ref)?;
            d.set_item("shares", shares)?;
            d.set_item("price", price)?;
        }
        Body::Trade {
            order_ref,
            side,
            shares,
            stock,
            price,
            match_number,
        } => {
            d.set_item("order_ref", order_ref)?;
            d.set_item("side", ch(side))?;
            d.set_item("shares", shares)?;
            d.set_item("stock", stock_str(&stock))?;
            d.set_item("price", price)?;
            d.set_item("match", match_number)?;
        }
        Body::CrossTrade {
            shares,
            stock,
            price,
            match_number,
            cross_type,
        } => {
            d.set_item("shares", shares)?;
            d.set_item("stock", stock_str(&stock))?;
            d.set_item("price", price)?;
            d.set_item("match", match_number)?;
            d.set_item("cross_type", ch(cross_type))?;
        }
        Body::BrokenTrade { match_number } => d.set_item("match", match_number)?,
        Body::Other => {}
    }
    Ok(d)
}

/// Decoded ITCH messages as ``(seq, ts_recv, ts_event, type, locate,
/// symbol, fields)``, plus a dict of counts.
///
/// With ``symbols``, only messages for those symbols are returned, plus
/// System Events (which belong to no symbol). ``date`` (``YYYY-MM-DD``)
/// overrides the trading date used for ``ts_event``.
#[pyfunction]
#[pyo3(signature = (paths, symbols=None, date=None))]
fn _read_itch<'py>(
    py: Python<'py>,
    paths: Vec<PathBuf>,
    symbols: Option<Vec<String>>,
    date: Option<&str>,
) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyDict>)> {
    let date = parse_date(date)?;
    // A symbol longer than 8 characters can't exist on the feed, so it simply
    // matches nothing.
    let wanted: Option<Vec<itch::Stock>> =
        symbols.map(|v| v.iter().filter_map(|s| itch::stock_from_str(s)).collect());
    let out = PyList::empty(py);
    let mut err: Option<PyErr> = None;
    let stats = itch::read_itch(&paths, date, wanted.as_deref(), |ev| {
        if err.is_some() {
            return;
        }
        let symbol = ev.stock.map(stock_str);
        let row = fields(py, &ev.msg.body).and_then(|f| {
            out.append((
                ev.seq,
                ev.ts_recv,
                ev.ts_event,
                ch(ev.msg.header.msg_type),
                ev.msg.header.locate,
                symbol,
                f,
            ))
        });
        if let Err(e) = row {
            err = Some(e);
        }
    })
    .map_err(to_py_err)?;
    if let Some(e) = err {
        return Err(e);
    }
    let d = mold_stats(py, &stats.mold)?;
    let by_type = PyDict::new(py);
    for (t, n) in &stats.by_type {
        by_type.set_item(ch(*t), n)?;
    }
    d.set_item("by_type", by_type)?;
    d.set_item("unknown_type", stats.unknown_type)?;
    d.set_item("wrong_length", stats.wrong_length)?;
    d.set_item("empty", stats.empty)?;
    let dates: Vec<String> = stats.dates.iter().map(|d| d.to_string()).collect();
    d.set_item("dates", dates)?;
    Ok((out, d))
}

/// MBO records as one ``bytes`` of packed 56-byte DBN ``MboMsg`` records
/// (little-endian), plus a dict of counts. ``symbols`` and ``date`` as in
/// ``_read_itch``.
#[pyfunction]
#[pyo3(signature = (paths, symbols=None, date=None))]
fn _read_mbo<'py>(
    py: Python<'py>,
    paths: Vec<PathBuf>,
    symbols: Option<Vec<String>>,
    date: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let date = parse_date(date)?;
    let wanted: Option<Vec<itch::Stock>> =
        symbols.map(|v| v.iter().filter_map(|s| itch::stock_from_str(s)).collect());
    let mut buf: Vec<u8> = Vec::new();
    let (itch_stats, mbo_stats) = mbo::read_mbo(&paths, date, wanted.as_deref(), |r| {
        buf.extend_from_slice(r.as_ref())
    })
    .map_err(to_py_err)?;
    let d = mold_stats(py, &itch_stats.mold)?;
    for (k, v) in [
        ("records", mbo_stats.records),
        ("adds", mbo_stats.adds),
        ("cancels", mbo_stats.cancels),
        ("trades", mbo_stats.trades),
        ("fills", mbo_stats.fills),
        ("unknown_orders", mbo_stats.unknown_orders),
        ("oversized", mbo_stats.oversized),
        ("sequence_overflow", mbo_stats.sequence_overflow),
        ("ts_in_delta_clamped", mbo_stats.ts_in_delta_clamped),
        ("resting_at_end", mbo_stats.resting_at_end),
    ] {
        d.set_item(k, v)?;
    }
    Ok((PyBytes::new(py, &buf), d))
}

/// Midnight Eastern Time on ``date`` (``YYYY-MM-DD``), in ns since the epoch.
#[pyfunction]
fn _eastern_midnight(date: &str) -> PyResult<u64> {
    let d = parse_date(Some(date))?.unwrap();
    Ok(clock::eastern_midnight_ns(d))
}

#[pymodule]
fn _pcapmbo(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", crate::VERSION)?;
    m.add_function(wrap_pyfunction!(_read_messages, m)?)?;
    m.add_function(wrap_pyfunction!(_read_itch, m)?)?;
    m.add_function(wrap_pyfunction!(_read_mbo, m)?)?;
    m.add_function(wrap_pyfunction!(_eastern_midnight, m)?)?;
    Ok(())
}
