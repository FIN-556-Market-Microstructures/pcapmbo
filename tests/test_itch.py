"""ITCH 5.0 decoding and timestamps, checked against an independent
struct-based decoder and Python's own time zone database."""

import datetime as dt
import struct

import pytest

import capgen
from capgen import Capture, itch
from pcapmbo import _pcapmbo

NS = capgen.NS_PER_SEC


def ref_decode(m: bytes):
    """Reference decoder written straight from the ITCH 5.0 layouts, sharing
    no code with the Rust one. Returns (type, locate, timestamp, fields)."""
    t = chr(m[0])
    locate = struct.unpack_from(">H", m, 1)[0]
    ts = int.from_bytes(m[5:11], "big")
    s = lambda a, b: m[a:b].decode().rstrip()  # noqa: E731
    f = {}
    if t == "S":
        f = {"code": chr(m[11])}
    elif t == "R":
        f = {"stock": s(11, 19), "market_category": chr(m[19]), "financial_status": chr(m[20]),
             "round_lot": struct.unpack_from(">I", m, 21)[0]}
    elif t == "H":
        f = {"stock": s(11, 19), "state": chr(m[19]), "reason": s(21, 25)}
    elif t in "AF":
        ref, side, shares, stock, price = struct.unpack_from(">QcI8sI", m, 11)
        f = {"order_ref": ref, "side": side.decode(), "shares": shares,
             "stock": stock.decode().rstrip(), "price": price}
        if t == "F":
            f["mpid"] = s(36, 40)
    elif t == "E":
        ref, shares, match = struct.unpack_from(">QIQ", m, 11)
        f = {"order_ref": ref, "shares": shares, "match": match}
    elif t == "C":
        ref, shares, match, printable, price = struct.unpack_from(">QIQcI", m, 11)
        f = {"order_ref": ref, "shares": shares, "match": match, "printable": printable == b"Y",
             "price": price}
    elif t == "X":
        ref, shares = struct.unpack_from(">QI", m, 11)
        f = {"order_ref": ref, "shares": shares}
    elif t == "D":
        f = {"order_ref": struct.unpack_from(">Q", m, 11)[0]}
    elif t == "U":
        old, new, shares, price = struct.unpack_from(">QQII", m, 11)
        f = {"old_ref": old, "new_ref": new, "shares": shares, "price": price}
    elif t == "P":
        ref, side, shares, stock, price, match = struct.unpack_from(">QcI8sIQ", m, 11)
        f = {"order_ref": ref, "side": side.decode(), "shares": shares,
             "stock": stock.decode().rstrip(), "price": price, "match": match}
    elif t == "Q":
        shares, stock, price, match, cross = struct.unpack_from(">Q8sIQc", m, 11)
        f = {"shares": shares, "stock": stock.decode().rstrip(), "price": price, "match": match,
             "cross_type": cross.decode()}
    elif t == "B":
        f = {"match": struct.unpack_from(">Q", m, 11)[0]}
    return t, locate, ts, f


def eastern_midnight(date: dt.date) -> int:
    """Midnight in New York on `date`, from the time zone database."""
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    try:
        tz = ZoneInfo("America/New_York")
    except ZoneInfoNotFoundError:
        pytest.skip("no time zone data on this machine")
    return int(dt.datetime(date.year, date.month, date.day, tzinfo=tz).timestamp()) * NS


def read(paths, **kw):
    return _pcapmbo._read_itch([str(p) for p in paths], **kw)


def check_against_reference(cap, rows, date):
    midnight = eastern_midnight(date)
    assert len(rows) == len(cap.expected)
    for e, (seq, ts_recv, ts_event, t, locate, _sym, fields) in zip(cap.expected, rows):
        rt, rloc, rts, rf = ref_decode(e.message)
        assert (seq, ts_recv) == (e.seq, e.ts_recv)
        assert (t, locate, fields) == (rt, rloc, rf), f"seq {seq}"
        assert ts_event == midnight + rts


def test_every_type_matches_the_reference_decoder(tmp_path):
    cap = capgen.every_message_type()
    rows, st = read(cap.write(tmp_path / "x.pcap"))
    check_against_reference(cap, rows, dt.date(2025, 2, 3))
    assert st["by_type"] == {k: sum(e.msg_type == k for e in cap.expected) for k in capgen.MESSAGE_LENGTHS}
    assert (st["unknown_type"], st["wrong_length"], st["dates"]) == (0, 0, ["2025-02-03"])


def test_random_book_matches_the_reference_decoder(tmp_path):
    cap = capgen.random_book(seed=21, n_events=20_000)
    rows, _ = read(cap.write(tmp_path / "x.pcap"))
    check_against_reference(cap, rows, dt.date(2025, 2, 3))


def test_daylight_time_day(tmp_path):
    # 1 July 2025, 13:00 UTC = 09:00 EDT
    start = int(dt.datetime(2025, 7, 1, 13, tzinfo=dt.timezone.utc).timestamp()) * NS
    cap = capgen.every_message_type(Capture(start_ns=start))
    rows, st = read(cap.write(tmp_path / "x.pcap"))
    check_against_reference(cap, rows, dt.date(2025, 7, 1))
    assert st["dates"] == ["2025-07-01"]


def test_capture_after_utc_midnight_still_belongs_to_the_eastern_day(tmp_path):
    # 2 Feb 2025, 23:30 ET = 3 Feb 04:30 UTC: the trading day is 2 Feb
    start = int(dt.datetime(2025, 2, 3, 4, 30, tzinfo=dt.timezone.utc).timestamp()) * NS
    cap = capgen.every_message_type(Capture(start_ns=start))
    _, st = read(cap.write(tmp_path / "x.pcap"))
    assert st["dates"] == ["2025-02-02"]


def test_date_override(tmp_path):
    cap = capgen.every_message_type()
    rows, st = read(cap.write(tmp_path / "x.pcap"), date="2025-03-14")
    assert st["dates"] == ["2025-03-14"]
    check_against_reference(cap, rows, dt.date(2025, 3, 14))
    with pytest.raises(ValueError, match="not a date"):
        read(cap.write(tmp_path / "y.pcap"), date="14/03/2025")


def test_eastern_midnight_matches_tzdata_every_day_2007_to_2030():
    day, end = dt.date(2007, 1, 1), dt.date(2031, 1, 1)
    eastern_midnight(day)  # skips the test if there's no tz data
    while day < end:
        assert _pcapmbo._eastern_midnight(day.isoformat()) == eastern_midnight(day), day
        day += dt.timedelta(days=1)


def test_eastern_midnight_old_rules():
    for day in [dt.date(2006, 4, 2), dt.date(2006, 4, 3), dt.date(2006, 10, 29), dt.date(2006, 10, 30),
                dt.date(1995, 7, 4), dt.date(1990, 1, 15)]:
        assert _pcapmbo._eastern_midnight(day.isoformat()) == eastern_midnight(day), day


def test_symbols_filter_and_locate_learning(tmp_path):
    t = 9 * 3600 * NS
    cap = Capture()
    cap.packet([itch.system_event(t, "O"), itch.stock_directory(t, 1, "NVDA"),
                itch.stock_directory(t, 2, "AAPL")])
    cap.packet([itch.add_order(t + 1, 1, ref=1, side="B", shares=100, price=1, symbol="NVDA"),
                itch.add_order(t + 2, 2, ref=2, side="S", shares=100, price=1, symbol="AAPL"),
                # locate 3 has no directory entry: learned from the add's symbol
                itch.add_order(t + 3, 3, ref=3, side="B", shares=100, price=1, symbol="MSFT"),
                itch.order_delete(t + 4, 3, ref=3)])
    path = cap.write(tmp_path / "x.pcap")
    rows, _ = read(path, symbols=["NVDA", "MSFT"])
    assert [(r[3], r[5]) for r in rows] == [("S", None), ("R", "NVDA"), ("A", "NVDA"), ("A", "MSFT"),
                                            ("D", "MSFT")]
    everything, _ = read(path)
    assert len(everything) == len(cap.expected)


def test_bad_messages_are_counted_and_skipped(tmp_path):
    t = 9 * 3600 * NS
    good = itch.order_delete(t, 1, ref=7)
    cap = Capture()
    cap.packet([itch.system_event(t, "O"), good])
    # the same packet layout, but with a short Delete and an unknown type
    bad = [good[:-1], b"Z" + good[1:], b""]
    cap.records.append((cap.clock_ns + 1000, capgen.udp_frame(capgen.mold_packet(cap.session, 3, bad))))
    rows, st = read(cap.write(tmp_path / "x.pcap"))
    assert [r[3] for r in rows] == ["S", "D"]
    assert (st["wrong_length"], st["unknown_type"], st["empty"]) == (1, 1, 1)
    assert st["messages"] == 5   # MoldUDP64 still delivered all five


@pytest.mark.parametrize("seed", [41, 42])
def test_filtering_gives_the_same_rows_as_filtering_afterwards(tmp_path, seed):
    cap = capgen.random_book(seed=seed, n_events=30_000, symbols=("NVDA", "AAPL", "TSLA", "MSFT"))
    path = cap.write(tmp_path / "x.pcap")
    everything, st_all = read(path)
    for wanted in (["NVDA"], ["AAPL", "TSLA"], ["NOPE"]):
        rows, st = read(path, symbols=wanted)
        assert rows == [r for r in everything if r[3] == "S" or r[5] in wanted], wanted
        # skipping messages early must not change any count
        assert {k: v for k, v in st.items()} == st_all


def test_trading_action_before_any_add_gets_its_symbol(tmp_path):
    # A capture that starts after the stock directory: the first message
    # naming NVDA's locate is a Trading Action.
    t = 9 * 3600 * NS
    cap = Capture()
    cap.packet([itch.system_event(t, "Q"), itch.trading_action(t + 1, 9, "NVDA", state="T"),
                itch.add_order(t + 2, 9, ref=1, side="B", shares=100, price=1, symbol="NVDA"),
                itch.order_cancel(t + 3, 9, ref=1, shares=50),
                itch.cross_trade(t + 4, 12, shares=10, price=1, match=1, symbol="AAPL"),
                itch.order_delete(t + 5, 12, ref=99)])
    rows, _ = read(cap.write(tmp_path / "x.pcap"), symbols=["NVDA", "AAPL"])
    assert [(r[3], r[5]) for r in rows] == [("S", None), ("H", "NVDA"), ("A", "NVDA"), ("X", "NVDA"),
                                            ("Q", "AAPL"), ("D", "AAPL")]


def test_symbols_longer_than_8_characters_match_nothing(tmp_path):
    cap = capgen.every_message_type()
    rows, _ = read(cap.write(tmp_path / "x.pcap"), symbols=["TOOLONGNAME"])
    assert [r[3] for r in rows] == ["S"]
