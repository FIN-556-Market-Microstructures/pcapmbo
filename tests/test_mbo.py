"""ITCH -> MBO records, checked against a reference mapper written
independently in Python from the mapping table in src/mbo.rs, on the
generator's answer keys."""

import struct

import pytest

import capgen
from capgen import Capture, itch
from pcapmbo import _pcapmbo
from test_itch import eastern_midnight, ref_decode

import datetime as dt

NS = capgen.NS_PER_SEC

# DBN MboMsg, little-endian: header (length, rtype, publisher_id,
# instrument_id, ts_event), then order_id, price, size, flags, channel_id,
# action, side, ts_recv, ts_in_delta, sequence.
MBO = struct.Struct("<BBHIQQqIBBccQiI")
assert MBO.size == 56

UNDEF_PRICE = 2**63 - 1
F_LAST, F_MAYBE_BAD_BOOK = 0x80, 0x04
XNAS_ITCH = 2


def records(blob):
    return [MBO.unpack_from(blob, i) for i in range(0, len(blob), MBO.size)]


def reference_mbo(cap, date=dt.date(2025, 2, 3)):
    """The mapping rules, applied to the answer key."""
    midnight = eastern_midnight(date)
    out = []
    orders = {}            # ref -> [side 'B'/'S'/None, price, shares]
    session = None

    def side_of(s):
        return {"B": "B", "S": "A"}.get(s, "N")

    def opposite(s):
        return {"B": "A", "A": "B"}.get(s, "N")

    def px(p):
        return p * 100_000

    for e in cap.expected:
        if e.session != session:
            session, orders = e.session, {}
        t, loc, ts, f = ref_decode(e.message)
        recs = []     # (action, side, order_id, price, size, flags)

        def cancel(ref, n=None):
            o = orders.get(ref)
            if o is None:
                return ("C", "N", ref, UNDEF_PRICE, n or 0, F_MAYBE_BAD_BOOK), None
            removed = o[2] if n is None else min(n, o[2])
            o[2] -= removed
            if o[2] == 0:
                del orders[ref]
            return ("C", side_of(o[0]), ref, px(o[1]), removed, 0 if o[0] else F_MAYBE_BAD_BOOK), o

        if t in "AF":
            orders[f["order_ref"]] = [f["side"], f["price"], f["shares"]]
            recs = [("A", side_of(f["side"]), f["order_ref"], px(f["price"]), f["shares"], 0)]
        elif t in "EC":
            ref, n = f["order_ref"], f["shares"]
            o = orders.get(ref)
            c, _ = cancel(ref, n)
            if o is None:
                agg, price = "N", px(f["price"]) if t == "C" else UNDEF_PRICE
            else:
                agg, price = opposite(side_of(o[0])), px(f["price"] if t == "C" else o[1])
            bad = c[5] & F_MAYBE_BAD_BOOK
            trade = ("T", agg, 0, price, n, bad)
            fill = ("F", agg, ref, price, n, bad)
            recs = [fill, c] if t == "C" and not f["printable"] else [trade, fill, c]
        elif t == "X":
            recs = [cancel(f["order_ref"], f["shares"])[0]]
        elif t == "D":
            recs = [cancel(f["order_ref"])[0]]
        elif t == "U":
            c, o = cancel(f["old_ref"])
            side = o[0] if o else None
            orders[f["new_ref"]] = [side, f["price"], f["shares"]]
            recs = [c, ("A", side_of(side), f["new_ref"], px(f["price"]), f["shares"], c[5] & F_MAYBE_BAD_BOOK)]
        elif t == "P":
            recs = [("T", "N", 0, px(f["price"]), f["shares"], 0)]
        elif t == "Q" and f["shares"] > 0:
            recs = [("T", "N", 0, px(f["price"]), f["shares"], 0)]
        ts_event = midnight + ts
        delta = max(-2**31, min(2**31 - 1, e.ts_recv - ts_event))
        for i, (action, side, oid, price, size, flags) in enumerate(recs):
            if i == len(recs) - 1:
                flags |= F_LAST
            out.append((14, 160, XNAS_ITCH, loc, ts_event, oid, price, size, flags, 0,
                        action.encode(), side.encode(), e.ts_recv, delta, e.seq & 0xFFFFFFFF))
    return out


def read(paths, **kw):
    return _pcapmbo._read_mbo([str(p) for p in paths], **kw)


def test_every_message_type(tmp_path):
    cap = capgen.every_message_type()
    blob, st = read(cap.write(tmp_path / "x.pcap"))
    assert len(blob) % 56 == 0
    assert records(blob) == reference_mbo(cap)
    assert st["records"] == len(blob) // 56
    # A, F, E(3), X, U(2), C(3), C non-printable(2), D, P, Q: Broken Trade and the rest map to nothing
    assert st["records"] == 2 + 3 + 1 + 2 + 3 + 2 + 1 + 1 + 1


@pytest.mark.parametrize("seed", [61, 62, 63])
def test_random_books_match_the_reference(tmp_path, seed):
    cap = capgen.random_book(seed=seed, n_events=30_000)
    blob, st = read(cap.write(tmp_path / "x.pcap"))
    assert records(blob) == reference_mbo(cap)
    assert st["unknown_orders"] == 0 and st["oversized"] == 0


def test_records_of_one_message_share_sequence_and_only_the_last_has_f_last(tmp_path):
    cap = capgen.random_book(seed=64, n_events=5_000)
    recs = records(read(cap.write(tmp_path / "x.pcap"))[0])
    by_seq = {}
    for r in recs:
        by_seq.setdefault(r[14], []).append(r)
    for group in by_seq.values():
        assert [bool(r[8] & F_LAST) for r in group] == [False] * (len(group) - 1) + [True]


def test_capture_starting_mid_session(tmp_path):
    # The capture misses the adds of orders 1 and 2: their executes, cancels
    # and replaces can't know side or price.
    t = 9 * 3600 * NS
    cap = Capture()
    cap.packet([itch.order_executed(t, 7, ref=1, shares=10, match=1),
                itch.order_executed_with_price(t + 1, 7, ref=1, shares=5, match=2, price=1_000_000),
                itch.order_replace(t + 2, 7, old_ref=2, new_ref=3, shares=100, price=1_000_100),
                itch.order_executed(t + 3, 7, ref=3, shares=40, match=3),
                itch.order_delete(t + 4, 7, ref=3)])
    blob, st = read(cap.write(tmp_path / "x.pcap"))
    assert records(blob) == reference_mbo(cap)
    assert st["unknown_orders"] == 3   # the first three messages; order 3 is kept, side unknown
    assert all(r[8] & F_MAYBE_BAD_BOOK for r in records(blob))


def test_symbol_filter_keeps_whole_instruments(tmp_path):
    cap = capgen.random_book(seed=65, n_events=20_000, symbols=("NVDA", "AAPL", "TSLA"))
    path = cap.write(tmp_path / "x.pcap")
    everything = records(read(path)[0])
    nvda = records(read(path, symbols=["NVDA"])[0])
    assert nvda == [r for r in everything if r[3] == 1]   # NVDA has locate 1


def test_new_session_forgets_orders(tmp_path):
    t = 9 * 3600 * NS
    cap = Capture()
    cap.packet([itch.add_order(t, 7, ref=1, side="B", shares=100, price=1_000_000)])
    cap.new_session(b"0000000002")
    cap.packet([itch.order_delete(t + 1, 7, ref=1)])
    blob, st = read(cap.write(tmp_path / "x.pcap"))
    assert records(blob) == reference_mbo(cap)
    assert st["unknown_orders"] == 1
