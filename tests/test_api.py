"""The public API: read_pcap (Arrow batches) and to_dbn (DBN files), checked
against the raw records and against Databento's own DBN decoder."""

import pytest

import capgen
from capgen import Capture, itch
import pcapmbo
from pcapmbo import _pcapmbo
from test_mbo import records

pa = pytest.importorskip("pyarrow")

NS = capgen.NS_PER_SEC
FIELDS = ["publisher_id", "instrument_id", "ts_event", "order_id", "price", "size", "flags",
          "channel_id", "action", "side", "ts_recv", "ts_in_delta", "sequence"]


def raw_rows(path, **kw):
    """The records from the internal reader, as dicts with read_pcap's types."""
    out = []
    for r in records(_pcapmbo._read_mbo([str(path)], **kw)[0]):
        d = dict(zip(["length", "rtype"] + FIELDS[:2] + ["ts_event"] + FIELDS[3:], r))
        d["action"], d["side"] = d["action"].decode(), d["side"].decode()
        if d["price"] == pcapmbo.UNDEF_PRICE:
            d["price"] = None
        out.append(d)
    return out


def table_rows(batches):
    t = pa.Table.from_batches(list(batches), schema=pcapmbo.schema())
    # Timestamps as integer ns: Python datetimes stop at microseconds (and
    # to_pylist needs pandas to keep nanoseconds).
    ints = t
    for name in ("ts_recv", "ts_event"):
        i = ints.schema.get_field_index(name)
        ints = ints.set_column(i, name, ints.column(name).cast(pa.int64()))
    return t, ints.to_pylist()


def same(raw, rows):
    assert len(raw) == len(rows)
    for a, b in zip(raw, rows):
        assert {k: a[k] for k in FIELDS} == {k: b[k] for k in FIELDS}


@pytest.mark.parametrize("batch_size", [7, 1_000, 1_000_000])
def test_batches_put_together_equal_the_records(tmp_path, batch_size):
    cap = capgen.random_book(seed=71, n_events=20_000)
    (path,) = cap.write(tmp_path / "x.pcap")
    batches = list(pcapmbo.read_pcap(path, batch_size=batch_size))
    assert all(b.num_rows >= batch_size for b in batches[:-1])
    assert all(b.schema == pcapmbo.schema() for b in batches)
    _, rows = table_rows(batches)
    same(raw_rows(path), rows)


def test_every_message_type_and_symbols(tmp_path):
    cap = capgen.every_message_type()
    (path,) = cap.write(tmp_path / "x.pcap")
    t, rows = table_rows(pcapmbo.read_pcap([path]))
    same(raw_rows(path), rows)
    assert {(r["instrument_id"], r["symbol"]) for r in rows} == {(1, "AAPL"), (2, "MSFT")}
    assert set(t.column("action").to_pylist()) == {"A", "C", "T", "F"}


def test_dictionary_columns_become_pandas_categories(tmp_path):
    pytest.importorskip("pandas")
    cap = capgen.every_message_type()
    (path,) = cap.write(tmp_path / "x.pcap")
    df = pa.Table.from_batches(list(pcapmbo.read_pcap(path))).to_pandas()
    assert {df[c].dtype.name for c in ("action", "side", "symbol")} == {"category"}
    assert str(df["ts_event"].dtype) == "datetime64[ns, UTC]"


def test_symbol_filter(tmp_path):
    cap = capgen.random_book(seed=72, n_events=10_000, symbols=("NVDA", "AAPL", "TSLA"))
    (path,) = cap.write(tmp_path / "x.pcap")
    _, rows = table_rows(pcapmbo.read_pcap(path, symbols=["TSLA"]))
    assert rows and {r["symbol"] for r in rows} == {"TSLA"}
    same(raw_rows(path, symbols=["TSLA"]), rows)


def test_unknown_prices_are_null(tmp_path):
    t0 = 9 * 3600 * NS
    cap = Capture()
    cap.packet([itch.order_executed(t0, 7, ref=1, shares=10, match=1)])
    (path,) = cap.write(tmp_path / "x.pcap")
    t, rows = table_rows(pcapmbo.read_pcap(path))
    assert [r["price"] for r in rows] == [None, None, None]
    assert all(r["flags"] & pcapmbo.F_MAYBE_BAD_BOOK for r in rows)


def test_empty_capture_yields_nothing(tmp_path):
    cap = Capture()
    cap.heartbeat()
    (path,) = cap.write(tmp_path / "x.pcap")
    assert list(pcapmbo.read_pcap(path)) == []


# ---------------------------------------------------------------------------
# DBN files, read back with Databento's decoder
# ---------------------------------------------------------------------------

def decode_dbn(path):
    db = pytest.importorskip("databento_dbn")
    data = path.read_bytes()
    if path.name.endswith(".zst"):
        import zstandard
        data = zstandard.ZstdDecompressor().decompressobj().decompress(data)
    dec = db.DBNDecoder()
    dec.write(data)
    out = dec.decode()
    return db, out[0], out[1:]


@pytest.mark.parametrize("name", ["out.dbn", "out.mbo.dbn.zst"])
def test_dbn_file_reads_back_with_databento(tmp_path, name):
    pytest.importorskip("zstandard")
    cap = capgen.random_book(seed=73, n_events=20_000, symbols=("NVDA", "AAPL"))
    (path,) = cap.write(tmp_path / "x.pcap")
    stats = pcapmbo.to_dbn(path, tmp_path / name)
    db, meta, recs = decode_dbn(tmp_path / name)

    assert meta.dataset == "XNAS.ITCH"
    assert meta.schema == db.Schema.MBO
    assert meta.stype_out == db.SType.INSTRUMENT_ID
    assert sorted(meta.symbols) == ["AAPL", "NVDA"]
    mapping = {sym: [(str(i["start_date"]), str(i["end_date"]), i["symbol"]) for i in iv]
               for sym, iv in meta.mappings.items()}
    assert mapping == {"NVDA": [("2025-02-03", "2025-02-04", "1")],
                       "AAPL": [("2025-02-03", "2025-02-04", "2")]}

    raw = raw_rows(path)
    assert len(recs) == len(raw) == stats["records"]
    assert all(isinstance(r, db.MBOMsg) for r in recs)
    for r, a in zip(recs, raw):
        got = {k: getattr(r, k) for k in FIELDS}
        got["action"], got["side"] = str(got["action"]), str(got["side"])
        if got["price"] == pcapmbo.UNDEF_PRICE:
            got["price"] = None
        assert got == {k: a[k] for k in FIELDS}
    assert meta.start == raw[0]["ts_event"]
    assert meta.end == max(a["ts_event"] for a in raw) + 1


def test_dbn_with_a_symbol_filter_and_two_days(tmp_path):
    cap = capgen.random_book(seed=74, n_events=2_000, symbols=("NVDA", "AAPL"))
    day2 = int(cap.records[-1][0] + 24 * 3600 * NS)
    cap.new_session(b"0000000002")
    cap.clock_ns = day2
    capgen.random_book(seed=75, n_events=2_000, symbols=("AAPL", "NVDA"), cap=cap)
    (path,) = cap.write(tmp_path / "x.pcap")
    pcapmbo.to_dbn(path, tmp_path / "o.dbn", symbols=["NVDA"])
    _, meta, recs = decode_dbn(tmp_path / "o.dbn")
    assert meta.symbols == ["NVDA"]
    # NVDA's locate is 1 on the first day and 2 on the second
    assert [(str(i["start_date"]), i["symbol"]) for i in meta.mappings["NVDA"]] == \
        [("2025-02-03", "1"), ("2025-02-04", "2")]
    assert {r.instrument_id for r in recs} == {1, 2}
