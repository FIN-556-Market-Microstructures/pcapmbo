"""Decode raw exchange packet captures (pcap / pcap.zst) into standard
market-by-order (MBO) events.

    import pyarrow as pa
    import pcapmbo

    for batch in pcapmbo.read_pcap("capture.pcap.zst", symbols=["NVDA"]):
        ...                                   # a pyarrow.RecordBatch of MBO records

    table = pa.Table.from_batches(pcapmbo.read_pcap(paths), schema=pcapmbo.schema())
    pcapmbo.to_dbn(paths, "out.mbo.dbn.zst")  # a DBN file Databento's tools can read

Records follow Databento's DBN MBO schema and its normalization of Nasdaq
TotalView-ITCH (XNAS.ITCH). Supported feed: Nasdaq TotalView-ITCH 5.0 over
MoldUDP64.
"""

import os
from typing import Dict, Iterable, Iterator, List, Optional, Union

from pcapmbo._pcapmbo import __version__, _MboStream, _write_dbn

__all__ = ["__version__", "read_pcap", "to_dbn", "schema", "UNDEF_PRICE", "PRICE_SCALE",
           "F_LAST", "F_TOB", "F_SNAPSHOT", "F_MBP", "F_BAD_TS_RECV", "F_MAYBE_BAD_BOOK"]

#: DBN's "no price" sentinel. ``read_pcap`` turns it into a null.
UNDEF_PRICE = 2**63 - 1
#: DBN prices are integers in units of 1e-9: divide by this for dollars.
PRICE_SCALE = 1_000_000_000

#: DBN record flags (the ``flags`` column is a bit field of these).
F_LAST = 0x80
F_TOB = 0x40
F_SNAPSHOT = 0x20
F_MBP = 0x10
F_BAD_TS_RECV = 0x08
F_MAYBE_BAD_BOOK = 0x04

PathLike = Union[str, "os.PathLike[str]"]


def _pyarrow():
    try:
        import pyarrow
        import pyarrow.compute  # noqa: F401
    except ImportError:
        raise ImportError("read_pcap needs pyarrow: pip install pyarrow (or pcapmbo[arrow])") from None
    return pyarrow


def _paths(paths: Union[PathLike, Iterable[PathLike]]) -> List[str]:
    if isinstance(paths, (str, os.PathLike)):
        return [os.fspath(paths)]
    return [os.fspath(p) for p in paths]


def schema():
    """The Arrow schema of ``read_pcap`` batches. Columns follow Databento's
    MBO DataFrame layout, plus ``symbol``."""
    pa = _pyarrow()
    ts = pa.timestamp("ns", tz="UTC")
    char = pa.dictionary(pa.int32(), pa.string())
    return pa.schema([
        ("ts_recv", ts),                # capture time
        ("ts_event", ts),               # exchange time
        ("publisher_id", pa.uint16()),  # 2 = XNAS.ITCH
        ("instrument_id", pa.uint32()), # the stock locate code
        ("action", char),               # A, C, T, F
        ("side", char),                 # A (ask), B (bid), N (none)
        ("price", pa.int64()),          # 1e-9 units; null when unknown
        ("size", pa.uint32()),
        ("channel_id", pa.uint8()),
        ("order_id", pa.uint64()),
        ("flags", pa.uint8()),
        ("ts_in_delta", pa.int32()),
        ("sequence", pa.uint32()),
        ("symbol", char),
    ])


def _ints(pa, typ, n, buf):
    return pa.Array.from_buffers(typ, n, [None, pa.py_buffer(buf)])


def _dictionary(pa, pc, codes, labels):
    """Dictionary-encode `codes` (an integer array) with a compact dictionary
    of the distinct values, labelled by `labels(value)`."""
    uniq = pc.unique(codes)
    dictionary = pa.array([labels(v) for v in uniq.to_pylist()], pa.string())
    indices = pc.index_in(codes, value_set=uniq)
    return pa.DictionaryArray.from_arrays(indices, dictionary)


def _batch(pa, b: dict, symbols: Dict[int, str]):
    pc = pa.compute
    n = b["n"]
    ts = pa.timestamp("ns", tz="UTC")
    price = _ints(pa, pa.int64(), n, b["price"])
    price = pc.if_else(pc.equal(price, UNDEF_PRICE), pa.scalar(None, pa.int64()), price)
    instrument = _ints(pa, pa.uint32(), n, b["instrument_id"])
    columns = [
        _ints(pa, ts, n, b["ts_recv"]),
        _ints(pa, ts, n, b["ts_event"]),
        _ints(pa, pa.uint16(), n, b["publisher_id"]),
        instrument,
        _dictionary(pa, pc, _ints(pa, pa.uint8(), n, b["action"]), chr),
        _dictionary(pa, pc, _ints(pa, pa.uint8(), n, b["side"]), chr),
        price,
        _ints(pa, pa.uint32(), n, b["size"]),
        _ints(pa, pa.uint8(), n, b["channel_id"]),
        _ints(pa, pa.uint64(), n, b["order_id"]),
        _ints(pa, pa.uint8(), n, b["flags"]),
        _ints(pa, pa.int32(), n, b["ts_in_delta"]),
        _ints(pa, pa.uint32(), n, b["sequence"]),
        _dictionary(pa, pc, instrument, symbols.get),
    ]
    return pa.RecordBatch.from_arrays(columns, schema=schema())


def read_pcap(paths: Union[PathLike, Iterable[PathLike]], *, symbols: Optional[Iterable[str]] = None,
              date: Optional[str] = None, batch_size: int = 1_000_000) -> Iterator["pyarrow.RecordBatch"]:
    """MBO records from Nasdaq TotalView-ITCH 5.0 captures, as Arrow batches.

    ``paths``: one capture file or several, read in order as one stream (a
    MoldUDP64 session carries on across files). Plain or zstd-compressed pcap.

    ``symbols``: only these stocks (others are skipped early, which is much
    faster). ``date`` (``YYYY-MM-DD``): the trading date for exchange
    timestamps, if not the Eastern date of the capture.

    ``batch_size``: records per batch (the last may be smaller; a batch can
    exceed it by the few records of one packet).
    """
    pa = _pyarrow()
    stream = _MboStream(_paths(paths), symbols=None if symbols is None else list(symbols), date=date)
    while True:
        b = stream.next_batch(batch_size)
        if b is None:
            return
        yield _batch(pa, b, stream.symbol_map())


def to_dbn(paths: Union[PathLike, Iterable[PathLike]], out: PathLike, *,
           symbols: Optional[Iterable[str]] = None, date: Optional[str] = None,
           compress: Optional[bool] = None) -> dict:
    """Writes the MBO records of ``paths`` to the DBN file ``out``
    (zstd-compressed if ``compress``, by default when ``out`` ends in
    ``.zst``). The file names dataset XNAS.ITCH and schema mbo, and maps each
    symbol to its locate code per trading date. Returns the counts."""
    out = os.fspath(out)
    if compress is None:
        compress = out.endswith(".zst")
    return _write_dbn(_paths(paths), out, symbols=None if symbols is None else list(symbols),
                      date=date, compress=compress)
