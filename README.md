# pcapmbo

Decode raw exchange packet captures (pcap / pcap.zst) into standard
market-by-order (MBO) events, with both the exchange timestamp and the
capture timestamp. Rust core, Python API.

> **Status: pre-alpha.** Captures are read through pcap / pcap.zst, Ethernet
> with VLAN tags, IPv4, UDP and MoldUDP64 (gaps, duplicates, sessions across
> files) and decoded as ITCH 5.0, with exchange timestamps converted from
> Eastern Time. MBO output is next; there is no public Python API yet.

## Why

Fast ITCH parsers and order book tools already exist, but they read ITCH day
files, not network captures. The tools that do read captures are C++
programs with in-memory books or their own CSV output. Nothing gives you,
from a pip install:

- raw captures in: pcap / pcap.zst, with MoldUDP64 sequencing and gap reports
- standard events out: the market-by-order (MBO) layout of the open
  [DBN](https://github.com/databento/dbn) format, so the output works with
  existing tools as well as pandas, polars and Parquet
- both clocks: `ts_event` (exchange time) and `ts_recv` (when the capture
  saw the packet)

## Planned scope

**v0.1:** Nasdaq TotalView-ITCH 5.0 over MoldUDP64.

```python
import pcapmbo

for batch in pcapmbo.read_pcap("capture.pcap.zst", feed="itch5", symbols=["NVDA"]):
    ...  # a pyarrow.RecordBatch of MBO events
```

This API is a plan, not code yet.

**Later:** IEX DEEP (free public captures), CME MDP 3.0, A/B line
arbitration, an optional order book layer.

**Out of scope:** backtesting, fill simulation, live trading.

## Market data

This repository contains **code only**. Never commit market data, licensed
or otherwise: tests use synthetic captures or free public data. The
`.gitignore` blocks common capture and data file types as a safety net.

## Development

Needs Rust (stable) and Python 3.9 or newer.

```bash
python -m venv .venv && source .venv/bin/activate
pip install maturin pytest
cargo test                 # Rust tests
maturin develop            # build the extension into the venv
pytest                     # Python tests
```

### Test captures

Tests never use real market data. `tests/capgen.py` builds synthetic ITCH 5.0
captures byte by byte (pcap, Ethernet with optional VLAN tag, IPv4, UDP,
MoldUDP64), together with the list of messages a correct decoder should
produce. It covers every ITCH 5.0 message type and the cases decoders tend to
get wrong: heartbeats, non-market frames, A/B duplicates, sequence gaps,
session changes, microsecond pcaps, truncated frames and files split across a
session.

```bash
python tests/capgen.py OUT_DIR    # write the standard fixture files
```

### Counting messages

```bash
cargo run --release --example count -- capture.pcap.zst
```

prints the messages per ITCH type, the gaps and duplicates found, and the
throughput.

### Checking against another parser

`scripts/compare_with_course_parser.py` decodes the same captures with
pcapmbo and with the FIN 556 course project's Python ITCH parser and
compares every row, field by field.

## Licence

[Apache-2.0](LICENSE)
