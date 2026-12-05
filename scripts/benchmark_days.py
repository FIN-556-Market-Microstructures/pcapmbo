#!/usr/bin/env python3
"""Decode whole trading days with pcapmbo and with the FIN 556 course
project's C++ ITCH parser: time both, and check pcapmbo's MBO records
against the C++ parser's rows for every message of the day.

    python scripts/benchmark_days.py ROOT --cpp-parser PATH --symbols NVDA,AAPL,TSLA \\
        [--days 20250319 20250407 ...] [--out bench.csv] [--no-check]

ROOT is a folder in the course layout: date folders (YYYYMMDD) holding the
day's capture files, named ...YYYYMMDDTHHMMSS.pcap.zst. Each day is read as
one stream (a MoldUDP64 session carries on across files).

Per day, each run is its own process, so wall time and peak memory are
measured the same way for all of them:

    C++ parser            the course parser, order book on, CSV for the symbols
    pcapmbo decode only   every message of the day decoded, nothing kept
    pcapmbo Arrow         MBO records for the symbols, streamed as Arrow batches
    pcapmbo DBN file      the same records written to a .dbn.zst file

Then the check, streaming both sides in capture order so memory stays flat
however long the day: for every row of the C++ CSV (add, execute, cancel,
delete, replace, trade, cross), the MBO records pcapmbo should have produced
for that message are derived from the row (including the side and price the
C++ parser took from its order book) and compared with the records pcapmbo
did produce: action, side, price, size, order id, symbol, both timestamps.

The one-file comparison (compare_with_course_parser.py) also checks the
Python parser and every ITCH field; this script is for many whole days.

Exit status 0 if every day's check passes.
"""

import argparse
import csv
import glob
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare_with_course_parser import COURSE_TYPES, capture_files, run_timed  # noqa: E402

ET = ZoneInfo("America/New_York")
NS = 1_000_000_000
UNDEF_PRICE = 2**63 - 1
SIDE = {"B": "B", "S": "A", "": "N"}               # course side -> MBO side (resting order's)
OPPOSITE = {"B": "A", "A": "B", "N": "N"}
CHECKED = set("AFECXDUPQ")

DECODE_ONLY = """
import json, sys
from pcapmbo import _pcapmbo
rows, stats = _pcapmbo._read_itch(sys.argv[1:], symbols=["-"])
print(json.dumps(dict(stats), default=str))
"""

ARROW = """
import json, sys
import pcapmbo
n = 0
for b in pcapmbo.read_pcap(sys.argv[2:], symbols=sys.argv[1].split(",")):
    n += b.num_rows
print(json.dumps({"records": n}))
"""

DBN = """
import json, os, sys
import pcapmbo
stats = pcapmbo.to_dbn(sys.argv[3:], sys.argv[2], symbols=sys.argv[1].split(","))
print(json.dumps({**dict(stats), "bytes": os.path.getsize(sys.argv[2])}, default=str))
"""


def last_json(log):
    for line in reversed(log.strip().splitlines()):
        if line.startswith("{"):
            return json.loads(line)
    return {}


# --------------------------------------------------------------------------- course rows -> expected records

class Clock:
    """Cached time parsing: the C++ CSV repeats the same date and second millions of times."""

    def __init__(self):
        self._utc, self._midnight = {}, {}

    def capture(self, s):
        """2025-02-03T09:00:00.000017486Z -> ns since the epoch."""
        whole, frac = s.rstrip("Z").split(".")
        base = self._utc.get(whole)
        if base is None:
            base = self._utc[whole] = int(datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S")
                                          .replace(tzinfo=timezone.utc).timestamp()) * NS
        return base + int(frac.ljust(9, "0"))

    def exchange(self, date_et, time_et):
        m = self._midnight.get(date_et)
        if m is None:
            y, mo, d = (int(x) for x in date_et.split("-"))
            m = self._midnight[date_et] = int(datetime(y, mo, d, tzinfo=ET).timestamp()) * NS
        hms, frac = time_et.split(".")
        h, mi, s = (int(x) for x in hms.split(":"))
        return m + (h * 3600 + mi * 60 + s) * NS + int(frac.ljust(9, "0"))


def nano(dollars):
    """Course prices are dollars with 4 decimals; MBO prices are in units of 1e-9."""
    if dollars == "":
        return UNDEF_PRICE
    whole, _, frac = dollars.partition(".")
    sign = -1 if whole.startswith("-") else 1
    return sign * (abs(int(whole)) * NS + int(frac.ljust(9, "0")[:9]))


def expected_records(row):
    """The MBO records pcapmbo should produce for one course row, as
    (action, side, price, size, order_id); None in a slot means 'not in the CSV'."""
    t = COURSE_TYPES[row["msg_type"]]
    num = lambda k: int(row[k]) if row[k] != "" else None  # noqa: E731
    px, sh, ref = nano(row["price"]), num("shares"), num("order_ref")
    if t in "AF":
        return [("A", SIDE[row["side"]], px, sh, ref)]
    if t in "EC":
        rest = SIDE[row["side"]]
        if t == "E":
            exec_px = px if rest != "N" else UNDEF_PRICE    # an unknown order's execution has no price
            recs = [("T", OPPOSITE[rest], exec_px, sh, 0), ("F", OPPOSITE[rest], exec_px, sh, ref),
                    ("C", rest, px if rest != "N" else UNDEF_PRICE, sh, ref)]
        else:                                                   # C: price is the execution price
            recs = [("T", OPPOSITE[rest], px, sh, 0), ("F", OPPOSITE[rest], px, sh, ref),
                    ("C", rest, None, sh, ref)]
            if row["note"] != "printable=Y":
                recs = recs[1:]
        return recs
    if t == "X":
        return [("C", SIDE[row["side"]], px, sh, ref)]
    if t == "D":
        return [("C", SIDE[row["side"]], px, None, ref)]
    if t == "U":
        side = SIDE[row["side"]]
        return [("C", side, None, None, int(row["note"].split()[-1])), ("A", side, px, sh, ref)]
    if t == "P":
        return [("T", "N", px, sh, 0)]
    if t == "Q":
        return [("T", "N", px, sh, 0)] if sh else []
    return []


def course_messages(csv_path, symbols, clock):
    """(key, symbol, ts_event, expected records) per checked row, in file order."""
    with open(csv_path, newline="") as fh:
        for row in csv.DictReader(fh):
            t = COURSE_TYPES.get(row["msg_type"])
            if t not in CHECKED or row["ticker"] not in symbols:
                continue
            key = (clock.capture(row["capture_utc"]), int(row["seq"]) & 0xFFFFFFFF)
            yield key, row["ticker"], clock.exchange(row["date_et"], row["time_et"]), expected_records(row)


def mbo_messages(files, symbols):
    """(key, symbol, ts_event, records) per ITCH message, from pcapmbo's MBO stream."""
    import pcapmbo
    cur, recs, sym, ts_ev = None, [], None, None
    for b in pcapmbo.read_pcap(files, symbols=sorted(symbols)):
        c = {n: b.column(n) for n in ("ts_recv", "ts_event", "sequence", "action", "side", "price", "size",
                                      "order_id", "symbol")}
        ts_recv = c["ts_recv"].cast("int64").to_pylist()
        ts_event = c["ts_event"].cast("int64").to_pylist()
        seq = c["sequence"].to_pylist()
        action = c["action"].dictionary_decode().to_pylist()
        side = c["side"].dictionary_decode().to_pylist()
        price = c["price"].to_pylist()
        size = c["size"].to_pylist()
        oid = c["order_id"].to_pylist()
        symbol = c["symbol"].dictionary_decode().to_pylist()
        for i in range(b.num_rows):
            key = (ts_recv[i], seq[i])
            if key != cur:
                if cur is not None:
                    yield cur, sym, ts_ev, recs
                cur, recs, sym, ts_ev = key, [], symbol[i], ts_event[i]
            p = UNDEF_PRICE if price[i] is None else price[i]
            recs.append((action[i], side[i], p, size[i], oid[i]))
    if cur is not None:
        yield cur, sym, ts_ev, recs


def same(exp, got):
    return len(exp) == len(got) and all(
        all(e is None or e == g for e, g in zip(er, gr)) for er, gr in zip(exp, got))


def check_day(csv_path, files, symbols, show):
    """Merge the two streams by (capture time, sequence) and compare. Returns counts and examples."""
    clock = Clock()
    ours, theirs = mbo_messages(files, symbols), course_messages(csv_path, symbols, clock)
    a, b = next(theirs, None), next(ours, None)
    out = {"messages": 0, "matched": 0, "different": 0, "only_cpp": 0, "only_pcapmbo": 0, "examples": []}

    def note(kind, msg):
        if len(out["examples"]) < show:
            out["examples"].append(f"{kind}: {msg}")

    while a is not None or b is not None:
        if b is None or (a is not None and a[0] < b[0]):
            if a[3]:                          # a message with records expected but none produced
                out["only_cpp"] += 1
                note("only C++", a)
            else:
                out["messages"] += 1
                out["matched"] += 1
            a = next(theirs, None)
        elif a is None or b[0] < a[0]:
            out["only_pcapmbo"] += 1
            note("only pcapmbo", b)
            b = next(ours, None)
        else:
            out["messages"] += 1
            if a[1] == b[1] and a[2] == b[2] and same(a[3], b[3]):
                out["matched"] += 1
            else:
                out["different"] += 1
                note("different", f"C++ {a} | pcapmbo {b}")
            a, b = next(theirs, None), next(ours, None)
    return out


# --------------------------------------------------------------------------- per day

def day_folders(root, days):
    found = sorted(d for d in os.listdir(root) if len(d) == 8 and d.isdigit() and os.path.isdir(os.path.join(root, d)))
    if days:
        missing = sorted(set(days) - set(found))
        if missing:
            sys.exit(f"no date folder for {', '.join(missing)} under {root}")
        found = [d for d in found if d in set(days)]
    return found


def run_day(root, day, args, symbols):
    folder = os.path.join(root, day)
    files = capture_files(folder)
    if not files:
        sys.exit(f"no ...YYYYMMDDTHHMMSS.pcap.zst files in {folder}")
    row = {"date": day, "files": len(files), "gb": sum(os.path.getsize(f) for f in files) / 1e9}
    print(f"{day}: {len(files)} files, {row['gb']:.1f} GB", flush=True)
    syms = ",".join(symbols)
    with tempfile.TemporaryDirectory(dir=args.tmp) as tmp:
        runs = [("cpp", [args.cpp_parser, folder, "--tickers", syms, "--include-admin", "--outdir",
                         os.path.join(tmp, "cpp")]),
                ("decode", [sys.executable, "-c", DECODE_ONLY, *files]),
                ("arrow", [sys.executable, "-c", ARROW, syms, *files]),
                ("dbn", [sys.executable, "-c", DBN, syms, os.path.join(tmp, "out.dbn.zst"), *files])]
        for name, cmd in runs:
            secs, peak, code, log = run_timed(cmd)
            if code != 0:
                sys.exit(f"{day}: {name} failed:\n{log[-3000:]}")
            row[f"{name}_s"], row[f"{name}_mb"] = secs, (peak or 0) / 1e6
            info = last_json(log)
            if name == "decode":
                for k in ("messages", "packets", "duplicate_packets", "malformed_packets", "sessions"):
                    row[k] = info.get(k)
                gaps = info.get("gaps") or []
                row["gaps"] = len(gaps) if isinstance(gaps, list) else gaps
            elif name == "dbn":
                row["records"], row["dbn_gb"] = info.get("records"), info.get("bytes", 0) / 1e9
                row["unknown_orders"], row["resting_at_end"] = info.get("unknown_orders"), info.get("resting_at_end")
            print(f"  {name:<7} {secs:7.1f} s  {row[f'{name}_mb']:8,.0f} MB", flush=True)
        if args.no_check:
            return row
        (csv_path,) = glob.glob(os.path.join(tmp, "cpp", "*.csv"))
        row["cpp_csv_gb"] = os.path.getsize(csv_path) / 1e9
        # In its own process too: the check's memory must not end up in the next day's measurements
        # (a child process's peak can include memory it inherits from this one).
        secs, peak, code, log = run_timed([sys.executable, os.path.abspath(__file__), "--check-csv", csv_path,
                                           "--symbols", syms, "--show", str(args.show), "--files", *files])
        res = last_json(log)
        if not res:
            sys.exit(f"{day}: check failed:\n{log[-3000:]}")
        row.update({k: v for k, v in res.items() if k != "examples"}, check_s=secs, check_mb=(peak or 0) / 1e6)
        ok = res["different"] == res["only_cpp"] == res["only_pcapmbo"] == 0
        row["check"] = "pass" if ok else "FAIL"
        print(f"  check   {row['check']}: {res['matched']:,} of {res['messages']:,} messages match "
              f"({row['check_s']:.0f} s)", flush=True)
        for e in res["examples"]:
            print("    " + e)
    return row


def table(rows):
    L = ["| Day | Files | GB | Messages | Gaps | C++ | pcapmbo decode | pcapmbo Arrow | pcapmbo DBN | "
         "MBO records | Check |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    t = lambda r, k: f"{r[f'{k}_s']:.0f} s / {r[f'{k}_mb']:,.0f} MB"  # noqa: E731
    for r in rows:
        chk = r.get("check", "—")
        if chk != "—":
            chk = f"{chk} ({r['matched']:,} / {r['messages']:,})"
        L.append(f"| {r['date']} | {r['files']} | {r['gb']:.1f} | {r['messages']:,} | {r['gaps']} | {t(r, 'cpp')} | "
                 f"{t(r, 'decode')} | {t(r, 'arrow')} | {t(r, 'dbn')} | {r['records']:,} | {chk} |")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", help="folder of date folders (YYYYMMDD) holding the capture files")
    ap.add_argument("--cpp-parser", help="the course repo's C++ build (itch_parser); required")
    ap.add_argument("--symbols", required=True, help="comma-separated, e.g. NVDA,AAPL,TSLA")
    ap.add_argument("--days", nargs="+", help="YYYYMMDD (default: every date folder under ROOT)")
    ap.add_argument("--out", help="also write the per-day results to this CSV")
    ap.add_argument("--no-check", action="store_true", help="timings only, skip the record-by-record check")
    ap.add_argument("--tmp", help="folder for the C++ CSV and the DBN file while a day runs (default: system temp)")
    ap.add_argument("--show", type=int, default=5, help="mismatches to print per day (default 5)")
    ap.add_argument("--check-csv", help=argparse.SUPPRESS)        # internal: run one day's check
    ap.add_argument("--files", nargs="+", help=argparse.SUPPRESS)
    pre, _ = ap.parse_known_args(argv)
    if pre.check_csv:
        syms = {s.strip().upper() for s in pre.symbols.split(",") if s.strip()}
        print(json.dumps(check_day(pre.check_csv, pre.files, syms, pre.show), default=str))
        return 0
    args = ap.parse_args(argv)
    if not args.root or not args.cpp_parser:
        ap.error("ROOT and --cpp-parser are required")
    symbols = [s.strip().upper() for s in args.symbols.split(",") if s.strip()]
    days = day_folders(args.root, args.days)
    if not days:
        sys.exit(f"no date folders (YYYYMMDD) under {args.root}")
    rows = []
    for d in days:
        rows.append(run_day(args.root, d, args, symbols))
        if args.out:
            with open(args.out, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
                w.writeheader()
                w.writerows(rows)
    print("\n" + table(rows))
    return 0 if all(r.get("check", "pass") == "pass" for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
