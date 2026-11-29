#!/usr/bin/env python3
"""Decode the same real captures with pcapmbo and with the FIN 556 course
project's Python ITCH parser (parser/itch_parser.py), and compare them row
by row.

    python scripts/compare_with_course_parser.py ROOT --course-parser PATH \\
        --symbols NVDA,AAPL [--cpp-parser PATH] [--max-files N]

ROOT is a folder in the course layout: date folders (YYYYMMDD) holding
files named ...YYYYMMDDTHHMMSS.pcap.zst. Both parsers read the same files
in the same order.

Compared, for every row: capture time, exchange time, message type, symbol,
locate code and every field carried by the ITCH message itself. Then the
fields the course parser takes from its order book (side and price on
executions, cancels and deletes; side on replaces) are compared with
pcapmbo's MBO records for the same message: the resting order's side and
price on the Cancel record, and the new order's side on a replace's Add.

With --cpp-parser (the course repo's C++ build of the same parser), its
CSV is checked byte for byte against the Python parser's, and all three are
timed. Each parser runs as its own process, so wall time and peak memory are
measured the same way for all three.

Exit status 0 if every row matches.
"""

import argparse
import csv
import filecmp
import struct
import glob
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo

from pcapmbo import _pcapmbo

ET = ZoneInfo("America/New_York")
NS = 1_000_000_000
FILE_RE = re.compile(r"(\d{8})T(\d{6})\.pcap\.zst$")
COURSE_TYPES = {
    "ADD": "A", "ADD_MPID": "F", "EXECUTE": "E", "EXECUTE_PRICE": "C", "CANCEL": "X",
    "DELETE": "D", "REPLACE": "U", "TRADE": "P", "CROSS_TRADE": "Q", "BROKEN_TRADE": "B",
    "SYSTEM_EVENT": "S", "TRADING_ACTION": "H",
}
COMPARED_TYPES = set(COURSE_TYPES.values())


def capture_files(root):
    files = []
    for path in glob.glob(os.path.join(root, "**", "*.pcap.zst"), recursive=True):
        m = FILE_RE.search(os.path.basename(path))
        if m:
            files.append((m.group(1) + "T" + m.group(2), path))
    return [p for _, p in sorted(files)]


def parse_capture_utc(s):
    """2025-02-03T09:00:00.000017486Z -> ns since the epoch."""
    whole, frac = s.rstrip("Z").split(".")
    t = datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(t.timestamp()) * NS + int(frac.ljust(9, "0"))


def parse_exchange_time(date_et, time_et):
    """Course rows give the Eastern date and time; convert with tzdata."""
    hms, frac = time_et.split(".")
    h, m, s = (int(x) for x in hms.split(":"))
    y, mo, d = (int(x) for x in date_et.split("-"))
    midnight = int(datetime(y, mo, d, tzinfo=ET).timestamp()) * NS
    return midnight + (h * 3600 + m * 60 + s) * NS + int(frac.ljust(9, "0"))


def run_timed(cmd):
    """Runs `cmd`; returns (seconds, peak memory in bytes or None, exit code, output)."""
    with tempfile.TemporaryFile("w+") as log:
        t0 = time.time()
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, text=True)
        peak = None
        if hasattr(os, "wait4"):
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            # ru_maxrss is in bytes on macOS and in KiB on Linux
            peak = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
        else:
            proc.wait()
        secs = time.time() - t0
        log.seek(0)
        return secs, peak, proc.returncode, log.read()


PCAPMBO_TIMED = """
import sys
from pcapmbo import _pcapmbo
rows, stats = _pcapmbo._read_itch(sys.argv[2:], symbols=sys.argv[1].split(","))
print(len(rows), stats["messages"])
"""

PCAPMBO_MBO_TIMED = """
import sys
from pcapmbo import _pcapmbo
blob, stats = _pcapmbo._read_mbo(sys.argv[2:], symbols=sys.argv[1].split(","))
print(len(blob) // 56, stats["records"])
"""

# DBN MboMsg, little-endian (see pcapmbo's tests/test_mbo.py)
MBO = struct.Struct("<BBHIQQqIBBccQiI")
UNDEF_PRICE = 2**63 - 1


def mbo_by_message(blob):
    """pcapmbo's MBO records grouped by (sequence, ts_recv): the records of one ITCH message."""
    out = {}
    for i in range(0, len(blob), MBO.size):
        r = MBO.unpack_from(blob, i)
        action, side, price, ts_recv, seq = r[10].decode(), r[11].decode(), r[6], r[12], r[14]
        out.setdefault((seq, ts_recv), []).append((action, side, price))
    return out


def book_fields(t, recs):
    """The book-derived fields, from pcapmbo's records for one message, in the course CSV's terms."""
    itch_side = {"B": "B", "A": "S", "N": ""}
    dollars = lambda p: None if p == UNDEF_PRICE else Decimal(p) / 10**9  # noqa: E731
    if t == "U":
        add = next(r for r in recs if r[0] == "A")
        return {"book_side": itch_side[add[1]]}
    cancel = next(r for r in recs if r[0] == "C")
    out = {"book_side": itch_side[cancel[1]]}
    if t in "EXD":
        out["book_price"] = dollars(cancel[2])
    return out


def price(p):
    """pcapmbo keeps 4 implied decimals; the course CSV prints dollars."""
    return Decimal(p) / 10000


def course_view(row):
    """The comparable fields of a course CSV row."""
    t = COURSE_TYPES[row["msg_type"]]
    num = lambda k: int(row[k]) if row[k] != "" else None  # noqa: E731
    out = {"type": t, "ts_recv": parse_capture_utc(row["capture_utc"]),
           "ts_event": parse_exchange_time(row["date_et"], row["time_et"]),
           "symbol": row["ticker"] or None, "locate": int(row["locate"])}
    px = Decimal(row["price"]) if row["price"] != "" else None
    note = row["note"]
    if t in "AF":
        out.update(order_ref=num("order_ref"), side=row["side"], shares=num("shares"), price=px)
        if t == "F":
            out["mpid"] = note
    elif t == "E":
        out.update(order_ref=num("order_ref"), shares=num("shares"), match=num("match_num"),
                   book_side=row["side"], book_price=px)
    elif t == "C":
        out.update(order_ref=num("order_ref"), shares=num("shares"), match=num("match_num"), price=px,
                   printable=note == "printable=Y", book_side=row["side"])
    elif t == "X":
        out.update(order_ref=num("order_ref"), shares=num("shares"), book_side=row["side"], book_price=px)
    elif t == "D":
        out.update(order_ref=num("order_ref"), book_side=row["side"], book_price=px)
    elif t == "U":
        out.update(new_ref=num("order_ref"), shares=num("shares"), price=px,
                   old_ref=int(note.split()[-1]), book_side=row["side"])
    elif t == "P":
        out.update(side=row["side"], shares=num("shares"), price=px, match=num("match_num"))
    elif t == "Q":
        out.update(shares=num("shares"), price=px, match=num("match_num"), cross_type=note.split("=")[-1])
    elif t == "B":
        out.update(match=num("match_num"))
    elif t == "S":
        out.update(code=note.split("=")[-1])
    elif t == "H":
        state, reason = note.split(" ", 1)
        out.update(state=state.split("=")[-1], reason=reason.split("=", 1)[-1].strip())
    return out


def pcapmbo_view(row):
    seq, ts_recv, ts_event, t, locate, symbol, f = row
    out = {"type": t, "ts_recv": ts_recv, "ts_event": ts_event,
           "symbol": None if t == "S" else symbol, "locate": locate}
    p = lambda: price(f["price"])  # noqa: E731
    if t in "AF":
        out.update(order_ref=f["order_ref"], side=f["side"], shares=f["shares"], price=p())
        if t == "F":
            out["mpid"] = f["mpid"]
    elif t == "E":
        out.update(order_ref=f["order_ref"], shares=f["shares"], match=f["match"])
    elif t == "C":
        out.update(order_ref=f["order_ref"], shares=f["shares"], match=f["match"], price=p(),
                   printable=f["printable"])
    elif t == "X":
        out.update(order_ref=f["order_ref"], shares=f["shares"])
    elif t == "D":
        out.update(order_ref=f["order_ref"])
    elif t == "U":
        out.update(new_ref=f["new_ref"], shares=f["shares"], price=p(), old_ref=f["old_ref"])
    elif t == "P":
        out.update(side=f["side"], shares=f["shares"], price=p(), match=f["match"])
    elif t == "Q":
        out.update(shares=f["shares"], price=p(), match=f["match"], cross_type=f["cross_type"])
    elif t == "B":
        out.update(match=f["match"])
    elif t == "S":
        out.update(code=f["code"])
    elif t == "H":
        out.update(state=f["state"], reason=f["reason"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--course-parser", required=True, help="path to the course repo's parser/itch_parser.py")
    ap.add_argument("--symbols", required=True, help="comma-separated, e.g. NVDA,AAPL")
    ap.add_argument("--cpp-parser", help="the course repo's C++ build (itch_parser), to time it too")
    ap.add_argument("--max-files", type=int)
    ap.add_argument("--show", type=int, default=10, help="mismatches to print (default 10)")
    args = ap.parse_args()

    symbols = [s.strip().upper() for s in args.symbols.split(",") if s.strip()]
    files = capture_files(args.root)
    if args.max_files:
        files = files[:args.max_files]
    if not files:
        sys.exit(f"no ...YYYYMMDDTHHMMSS.pcap.zst files under {args.root}")
    print(f"{len(files)} file(s): {os.path.basename(files[0])} ... {os.path.basename(files[-1])}")

    # The order book stays on: its side and price are compared with pcapmbo's MBO records.
    flags = ["--tickers", ",".join(symbols), "--include-admin"]
    if args.max_files:
        flags += ["--max-files", str(args.max_files)]
    timings = {}
    with tempfile.TemporaryDirectory() as tmp:
        out_py, out_cpp = os.path.join(tmp, "py"), os.path.join(tmp, "cpp")
        print("course parser (Python) ...", flush=True)
        secs, peak, code, log = run_timed([sys.executable, args.course_parser, args.root, *flags,
                                           "--outdir", out_py])
        if code != 0:
            sys.exit("course parser failed:\n" + log[-3000:])
        timings["course parser (Python)"] = (secs, peak)
        (csv_path,) = glob.glob(os.path.join(out_py, "*.csv"))
        cpp_identical = None
        if args.cpp_parser:
            print("course parser (C++) ...", flush=True)
            secs, peak, code, log = run_timed([args.cpp_parser, args.root, *flags, "--outdir", out_cpp])
            if code != 0:
                sys.exit("C++ parser failed:\n" + log[-3000:])
            timings["course parser (C++)"] = (secs, peak)
            (cpp_csv,) = glob.glob(os.path.join(out_cpp, "*.csv"))
            cpp_identical = filecmp.cmp(csv_path, cpp_csv, shallow=False)
        # Twice: decoding everything but keeping no rows (the parsers' own cost),
        # and handing the kept rows to Python as dicts (what this script uses).
        # All timing happens before this script loads anything large: a child
        # process's peak memory can include memory it inherits from us.
        for label, syms in (("pcapmbo, decode only", "-"), ("pcapmbo, rows to Python", ",".join(symbols))):
            print(f"{label} ...", flush=True)
            secs, peak, code, log = run_timed([sys.executable, "-c", PCAPMBO_TIMED, syms, *files])
            if code != 0:
                sys.exit("pcapmbo failed:\n" + log[-3000:])
            timings[label] = (secs, peak)
        print("pcapmbo, MBO records ...", flush=True)
        secs, peak, code, log = run_timed([sys.executable, "-c", PCAPMBO_MBO_TIMED, ",".join(symbols), *files])
        if code != 0:
            sys.exit("pcapmbo failed:\n" + log[-3000:])
        timings["pcapmbo, MBO records"] = (secs, peak)

        with open(csv_path, newline="") as fh:
            course_rows = list(csv.DictReader(fh))
    rows, stats = _pcapmbo._read_itch(files, symbols=symbols)
    mbo = mbo_by_message(_pcapmbo._read_mbo(files, symbols=symbols)[0])

    wanted = set(symbols)
    course = {}
    for row in course_rows:
        v = course_view(row)
        if v["type"] == "H" and v["symbol"] not in wanted:
            continue   # the course parser writes Trading Action rows for every stock
        course[(int(row["seq"]), v["ts_recv"])] = v
    ours = {}
    for row in rows:
        if row[3] in COMPARED_TYPES:
            v = pcapmbo_view(row)
            if v["type"] in "ECXDU":
                v.update(book_fields(v["type"], mbo[(row[0] & 0xFFFFFFFF, row[1])]))
            ours[(row[0], row[1])] = v

    only_course = sorted(set(course) - set(ours))
    only_ours = sorted(set(ours) - set(course))
    mismatches = []
    by_type = {}
    for k in sorted(set(course) & set(ours)):
        a, b = course[k], ours[k]
        t = b["type"]
        n_ok, n_bad = by_type.get(t, (0, 0))
        if a == b:
            by_type[t] = (n_ok + 1, n_bad)
        else:
            by_type[t] = (n_ok, n_bad + 1)
            diff = {f: (a.get(f), b.get(f)) for f in sorted(set(a) | set(b)) if a.get(f) != b.get(f)}
            mismatches.append((k, t, diff))

    print(f"\n{stats['messages']:,} messages read (all symbols); rows kept for {', '.join(symbols)}: "
          f"course parser {len(course):,}, pcapmbo {len(ours):,}")
    base = timings["course parser (Python)"][0]
    print("\n parser                     wall time   vs Python   peak memory")
    for name, (secs, peak) in timings.items():
        mem = f"{peak / 2**30:.2f} GB" if peak and peak >= 2**30 else (f"{peak / 2**20:.0f} MB" if peak else "n/a")
        print(f" {name:<24} {secs:>9.1f} s   {base / secs:>7.1f}x   {mem:>11}")
    if cpp_identical is not None:
        print(f"\nC++ CSV identical to Python CSV: {'yes' if cpp_identical else 'NO'}")
    print(f"pcapmbo saw {len(stats['gaps'])} gap(s), {stats['duplicate_packets']} duplicate packet(s), "
          f"{stats['wrong_length']} wrong-length and {stats['unknown_type']} unknown message(s); "
          f"trading date(s) {', '.join(stats['dates'])}")
    print("\n type      match   mismatch")
    for t in sorted(by_type):
        ok, bad = by_type[t]
        print(f"   {t}   {ok:>10,}   {bad:>8,}")
    print(f"\nonly in course parser: {len(only_course):,}   only in pcapmbo: {len(only_ours):,}")
    for k, t, diff in mismatches[:args.show]:
        print(f"  seq {k[0]} {t}: " + ", ".join(f"{f} course={x!r} pcapmbo={y!r}" for f, (x, y) in diff.items()))
    for label, keys, side in (("only in course parser", only_course, course), ("only in pcapmbo", only_ours, ours)):
        for k in keys[:args.show]:
            print(f"  {label}: seq {k[0]} {side[k]['type']} {side[k].get('symbol')}")

    ok = not mismatches and not only_course and not only_ours and cpp_identical is not False
    print("\nRESULT: " + ("every row matches" if ok else "differences found"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
