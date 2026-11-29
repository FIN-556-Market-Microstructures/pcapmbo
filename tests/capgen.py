"""Synthetic Nasdaq TotalView-ITCH 5.0 packet captures for tests.

Builds pcap files the way a capture box records the live feed:

    pcap record -> Ethernet (+ optional VLAN tag) -> IPv4 -> UDP
                -> MoldUDP64 packet -> length-prefixed ITCH 5.0 messages

Nothing here comes from real market data. Every byte is made up, so the
files are safe to generate in CI and to share.

Typical use in a test:

    from capgen import Capture, itch

    cap = Capture()
    cap.packet([itch.system_event(t, "O"), itch.stock_directory(t, 1, "NVDA")])
    cap.packet([itch.add_order(t + 5, 1, ref=1001, side="B", shares=100, price=1234500)])
    cap.write(tmp_path / "day.pcap")
    cap.expected   # every message written, with its sequence number and capture time

Run as a script to write a standard set of fixture files:

    python tests/capgen.py OUT_DIR
"""

import random
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

# ---------------------------------------------------------------------------
# ITCH 5.0
# ---------------------------------------------------------------------------

#: Byte length of every ITCH 5.0 message type (Nasdaq TotalView-ITCH 5.0
#: specification). A decoder must use this table to skip types it doesn't
#: handle.
MESSAGE_LENGTHS: Dict[str, int] = {
    "S": 12, "R": 39, "H": 25, "Y": 20, "L": 26, "V": 35, "W": 12,
    "K": 28, "J": 35, "h": 21, "A": 36, "F": 40, "E": 31, "C": 36,
    "X": 23, "D": 19, "U": 35, "P": 44, "Q": 40, "B": 19, "I": 50,
    "N": 20, "O": 48,
}

NS_PER_SEC = 1_000_000_000


def _ts48(ns_since_midnight: int) -> bytes:
    """ITCH timestamp: nanoseconds since midnight, 6 bytes big-endian."""
    if not 0 <= ns_since_midnight < 86_400 * NS_PER_SEC:
        raise ValueError(f"timestamp out of range: {ns_since_midnight}")
    return ns_since_midnight.to_bytes(6, "big")


def _stock(symbol: str) -> bytes:
    if len(symbol) > 8:
        raise ValueError(f"symbol longer than 8 characters: {symbol!r}")
    return symbol.ljust(8).encode("ascii")


def _char(c: str) -> bytes:
    b = c.encode("ascii")
    if len(b) != 1:
        raise ValueError(f"expected one ASCII character, got {c!r}")
    return b


def _header(msg_type: str, ts: int, locate: int, tracking: int = 0) -> bytes:
    return _char(msg_type) + struct.pack(">HH", locate, tracking) + _ts48(ts)


def _done(msg: bytes) -> bytes:
    expected = MESSAGE_LENGTHS[chr(msg[0])]
    if len(msg) != expected:
        raise AssertionError(f"{chr(msg[0])}: built {len(msg)} bytes, spec says {expected}")
    return msg


class itch:
    """Builders for ITCH 5.0 messages. Prices are integers with 4 implied
    decimals (1234500 = $123.45), as on the wire. ``ts`` is nanoseconds
    since midnight, exchange time."""

    # -- system and reference data ------------------------------------------

    @staticmethod
    def system_event(ts: int, code: str) -> bytes:
        """S. Codes: O start of messages, S start of system hours, Q start of
        market hours, M end of market hours, E end of system hours,
        C end of messages."""
        return _done(_header("S", ts, 0) + _char(code))

    @staticmethod
    def stock_directory(ts: int, locate: int, symbol: str, round_lot: int = 100) -> bytes:
        """R. Maps a stock locate code to a symbol for the day."""
        body = (
            _stock(symbol)
            + b"Q"                      # market category: Nasdaq Global Select
            + b"N"                      # financial status: normal
            + struct.pack(">I", round_lot)
            + b"N"                      # round lots only
            + b"C"                      # issue classification: common stock
            + b"Z "                     # issue sub-type (2 bytes)
            + b"P"                      # authenticity: production
            + b"N"                      # short sale threshold
            + b"N"                      # IPO flag
            + b"1"                      # LULD tier
            + b"N"                      # ETP flag
            + struct.pack(">I", 0)      # ETP leverage factor
            + b"N"                      # inverse indicator
        )
        return _done(_header("R", ts, locate) + body)

    @staticmethod
    def trading_action(ts: int, locate: int, symbol: str, state: str = "T") -> bytes:
        """H. States: H halted, P paused, Q quotation only, T trading."""
        return _done(_header("H", ts, locate) + _stock(symbol) + _char(state) + b" " + b"    ")

    # -- order book ------------------------------------------------------------

    @staticmethod
    def add_order(ts: int, locate: int, ref: int, side: str, shares: int, price: int,
                  symbol: str = "", mpid: Optional[str] = None) -> bytes:
        """A (or F when ``mpid`` is given)."""
        t = "F" if mpid is not None else "A"
        body = (struct.pack(">Q", ref) + _char(side) + struct.pack(">I", shares)
                + _stock(symbol) + struct.pack(">I", price))
        if mpid is not None:
            body += mpid.ljust(4).encode("ascii")[:4]
        return _done(_header(t, ts, locate) + body)

    @staticmethod
    def order_executed(ts: int, locate: int, ref: int, shares: int, match: int) -> bytes:
        """E. Executed at the order's own price."""
        return _done(_header("E", ts, locate) + struct.pack(">QIQ", ref, shares, match))

    @staticmethod
    def order_executed_with_price(ts: int, locate: int, ref: int, shares: int, match: int,
                                  price: int, printable: bool = True) -> bytes:
        """C. Executed at a price different from the order's."""
        return _done(_header("C", ts, locate) + struct.pack(">QIQ", ref, shares, match)
                     + (b"Y" if printable else b"N") + struct.pack(">I", price))

    @staticmethod
    def order_cancel(ts: int, locate: int, ref: int, shares: int) -> bytes:
        """X. Partial cancel: ``shares`` removed."""
        return _done(_header("X", ts, locate) + struct.pack(">QI", ref, shares))

    @staticmethod
    def order_delete(ts: int, locate: int, ref: int) -> bytes:
        """D. The whole order removed."""
        return _done(_header("D", ts, locate) + struct.pack(">Q", ref))

    @staticmethod
    def order_replace(ts: int, locate: int, old_ref: int, new_ref: int, shares: int,
                      price: int) -> bytes:
        """U. Cancel ``old_ref`` and add ``new_ref`` on the same side."""
        return _done(_header("U", ts, locate) + struct.pack(">QQII", old_ref, new_ref, shares, price))

    # -- trades ------------------------------------------------------------------

    @staticmethod
    def trade(ts: int, locate: int, side: str, shares: int, price: int, match: int,
              symbol: str = "") -> bytes:
        """P. Execution against a non-displayed order (order ref is 0)."""
        return _done(_header("P", ts, locate) + struct.pack(">Q", 0) + _char(side)
                     + struct.pack(">I", shares) + _stock(symbol) + struct.pack(">IQ", price, match))

    @staticmethod
    def cross_trade(ts: int, locate: int, shares: int, price: int, match: int,
                    cross_type: str = "O", symbol: str = "") -> bytes:
        """Q. Opening (O), closing (C), halt/IPO (H) or extended (I) cross."""
        return _done(_header("Q", ts, locate) + struct.pack(">Q", shares) + _stock(symbol)
                     + struct.pack(">IQ", price, match) + _char(cross_type))

    @staticmethod
    def broken_trade(ts: int, locate: int, match: int) -> bytes:
        """B."""
        return _done(_header("B", ts, locate) + struct.pack(">Q", match))

    # -- anything else ---------------------------------------------------------

    @staticmethod
    def filler(msg_type: str, ts: int, locate: int = 0) -> bytes:
        """A message of any type with the right length and zeroed fields, for
        types the decoder should skip (NOII, LULD, MWCB, ...)."""
        n = MESSAGE_LENGTHS[msg_type]
        return _done(_header(msg_type, ts, locate) + bytes(n - 11))


# ---------------------------------------------------------------------------
# MoldUDP64, UDP / IPv4 / Ethernet, pcap
# ---------------------------------------------------------------------------

MOLD_END_OF_SESSION = 0xFFFF


def mold_packet(session: bytes, seq: int, messages: Sequence[bytes], count: Optional[int] = None) -> bytes:
    """MoldUDP64 downstream packet: session (10), first sequence number (8),
    message count (2), then each message as a 2-byte length and its bytes.
    ``count`` overrides the count field (0 = heartbeat, 0xFFFF = end of session)."""
    if len(session) != 10:
        raise ValueError("MoldUDP64 session must be exactly 10 bytes")
    n = len(messages) if count is None else count
    out = bytearray(session + struct.pack(">QH", seq, n))
    for m in messages:
        out += struct.pack(">H", len(m)) + m
    return bytes(out)


def ipv4_checksum(header: bytes) -> int:
    """Internet checksum (RFC 1071) over an IPv4 header whose checksum field is 0."""
    if len(header) % 2:
        header += b"\0"
    s = sum(struct.unpack(f">{len(header) // 2}H", header))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp_frame(payload: bytes, *, src_ip: str = "10.0.0.1", dst_ip: str = "233.54.12.111",
              src_port: int = 50000, dst_port: int = 26477, vlan: Optional[int] = None,
              ip_id: int = 0) -> bytes:
    """Ethernet II (+ optional 802.1Q tag) / IPv4 / UDP frame carrying ``payload``.
    The destination MAC is the multicast MAC for ``dst_ip`` when it is a
    multicast address. UDP checksum is 0 (optional on IPv4)."""
    dst = bytes(int(x) for x in dst_ip.split("."))
    src = bytes(int(x) for x in src_ip.split("."))
    udp = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    ip = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ip_id & 0xFFFF,
                               0x4000, 64, 17, 0, src, dst))
    ip[10:12] = struct.pack(">H", ipv4_checksum(bytes(ip)))
    if 224 <= dst[0] <= 239:
        dst_mac = bytes([0x01, 0x00, 0x5E, dst[1] & 0x7F, dst[2], dst[3]])
    else:
        dst_mac = bytes.fromhex("020000000002")
    eth = dst_mac + bytes.fromhex("020000000001")
    if vlan is not None:
        eth += struct.pack(">HH", 0x8100, vlan & 0x0FFF)
    eth += struct.pack(">H", 0x0800)
    return eth + bytes(ip) + udp


def arp_frame() -> bytes:
    """A non-IP frame (ARP request) that a decoder must skip."""
    return (bytes.fromhex("ffffffffffff") + bytes.fromhex("020000000001") + struct.pack(">H", 0x0806)
            + bytes.fromhex("0001080006040001") + bytes.fromhex("020000000001")
            + bytes([10, 0, 0, 1]) + bytes(6) + bytes([10, 0, 0, 2]))


PCAP_MAGIC_NS = 0xA1B23C4D
PCAP_MAGIC_US = 0xA1B2C3D4


def pcap_bytes(records: Sequence[Tuple[int, bytes]], *, nanosecond: bool = True,
               snaplen: int = 65535) -> bytes:
    """Little-endian pcap with Ethernet link type. ``records`` are
    (capture time in ns since the epoch, frame bytes). Frames longer than
    ``snaplen`` are truncated, as a capture would."""
    out = bytearray(struct.pack("<IHHiIII", PCAP_MAGIC_NS if nanosecond else PCAP_MAGIC_US,
                                2, 4, 0, 0, snaplen, 1))
    for t, frame in records:
        sec, frac = divmod(t, NS_PER_SEC)
        if not nanosecond:
            frac //= 1000
        incl = frame[:snaplen]
        out += struct.pack("<IIII", sec, frac, len(incl), len(frame)) + incl
    return bytes(out)


# ---------------------------------------------------------------------------
# A capture: packets in order, plus the answer key
# ---------------------------------------------------------------------------

@dataclass
class Expected:
    """One ITCH message as a correct decoder should see it."""
    seq: int            #: MoldUDP64 sequence number of the message
    ts_recv: int        #: capture time of its packet, ns since the epoch
    session: bytes      #: MoldUDP64 session
    message: bytes      #: the raw ITCH message

    @property
    def msg_type(self) -> str:
        return chr(self.message[0])


@dataclass
class Capture:
    """Builds a capture packet by packet and records what a decoder should
    produce from it.

    ``expected`` lists every ITCH message once, in sequence order, even when
    a packet was duplicated (A/B lines). Gaps are recorded in ``gaps`` as
    (session, first missing sequence number, count)."""

    session: bytes = b"0000000001"
    #: capture time of the first packet, ns since the epoch (2025-02-03 09:00 UTC)
    start_ns: int = 1_738_573_200 * NS_PER_SEC
    vlan: Optional[int] = None
    next_seq: int = 1
    clock_ns: int = 0
    records: List[Tuple[int, bytes]] = field(default_factory=list)
    expected: List[Expected] = field(default_factory=list)
    gaps: List[Tuple[bytes, int, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.clock_ns = self.start_ns
        self._last_frame: Optional[Tuple[int, bytes]] = None

    def _advance(self, dt_ns: Optional[int]) -> int:
        self.clock_ns += 1_000 if dt_ns is None else dt_ns
        return self.clock_ns

    def _emit(self, payload: bytes, dt_ns: Optional[int]) -> int:
        t = self._advance(dt_ns)
        frame = udp_frame(payload, vlan=self.vlan, ip_id=len(self.records))
        self.records.append((t, frame))
        self._last_frame = (t, frame)
        return t

    def packet(self, messages: Sequence[bytes], dt_ns: Optional[int] = None) -> int:
        """One MoldUDP64 packet holding ``messages``. Returns its capture time."""
        payload = mold_packet(self.session, self.next_seq, messages)
        t = self._emit(payload, dt_ns)
        for i, m in enumerate(messages):
            self.expected.append(Expected(self.next_seq + i, t, self.session, m))
        self.next_seq += len(messages)
        return t

    def heartbeat(self, dt_ns: Optional[int] = None) -> int:
        """A packet with no messages; carries the next expected sequence number."""
        return self._emit(mold_packet(self.session, self.next_seq, []), dt_ns)

    def end_of_session(self, dt_ns: Optional[int] = None) -> int:
        return self._emit(mold_packet(self.session, self.next_seq, [], count=MOLD_END_OF_SESSION), dt_ns)

    def gap(self, n: int) -> None:
        """Lose the next ``n`` messages: their sequence numbers are skipped."""
        self.gaps.append((self.session, self.next_seq, n))
        self.next_seq += n

    def duplicate_last(self, dt_ns: int = 200) -> int:
        """Record the previous frame again, as the B line of an A/B pair would.
        A decoder must not emit its messages twice."""
        if self._last_frame is None:
            raise RuntimeError("no packet to duplicate")
        t = self._advance(dt_ns)
        self.records.append((t, self._last_frame[1]))
        return t

    def noise(self, dt_ns: Optional[int] = None) -> int:
        """A non-market frame (ARP) the decoder must skip."""
        t = self._advance(dt_ns)
        self.records.append((t, arp_frame()))
        return t

    def new_session(self, session: bytes) -> None:
        """Switch to a new MoldUDP64 session; sequence numbers restart at 1."""
        self.session = session
        self.next_seq = 1

    # -- output --------------------------------------------------------------

    def to_bytes(self, nanosecond: bool = True, snaplen: int = 65535) -> bytes:
        return pcap_bytes(self.records, nanosecond=nanosecond, snaplen=snaplen)

    def write(self, path: Union[str, Path], nanosecond: bool = True, snaplen: int = 65535,
              files: int = 1) -> List[Path]:
        """Write the capture. A path ending in ``.zst`` is zstd-compressed.
        With ``files`` > 1 the packets are split into that many consecutive
        files (``name.0.pcap``, ``name.1.pcap``, ...), as capture boxes rotate
        files; the MoldUDP64 session carries on across them."""
        path = Path(path)
        chunks: List[Sequence[Tuple[int, bytes]]]
        if files == 1:
            chunks = [self.records]
            paths = [path]
        else:
            size = -(-len(self.records) // files)
            chunks = [self.records[i * size:(i + 1) * size] for i in range(files)]
            stem, suffix = _split_name(path.name)
            paths = [path.with_name(f"{stem}.{i}{suffix}") for i in range(files)]
        for p, chunk in zip(paths, chunks):
            data = pcap_bytes(chunk, nanosecond=nanosecond, snaplen=snaplen)
            if p.name.endswith(".zst"):
                import zstandard  # optional: only needed for .zst output
                data = zstandard.ZstdCompressor(level=3).compress(data)
            p.write_bytes(data)
        return paths


def _split_name(name: str) -> Tuple[str, str]:
    for suffix in (".pcap.zst", ".pcap"):
        if name.endswith(suffix):
            return name[: -len(suffix)], suffix
    return name, ""


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def every_message_type(cap: Optional[Capture] = None) -> Capture:
    """One message of every ITCH 5.0 type, each order-book message valid
    against the ones before it."""
    cap = cap or Capture()
    t = 9 * 3600 * NS_PER_SEC
    cap.packet([itch.system_event(t, "O"), itch.stock_directory(t, 1, "AAPL"),
                itch.stock_directory(t, 2, "MSFT"), itch.trading_action(t, 1, "AAPL")])
    cap.packet([itch.add_order(t + 1, 1, ref=1001, side="B", shares=500, price=1234500),
                itch.add_order(t + 2, 2, ref=1002, side="S", shares=300, price=4000000, mpid="ABCD")])
    cap.packet([itch.order_executed(t + 3, 1, ref=1001, shares=200, match=77)])
    cap.packet([itch.order_cancel(t + 4, 1, ref=1001, shares=100),
                itch.order_replace(t + 5, 1, old_ref=1001, new_ref=1003, shares=150, price=1234600)])
    cap.packet([itch.order_executed_with_price(t + 6, 1, ref=1003, shares=50, match=78, price=1230000),
                itch.order_executed_with_price(t + 7, 1, ref=1003, shares=10, match=79, price=1230000,
                                               printable=False),
                itch.order_delete(t + 8, 1, ref=1003)])
    cap.packet([itch.trade(t + 9, 2, side="B", shares=75, price=4001234, match=80),
                itch.cross_trade(t + 10, 1, shares=1000, price=1235000, match=81),
                itch.broken_trade(t + 11, 1, match=81)])
    cap.packet([itch.filler(k, t + 12) for k in "YLVWKJhINO"])
    return cap


def awkward(cap: Optional[Capture] = None) -> Capture:
    """The cases a pcap decoder gets wrong: a heartbeat, non-market noise, an
    A/B duplicate, a sequence gap, a new session and the end of session."""
    cap = cap or Capture()
    t = 9 * 3600 * NS_PER_SEC
    cap.packet([itch.system_event(t, "O"), itch.stock_directory(t, 1, "NVDA")])
    cap.heartbeat()
    cap.noise()
    cap.packet([itch.add_order(t + 1, 1, ref=1, side="B", shares=100, price=1180000)])
    cap.duplicate_last()
    cap.gap(3)
    cap.packet([itch.add_order(t + 2, 1, ref=5, side="S", shares=200, price=1181000)])
    cap.end_of_session()
    cap.new_session(b"0000000002")
    cap.packet([itch.system_event(t + 3, "O"), itch.stock_directory(t + 3, 1, "NVDA")])
    return cap


def random_book(seed: int = 0, n_events: int = 2_000, symbols: Sequence[str] = ("NVDA", "AAPL"),
                max_batch: int = 6, cap: Optional[Capture] = None) -> Capture:
    """A random but internally consistent session: every execute, cancel,
    replace and delete refers to a live order with enough shares, prices stay
    on a $0.01 grid around a mid, and messages are batched into packets of
    1 to ``max_batch``. Same seed, same capture."""
    rng = random.Random(seed)
    cap = cap or Capture()
    t = 9 * 3600 * NS_PER_SEC + 30 * 60 * NS_PER_SEC
    header = [itch.system_event(t, "O")]
    header += [itch.stock_directory(t, i + 1, s) for i, s in enumerate(symbols)]
    cap.packet(header)
    live: Dict[int, Tuple[int, str, int, int]] = {}   # ref -> (locate, side, shares, price)
    # live refs per locate, with each ref's position, so picking and removing
    # an order takes constant time however large the book gets
    by_loc: Dict[int, List[int]] = {i + 1: [] for i in range(len(symbols))}
    pos: Dict[int, int] = {}

    def track(ref: int, loc: int) -> None:
        pos[ref] = len(by_loc[loc])
        by_loc[loc].append(ref)

    def untrack(ref: int, loc: int) -> None:
        lst, i = by_loc[loc], pos.pop(ref)
        last = lst.pop()
        if last != ref:
            lst[i], pos[last] = last, i

    next_ref, match = 1, 1
    mids = {i + 1: 1_000_000 + 100_000 * i for i in range(len(symbols))}
    batch: List[bytes] = []
    for _ in range(n_events):
        t += rng.randint(1, 50_000)
        loc = rng.randint(1, len(symbols))
        mine = by_loc[loc]
        roll = rng.random()
        if not mine or roll < 0.40:
            side = rng.choice("BS")
            tick = rng.randint(1, 10) * 100
            price = mids[loc] - tick if side == "B" else mids[loc] + tick
            shares = rng.choice((100, 200, 300, 500, 1000))
            msg = itch.add_order(t, loc, ref=next_ref, side=side, shares=shares, price=price,
                                 mpid="ABCD" if rng.random() < 0.05 else None)
            live[next_ref] = (loc, side, shares, price)
            track(next_ref, loc)
            next_ref += 1
        else:
            ref = rng.choice(mine)
            o_loc, side, shares, price = live[ref]
            if roll < 0.55:
                n = rng.randint(1, shares)
                msg = itch.order_executed(t, loc, ref=ref, shares=n, match=match)
                match += 1
                shares -= n
            elif roll < 0.62:
                n = rng.randint(1, shares)
                msg = itch.order_executed_with_price(t, loc, ref=ref, shares=n, match=match,
                                                     price=price, printable=rng.random() < 0.9)
                match += 1
                shares -= n
            elif roll < 0.75:
                n = rng.randint(1, shares)
                msg = itch.order_cancel(t, loc, ref=ref, shares=n)
                shares -= n
            elif roll < 0.88:
                new_shares = rng.choice((100, 200, 300))
                new_price = price + rng.choice((-100, 100))
                msg = itch.order_replace(t, loc, old_ref=ref, new_ref=next_ref, shares=new_shares,
                                         price=new_price)
                del live[ref]
                untrack(ref, loc)
                live[next_ref] = (o_loc, side, new_shares, new_price)
                track(next_ref, loc)
                next_ref += 1
                shares = -1
            else:
                msg = itch.order_delete(t, loc, ref=ref)
                shares = 0
            if shares == 0:
                del live[ref]
                untrack(ref, loc)
            elif shares > 0:
                live[ref] = (o_loc, side, shares, price)
        if rng.random() < 0.02:
            batch.append(itch.trade(t, loc, side="B", shares=100, price=mids[loc], match=match))
            match += 1
        batch.append(msg)
        if len(batch) >= rng.randint(1, max_batch):
            cap.packet(batch, dt_ns=rng.randint(500, 20_000))
            batch = []
    if batch:
        cap.packet(batch)
    cap.packet([itch.system_event(t + 1, "C")])
    cap.end_of_session()
    return cap


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2:
        print(__doc__.split("Run as a script")[0].strip())
        print("\nusage: python tests/capgen.py OUT_DIR")
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    written = []
    written += every_message_type().write(out / "every_type.pcap")
    written += every_message_type().write(out / "every_type_us.pcap", nanosecond=False)
    written += awkward().write(out / "awkward.pcap")
    written += awkward(Capture(vlan=12)).write(out / "awkward_vlan.pcap")
    written += random_book(seed=1).write(out / "random.pcap", files=3)
    try:
        written += random_book(seed=1).write(out / "random.pcap.zst")
    except ImportError:
        print("zstandard not installed: skipped random.pcap.zst")
    for p in written:
        print(f"{p}  {p.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
