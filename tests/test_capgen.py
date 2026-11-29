"""Checks for the synthetic capture generator (tests/capgen.py).

The reader below walks a pcap layer by layer with nothing but ``struct``,
so the generator is checked against the wire formats, not against itself:
every frame must parse as Ethernet (+VLAN) / IPv4 / UDP / MoldUDP64 / ITCH,
and the messages must match the generator's answer key exactly.
"""

import struct

import pytest

import capgen
from capgen import MESSAGE_LENGTHS, Capture, itch


def read_pcap(data: bytes):
    """(capture time ns, original length, frame) for each record."""
    magic = struct.unpack_from("<I", data, 0)[0]
    assert magic in (capgen.PCAP_MAGIC_NS, capgen.PCAP_MAGIC_US)
    scale = 1 if magic == capgen.PCAP_MAGIC_NS else 1000
    ver_major, ver_minor, _, _, snaplen, linktype = struct.unpack_from("<HHiIII", data, 4)
    assert (ver_major, ver_minor, linktype) == (2, 4, 1)
    off, out = 24, []
    while off < len(data):
        sec, frac, incl, orig = struct.unpack_from("<IIII", data, off)
        off += 16
        out.append((sec * 1_000_000_000 + frac * scale, orig, data[off:off + incl]))
        off += incl
    assert off == len(data)
    return out


def udp_payload(frame: bytes):
    """MoldUDP64 payload of a frame, or None for anything that isn't IPv4/UDP."""
    ethertype = struct.unpack_from(">H", frame, 12)[0]
    ip = 14
    if ethertype == 0x8100:
        ethertype, ip = struct.unpack_from(">H", frame, 16)[0], 18
    if ethertype != 0x0800:
        return None
    header = frame[ip:ip + 20]
    assert header[0] == 0x45
    assert capgen.ipv4_checksum(header) == 0, "IPv4 checksum must verify to 0"
    total_len, proto = struct.unpack_from(">H", header, 2)[0], header[9]
    assert proto == 17 and len(frame) == ip + total_len
    udp_len = struct.unpack_from(">H", frame, ip + 24)[0]   # UDP length: header bytes 4-5
    assert udp_len == total_len - 20
    return frame[ip + 28:]


def decode(data: bytes):
    """Unique messages in sequence order, gaps seen, and packet counts."""
    seen = {}
    expected_next = {}
    gaps, heartbeats, ends, noise = [], 0, 0, 0
    for t, _, frame in read_pcap(data):
        payload = udp_payload(frame)
        if payload is None:
            noise += 1
            continue
        session, seq, count = payload[:10], *struct.unpack_from(">QH", payload, 10)
        if count == capgen.MOLD_END_OF_SESSION:
            ends += 1
            continue
        if count == 0:
            heartbeats += 1
            continue
        nxt = expected_next.get(session, 1)
        if seq > nxt:
            gaps.append((session, nxt, seq - nxt))
        off = 20
        for i in range(count):
            n = struct.unpack_from(">H", payload, off)[0]
            msg = payload[off + 2:off + 2 + n]
            assert len(msg) == MESSAGE_LENGTHS[chr(msg[0])]
            seen.setdefault((session, seq + i), (t, msg))   # A/B duplicates: first copy wins
            off += 2 + n
        assert off == len(payload)
        expected_next[session] = max(nxt, seq + count)
    return seen, gaps, heartbeats, ends, noise


def answer_key(cap: Capture):
    return {(e.session, e.seq): (e.ts_recv, e.message) for e in cap.expected}


def test_length_table_covers_itch5():
    assert len(MESSAGE_LENGTHS) == 23
    assert set(MESSAGE_LENGTHS) == set("SRHYLVWKJhAFECXDUPQBINO")


def test_ipv4_checksum_matches_rfc_example():
    # The classic worked example (192.168.0.1 -> 192.168.0.199): checksum 0xB861.
    header = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
    assert capgen.ipv4_checksum(header) == 0xB861


def test_builders_put_fields_where_the_spec_says():
    m = itch.add_order(34_200_000_000_123, 7, ref=42, side="S", shares=300, price=1234500, symbol="NVDA")
    assert m[0:1] == b"A"
    assert struct.unpack_from(">HH", m, 1) == (7, 0)
    assert int.from_bytes(m[5:11], "big") == 34_200_000_000_123
    assert struct.unpack_from(">Q", m, 11)[0] == 42
    assert m[19:20] == b"S"
    assert struct.unpack_from(">I", m, 20)[0] == 300
    assert m[24:32] == b"NVDA    "
    assert struct.unpack_from(">I", m, 32)[0] == 1234500
    u = itch.order_replace(1, 7, old_ref=42, new_ref=43, shares=100, price=1234600)
    assert struct.unpack_from(">QQII", u, 11) == (42, 43, 100, 1234600)
    c = itch.order_executed_with_price(1, 7, ref=43, shares=5, match=9, price=1230000, printable=False)
    assert c[31:32] == b"N" and struct.unpack_from(">I", c, 32)[0] == 1230000


def test_every_message_type_round_trips():
    cap = capgen.every_message_type()
    seen, gaps, *_ = decode(cap.to_bytes())
    assert seen == answer_key(cap)
    assert gaps == []
    assert {e.msg_type for e in cap.expected} == set(MESSAGE_LENGTHS)


@pytest.mark.parametrize("vlan", [None, 12])
def test_awkward_cases(vlan):
    cap = capgen.awkward(Capture(vlan=vlan))
    seen, gaps, heartbeats, ends, noise = decode(cap.to_bytes())
    assert seen == answer_key(cap)            # the duplicate added nothing
    assert gaps == cap.gaps == [(b"0000000001", 4, 3)]
    assert (heartbeats, ends, noise) == (1, 1, 1)
    sessions = {s for s, _ in seen}
    assert sessions == {b"0000000001", b"0000000002"}


def test_microsecond_pcap_rounds_capture_times_down():
    cap = capgen.every_message_type(Capture(start_ns=1_738_573_200_000_000_000 + 1_234_567))
    seen, *_ = decode(cap.to_bytes(nanosecond=False))
    for key, (t, msg) in answer_key(cap).items():
        assert seen[key] == (t // 1000 * 1000, msg)


def test_random_book_is_reproducible_and_consistent():
    a = capgen.random_book(seed=3, n_events=500).to_bytes()
    assert a == capgen.random_book(seed=3, n_events=500).to_bytes()
    assert a != capgen.random_book(seed=4, n_events=500).to_bytes()

    cap = capgen.random_book(seed=3, n_events=3_000)
    seen, gaps, *_ = decode(cap.to_bytes())
    assert seen == answer_key(cap) and gaps == []
    # replay the book: every reference must hit a live order with enough shares
    live = {}
    for e in cap.expected:
        m, k = e.message, e.msg_type
        if k in "AF":
            ref, shares = struct.unpack_from(">Q", m, 11)[0], struct.unpack_from(">I", m, 20)[0]
            assert ref not in live
            live[ref] = shares
        elif k in "ECX":
            ref, shares = struct.unpack_from(">QI", m, 11)
            assert 0 < shares <= live[ref]
            live[ref] -= shares
            if live[ref] == 0:
                del live[ref]
        elif k == "D":
            del live[struct.unpack_from(">Q", m, 11)[0]]
        elif k == "U":
            old, new, shares, _ = struct.unpack_from(">QQII", m, 11)
            del live[old]
            assert new not in live
            live[new] = shares
    kinds = {e.msg_type for e in cap.expected}
    assert set("AEXDUCP") <= kinds


def test_split_files_concatenate_to_the_whole(tmp_path):
    cap = capgen.random_book(seed=5, n_events=300)
    paths = cap.write(tmp_path / "day.pcap", files=3)
    assert [p.name for p in paths] == ["day.0.pcap", "day.1.pcap", "day.2.pcap"]
    records = [r for p in paths for r in read_pcap(p.read_bytes())]
    assert [(t, f) for t, _, f in records] == cap.records


def test_snaplen_truncates_but_keeps_original_length():
    cap = capgen.every_message_type()
    records = read_pcap(cap.to_bytes(snaplen=60))
    assert all(len(f) <= 60 for _, _, f in records)
    assert [orig for _, orig, _ in records] == [len(f) for _, f in cap.records]


def test_zstd_output(tmp_path):
    zstandard = pytest.importorskip("zstandard")
    cap = capgen.random_book(seed=6, n_events=300)
    (path,) = cap.write(tmp_path / "day.pcap.zst")
    data = zstandard.ZstdDecompressor().decompress(path.read_bytes(), max_output_size=1 << 30)
    assert data == cap.to_bytes()


def test_script_writes_fixtures(tmp_path):
    assert capgen.main(["capgen.py", str(tmp_path)]) == 0
    names = {p.name for p in tmp_path.iterdir()}
    assert {"every_type.pcap", "every_type_us.pcap", "awkward.pcap", "awkward_vlan.pcap",
            "random.0.pcap", "random.1.pcap", "random.2.pcap"} <= names
