"""The capture layers (pcap, Ethernet/VLAN, IPv4, UDP, MoldUDP64) against
synthetic captures with a known answer (tests/capgen.py)."""

import pytest

import capgen
from capgen import Capture, itch
from pcapmbo import _pcapmbo

NS = capgen.NS_PER_SEC


def key(cap):
    """The answer key in the decoder's output format."""
    return [(e.session, e.seq, e.ts_recv, e.message) for e in cap.expected]


def read(paths):
    return _pcapmbo._read_messages([str(p) for p in paths])


def test_every_message_type(tmp_path):
    cap = capgen.every_message_type()
    msgs, st = read(cap.write(tmp_path / "x.pcap"))
    assert msgs == key(cap)
    assert st["gaps"] == []
    assert st["sessions"] == [(b"0000000001", 1)]
    assert st["messages"] == len(cap.expected)
    assert st["frames"] == st["packets"] == len(cap.records)


@pytest.mark.parametrize("vlan", [None, 12])
def test_awkward_cases(tmp_path, vlan):
    cap = capgen.awkward(Capture(vlan=vlan))
    msgs, st = read(cap.write(tmp_path / "x.pcap"))
    assert msgs == key(cap)                          # the A/B duplicate is dropped
    assert [(s, first, n) for s, first, n, _ in st["gaps"]] == cap.gaps
    assert st["duplicate_packets"] == 1
    assert (st["heartbeats"], st["end_of_session"], st["other_frames"]) == (1, 1, 1)
    assert st["sessions"] == [(b"0000000001", 1), (b"0000000002", 1)]


def test_gap_is_dated_by_the_packet_that_revealed_it(tmp_path):
    cap = capgen.awkward()
    _, st = read(cap.write(tmp_path / "x.pcap"))
    (_, first, n, ts), = st["gaps"]
    revealing = next(e for e in cap.expected if e.seq == first + n)
    assert ts == revealing.ts_recv


def test_microsecond_capture(tmp_path):
    cap = capgen.every_message_type(Capture(start_ns=1_738_573_200 * NS + 1_234_567))
    msgs, _ = read(cap.write(tmp_path / "x.pcap", nanosecond=False))
    assert msgs == [(s, q, t // 1000 * 1000, m) for s, q, t, m in key(cap)]


def test_zstd_and_plain_give_the_same_messages(tmp_path):
    pytest.importorskip("zstandard")
    cap = capgen.random_book(seed=7, n_events=3_000)
    plain = read(cap.write(tmp_path / "x.pcap"))
    packed = read(cap.write(tmp_path / "x.pcap.zst"))
    assert plain[0] == packed[0] == key(cap)


def test_session_carries_across_files(tmp_path):
    cap = capgen.random_book(seed=8, n_events=3_000)
    paths = cap.write(tmp_path / "day.pcap", files=4)
    msgs, st = read(paths)
    assert msgs == key(cap)
    assert st["files"] == 4 and st["gaps"] == [] and len(st["sessions"]) == 1


def test_files_in_the_wrong_order(tmp_path):
    cap = capgen.random_book(seed=9, n_events=1_000)
    a, b = cap.write(tmp_path / "day.pcap", files=2)
    msgs, st = read([b, a])
    # Starting mid-session isn't a gap: the session's first sequence number
    # shows where the capture began. Everything in `a` then counts as already seen.
    first_seq_b = msgs[0][1]
    assert first_seq_b > 1 and st["sessions"] == [(cap.session, first_seq_b)]
    assert st["gaps"] == []
    assert msgs == [k for k in key(cap) if k[1] >= first_seq_b]
    _, st_a = read([a])
    assert st["duplicate_packets"] == st_a["packets"] - st_a["heartbeats"] - st_a["end_of_session"]


def test_snaplen_cut_frames_are_counted_not_decoded(tmp_path):
    cap = capgen.every_message_type()
    msgs, st = read(cap.write(tmp_path / "x.pcap", snaplen=60))
    assert msgs == []
    assert st["truncated_frames"] == st["frames"] == len(cap.records)


def test_partial_duplicate_passes_on_only_new_messages(tmp_path):
    t = 9 * 3600 * NS
    cap = Capture()
    a, b, c = (itch.add_order(t + i, 1, ref=i, side="B", shares=100, price=1_000_000) for i in (1, 2, 3))
    cap.packet([a, b])
    # a retransmission covering seq 2..3: only seq 3 is new
    cap.records.append((cap.clock_ns + 500, capgen.udp_frame(capgen.mold_packet(cap.session, 2, [b, c]))))
    msgs, st = read(cap.write(tmp_path / "x.pcap"))
    assert [(q, m) for _, q, _, m in msgs] == [(1, a), (2, b), (3, c)]
    assert st["partial_duplicates"] == 1


@pytest.mark.parametrize("content, error", [
    (b"", "shorter than a pcap header"),
    (b"\x0a\x0d\x0d\x0a" + bytes(28), "pcapng"),
    (b"hello world, not a capture at all", "unknown magic"),
])
def test_bad_files_raise_value_error(tmp_path, content, error):
    p = tmp_path / "bad.pcap"
    p.write_bytes(content)
    with pytest.raises(ValueError, match=error):
        read([p])


def test_cut_off_file_raises(tmp_path):
    cap = capgen.every_message_type()
    p = tmp_path / "x.pcap"
    p.write_bytes(cap.to_bytes()[:-5])
    with pytest.raises(ValueError, match="ends inside a record"):
        read([p])


def test_missing_file_raises_os_error(tmp_path):
    with pytest.raises(OSError):
        read([tmp_path / "nope.pcap"])
