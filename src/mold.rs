//! MoldUDP64: packets, sequence tracking, and the message stream across a
//! set of capture files.
//!
//! A MoldUDP64 downstream packet is a 20-byte header (10-byte session,
//! 8-byte sequence number of the first message, 2-byte message count)
//! followed by `count` messages, each a 2-byte big-endian length and its
//! bytes. A count of 0 is a heartbeat and 0xFFFF marks the end of the
//! session; both carry the next expected sequence number.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::net::{self, Frame};
use crate::pcap::{self, PcapReader};

pub const HEADER_LEN: usize = 20;
pub const END_OF_SESSION: u16 = 0xFFFF;

pub type Session = [u8; 10];

/// The header of a MoldUDP64 packet, and its message bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub session: Session,
    pub seq: u64,
    pub count: u16,
    pub body: &'a [u8],
}

impl<'a> Packet<'a> {
    /// `None` if the payload is shorter than a MoldUDP64 header.
    pub fn parse(payload: &'a [u8]) -> Option<Self> {
        if payload.len() < HEADER_LEN {
            return None;
        }
        Some(Packet {
            session: payload[0..10].try_into().unwrap(),
            seq: u64::from_be_bytes(payload[10..18].try_into().unwrap()),
            count: u16::from_be_bytes(payload[18..20].try_into().unwrap()),
            body: &payload[HEADER_LEN..],
        })
    }

    pub fn is_heartbeat(&self) -> bool {
        self.count == 0
    }

    pub fn is_end_of_session(&self) -> bool {
        self.count == END_OF_SESSION
    }

    /// The messages in the packet. Stops early, without panicking, if the
    /// body ends before `count` messages; compare the number yielded with
    /// `count` to detect that.
    pub fn messages(&self) -> Messages<'a> {
        Messages {
            body: self.body,
            left: if self.is_end_of_session() {
                0
            } else {
                self.count
            },
        }
    }
}

pub struct Messages<'a> {
    body: &'a [u8],
    left: u16,
}

impl<'a> Iterator for Messages<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.left == 0 || self.body.len() < 2 {
            return None;
        }
        let n = usize::from(u16::from_be_bytes([self.body[0], self.body[1]]));
        let msg = self.body.get(2..2 + n)?;
        self.body = &self.body[2 + n..];
        self.left -= 1;
        Some(msg)
    }
}

/// One message as the decoder hands it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// Capture time of the packet it came in, ns since the UNIX epoch.
    pub ts_recv: u64,
    pub session: Session,
    pub seq: u64,
    pub data: &'a [u8],
}

/// Sequence numbers that never arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub session: Session,
    pub first_missing: u64,
    pub count: u64,
    /// Capture time of the packet that revealed the gap.
    pub ts_recv: u64,
}

/// A MoldUDP64 session seen in the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInfo {
    pub session: Session,
    /// Sequence number of the first packet seen. 1 means the capture has the
    /// session from its start.
    pub first_seq: u64,
}

/// What happened while reading, besides the messages themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u64,
    pub frames: u64,
    /// Frames that weren't IPv4/UDP.
    pub other_frames: u64,
    pub fragments: u64,
    /// Frames cut short (snaplen) or with inconsistent lengths.
    pub truncated_frames: u64,
    /// UDP payloads too short to be MoldUDP64.
    pub not_mold: u64,
    pub packets: u64,
    pub heartbeats: u64,
    pub end_of_session: u64,
    /// Packets whose messages had all been seen already (A/B duplicates,
    /// retransmissions).
    pub duplicate_packets: u64,
    /// Packets whose first messages had been seen already; only the new ones
    /// were passed on.
    pub partial_duplicates: u64,
    /// Packets whose body ended before their message count.
    pub malformed_packets: u64,
    pub messages: u64,
    pub gaps: Vec<Gap>,
    pub sessions: Vec<SessionInfo>,
}

/// Follows MoldUDP64 sequence numbers: drops what was already seen, reports
/// what was skipped.
///
/// Packets that arrive after a later one has been seen are dropped as
/// duplicates even if they would fill a gap; filling gaps from a second line
/// (A/B arbitration) is not supported yet.
#[derive(Debug, Default)]
pub struct Tracker {
    current: Option<Session>,
    next_seq: u64,
    pub stats: Stats,
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Handles one UDP payload, calling `emit` for each new message.
    pub fn handle_payload(
        &mut self,
        ts_recv: u64,
        payload: &[u8],
        emit: &mut impl FnMut(Message<'_>),
    ) {
        let Some(pkt) = Packet::parse(payload) else {
            self.stats.not_mold += 1;
            return;
        };
        self.stats.packets += 1;
        if self.current != Some(pkt.session) {
            self.current = Some(pkt.session);
            self.next_seq = pkt.seq;
            self.stats.sessions.push(SessionInfo {
                session: pkt.session,
                first_seq: pkt.seq,
            });
        }
        let n = if pkt.is_heartbeat() || pkt.is_end_of_session() {
            0
        } else {
            u64::from(pkt.count)
        };
        if pkt.is_heartbeat() {
            self.stats.heartbeats += 1;
        } else if pkt.is_end_of_session() {
            self.stats.end_of_session += 1;
        }
        if pkt.seq > self.next_seq {
            self.stats.gaps.push(Gap {
                session: pkt.session,
                first_missing: self.next_seq,
                count: pkt.seq - self.next_seq,
                ts_recv,
            });
            self.next_seq = pkt.seq;
        }
        if n == 0 {
            return;
        }
        let end = pkt.seq + n;
        if end <= self.next_seq {
            self.stats.duplicate_packets += 1;
            return;
        }
        let skip = self.next_seq - pkt.seq;
        if skip > 0 {
            self.stats.partial_duplicates += 1;
        }
        let mut got = 0u64;
        for (i, data) in pkt.messages().enumerate() {
            got += 1;
            let seq = pkt.seq + i as u64;
            if seq >= self.next_seq {
                self.stats.messages += 1;
                emit(Message {
                    ts_recv,
                    session: pkt.session,
                    seq,
                    data,
                });
            }
        }
        if got < n {
            self.stats.malformed_packets += 1;
            let first_lost = (pkt.seq + got).max(self.next_seq);
            self.stats.gaps.push(Gap {
                session: pkt.session,
                first_missing: first_lost,
                count: end - first_lost,
                ts_recv,
            });
        }
        self.next_seq = end;
    }

    /// Handles one frame from a capture.
    pub fn handle_frame(&mut self, ts_recv: u64, frame: &[u8], emit: &mut impl FnMut(Message<'_>)) {
        self.stats.frames += 1;
        match net::parse_frame(frame) {
            Frame::Udp(udp) => self.handle_payload(ts_recv, udp.payload, emit),
            Frame::Other => self.stats.other_frames += 1,
            Frame::Fragment => self.stats.fragments += 1,
            Frame::Truncated => self.stats.truncated_frames += 1,
        }
    }
}

/// Reads capture files in order as one stream, so a MoldUDP64 session
/// carries on across file boundaries, and calls `emit` for every new
/// message.
pub fn read_messages<P: AsRef<Path>>(
    paths: &[P],
    mut emit: impl FnMut(Message<'_>),
) -> pcap::Result<Stats> {
    let mut stream = FileStream::new(paths);
    while stream.step(&mut emit)? {}
    Ok(stream.tracker.stats)
}

/// The same as [`read_messages`], but resumable: each [`step`](Self::step)
/// handles one pcap record, so a caller can stop after any number of
/// messages and carry on later.
pub struct FileStream {
    paths: Vec<PathBuf>,
    next_file: usize,
    reader: Option<PcapReader<Box<dyn Read>>>,
    buf: Vec<u8>,
    pub tracker: Tracker,
}

impl FileStream {
    pub fn new<P: AsRef<Path>>(paths: &[P]) -> Self {
        FileStream {
            paths: paths.iter().map(|p| p.as_ref().to_path_buf()).collect(),
            next_file: 0,
            reader: None,
            buf: Vec::with_capacity(2048),
            tracker: Tracker::new(),
        }
    }

    /// Handles the next pcap record, opening the next file when one ends.
    /// Returns `false` once every file has been read.
    pub fn step(&mut self, emit: &mut impl FnMut(Message<'_>)) -> pcap::Result<bool> {
        loop {
            if self.reader.is_none() {
                let Some(path) = self.paths.get(self.next_file) else {
                    return Ok(false);
                };
                self.reader = Some(PcapReader::open(path)?);
                self.next_file += 1;
                self.tracker.stats.files += 1;
            }
            let reader = self.reader.as_mut().unwrap();
            match reader.next_record(&mut self.buf)? {
                Some(rec) => {
                    self.tracker.handle_frame(rec.ts_ns, &self.buf, emit);
                    return Ok(true);
                }
                None => self.reader = None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S1: &Session = b"0000000001";
    const S2: &Session = b"0000000002";

    fn packet(session: &Session, seq: u64, msgs: &[&[u8]], count: Option<u16>) -> Vec<u8> {
        let mut p = session.to_vec();
        p.extend(seq.to_be_bytes());
        p.extend(count.unwrap_or(msgs.len() as u16).to_be_bytes());
        for m in msgs {
            p.extend((m.len() as u16).to_be_bytes());
            p.extend(*m);
        }
        p
    }

    fn run(packets: &[Vec<u8>]) -> (Vec<(Session, u64, Vec<u8>)>, Stats) {
        let mut t = Tracker::new();
        let mut out = Vec::new();
        for (i, p) in packets.iter().enumerate() {
            t.handle_payload(i as u64, p, &mut |m| {
                out.push((m.session, m.seq, m.data.to_vec()))
            });
        }
        (out, t.stats)
    }

    fn seqs(out: &[(Session, u64, Vec<u8>)]) -> Vec<u64> {
        out.iter().map(|m| m.1).collect()
    }

    #[test]
    fn in_order_stream() {
        let (out, st) = run(&[
            packet(S1, 1, &[b"a", b"b"], None),
            packet(S1, 3, &[b"c"], None),
        ]);
        assert_eq!(seqs(&out), [1, 2, 3]);
        assert_eq!(out[2].2, b"c");
        assert!(st.gaps.is_empty());
        assert_eq!(
            st.sessions,
            [SessionInfo {
                session: *S1,
                first_seq: 1
            }]
        );
    }

    #[test]
    fn duplicates_and_partial_overlaps() {
        let (out, st) = run(&[
            packet(S1, 1, &[b"a", b"b"], None),
            packet(S1, 1, &[b"a", b"b"], None), // B-line copy
            packet(S1, 2, &[b"b", b"c", b"d"], None), // overlaps by one
        ]);
        assert_eq!(seqs(&out), [1, 2, 3, 4]);
        assert_eq!(
            (st.duplicate_packets, st.partial_duplicates, st.messages),
            (1, 1, 4)
        );
    }

    #[test]
    fn gaps_from_data_and_heartbeats() {
        let (out, st) = run(&[
            packet(S1, 1, &[b"a"], None),
            packet(S1, 5, &[b"e"], None),
            packet(S1, 9, &[], None), // heartbeat: 6..8 never came
            packet(S1, 9, &[], Some(END_OF_SESSION)),
        ]);
        assert_eq!(seqs(&out), [1, 5]);
        let g: Vec<_> = st.gaps.iter().map(|g| (g.first_missing, g.count)).collect();
        assert_eq!(g, [(2, 3), (6, 3)]);
        assert_eq!((st.heartbeats, st.end_of_session), (1, 1));
    }

    #[test]
    fn new_session_restarts_sequence() {
        let (out, st) = run(&[
            packet(S1, 1, &[b"a", b"b"], None),
            packet(S2, 1, &[b"x"], None),
        ]);
        assert_eq!(
            out.iter().map(|m| (m.0, m.1)).collect::<Vec<_>>(),
            [(*S1, 1), (*S1, 2), (*S2, 1)]
        );
        assert!(st.gaps.is_empty());
        assert_eq!(st.sessions.len(), 2);
    }

    #[test]
    fn capture_starting_mid_session_is_not_a_gap() {
        let (out, st) = run(&[packet(S1, 1000, &[b"a"], None)]);
        assert_eq!(seqs(&out), [1000]);
        assert!(st.gaps.is_empty());
        assert_eq!(st.sessions[0].first_seq, 1000);
    }

    #[test]
    fn malformed_packet_reports_the_lost_messages() {
        let mut p = packet(S1, 1, &[b"aa", b"bb", b"cc"], None);
        p.truncate(p.len() - 3); // last message cut
        let (out, st) = run(&[p, packet(S1, 4, &[b"d"], None)]);
        assert_eq!(seqs(&out), [1, 2, 4]);
        assert_eq!(st.malformed_packets, 1);
        assert_eq!(
            st.gaps
                .iter()
                .map(|g| (g.first_missing, g.count))
                .collect::<Vec<_>>(),
            [(3, 1)]
        );
    }

    #[test]
    fn short_payload_is_not_mold() {
        let (out, st) = run(&[b"tiny".to_vec()]);
        assert!(out.is_empty());
        assert_eq!((st.not_mold, st.packets), (1, 0));
    }
}
