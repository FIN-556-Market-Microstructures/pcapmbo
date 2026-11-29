//! Streaming reader for classic pcap files, plain or zstd-compressed.
//!
//! Records are read one at a time into a caller-owned buffer, so memory use
//! does not grow with the file. pcapng is not supported yet.

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

/// Ethernet, the only link type supported so far.
pub const LINKTYPE_ETHERNET: u32 = 1;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const PCAPNG_MAGIC: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
/// A record larger than this is treated as corruption, not as a frame.
const MAX_RECORD: u32 = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The input is not a classic pcap file.
    NotPcap(String),
    /// The pcap is valid but its link type isn't supported.
    UnsupportedLinkType(u32),
    /// The file ends inside a record, or a record header is nonsense.
    Corrupt {
        offset: u64,
        reason: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::NotPcap(why) => write!(f, "not a pcap file: {why}"),
            Error::UnsupportedLinkType(t) => {
                write!(
                    f,
                    "unsupported link type {t} (only Ethernet, 1, is supported)"
                )
            }
            Error::Corrupt { offset, reason } => {
                write!(f, "corrupt pcap at byte {offset}: {reason}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Header fields of one pcap record. The frame bytes go into the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordInfo {
    /// Capture time, nanoseconds since the UNIX epoch. Microsecond pcaps are
    /// scaled up, so their last three digits are zero.
    pub ts_ns: u64,
    /// Length of the frame on the wire. Larger than the captured bytes when
    /// the capture's snaplen cut the frame short.
    pub orig_len: u32,
}

pub struct PcapReader<R> {
    inner: R,
    big_endian: bool,
    nanosecond: bool,
    snaplen: u32,
    linktype: u32,
    offset: u64,
}

impl PcapReader<Box<dyn Read>> {
    /// Opens a `.pcap` or a zstd-compressed `.pcap.zst`. Compression is
    /// detected from the file's first bytes, not its name.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut file = BufReader::with_capacity(1 << 20, File::open(path.as_ref())?);
        let head = file.fill_buf()?;
        let inner: Box<dyn Read> = if head.starts_with(&ZSTD_MAGIC) {
            Box::new(BufReader::with_capacity(
                1 << 20,
                zstd::stream::read::Decoder::with_buffer(file)?,
            ))
        } else {
            Box::new(file)
        };
        PcapReader::new(inner)
    }
}

impl<R: Read> PcapReader<R> {
    /// Reads and checks the 24-byte global header.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut h = [0u8; 24];
        let got = read_full(&mut inner, &mut h)?;
        if got < 4 {
            return Err(Error::NotPcap("file is shorter than a pcap header".into()));
        }
        let magic: [u8; 4] = h[0..4].try_into().unwrap();
        let (big_endian, nanosecond) = match u32::from_le_bytes(magic) {
            0xA1B2_C3D4 => (false, false),
            0xA1B2_3C4D => (false, true),
            0xD4C3_B2A1 => (true, false),
            0x4D3C_B2A1 => (true, true),
            _ if magic == PCAPNG_MAGIC => {
                return Err(Error::NotPcap("pcapng files are not supported yet".into()))
            }
            _ if magic == ZSTD_MAGIC => {
                return Err(Error::NotPcap("zstd data inside zstd data".into()))
            }
            m => return Err(Error::NotPcap(format!("unknown magic number {m:#010x}"))),
        };
        if got < 24 {
            return Err(Error::NotPcap("file is shorter than a pcap header".into()));
        }
        let mut r = PcapReader {
            inner,
            big_endian,
            nanosecond,
            snaplen: 0,
            linktype: 0,
            offset: 24,
        };
        r.snaplen = r.u32_at(&h, 16);
        // The top bits of the link type field can carry FCS information.
        r.linktype = r.u32_at(&h, 20) & 0x0FFF_FFFF;
        if r.linktype != LINKTYPE_ETHERNET {
            return Err(Error::UnsupportedLinkType(r.linktype));
        }
        Ok(r)
    }

    pub fn snaplen(&self) -> u32 {
        self.snaplen
    }

    pub fn is_nanosecond(&self) -> bool {
        self.nanosecond
    }

    fn u32_at(&self, b: &[u8], at: usize) -> u32 {
        let v: [u8; 4] = b[at..at + 4].try_into().unwrap();
        if self.big_endian {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }
    }

    /// Reads the next record's frame into `buf` (replacing its contents).
    /// Returns `None` at a clean end of file.
    pub fn next_record(&mut self, buf: &mut Vec<u8>) -> Result<Option<RecordInfo>> {
        let mut h = [0u8; 16];
        let start = self.offset;
        match read_full(&mut self.inner, &mut h)? {
            0 => return Ok(None),
            16 => {}
            n => {
                return Err(Error::Corrupt {
                    offset: start,
                    reason: format!("file ends inside a record header ({n} of 16 bytes)"),
                })
            }
        }
        let sec = u64::from(self.u32_at(&h, 0));
        let frac = u64::from(self.u32_at(&h, 4));
        let incl = self.u32_at(&h, 8);
        let orig_len = self.u32_at(&h, 12);
        let frac_limit = if self.nanosecond {
            1_000_000_000
        } else {
            1_000_000
        };
        // Captured bytes can't exceed the frame's original length. snaplen
        // isn't checked: some writers leave it at 0 or set it wrongly.
        if frac >= frac_limit || incl > MAX_RECORD || incl > orig_len {
            return Err(Error::Corrupt {
                offset: start,
                reason: format!(
                    "implausible record header (fraction {frac}, {incl} captured / {orig_len} original bytes)"
                ),
            });
        }
        buf.clear();
        buf.resize(incl as usize, 0);
        let got = read_full(&mut self.inner, buf)?;
        if got < buf.len() {
            return Err(Error::Corrupt {
                offset: start,
                reason: format!("file ends inside a record ({got} of {incl} bytes)"),
            });
        }
        self.offset += 16 + u64::from(incl);
        let ts_ns = sec * 1_000_000_000 + if self.nanosecond { frac } else { frac * 1_000 };
        Ok(Some(RecordInfo { ts_ns, orig_len }))
    }
}

/// Like `read_exact`, but reports how many bytes it got before end of file
/// instead of failing, so callers can tell a clean end from a cut-off one.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(magic: u32, big_endian: bool, linktype: u32) -> Vec<u8> {
        let fields: [u32; 4] = [0, 0, 65535, linktype];
        let mut v = Vec::new();
        let w32 = |v: &mut Vec<u8>, x: u32| {
            v.extend(if big_endian {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            })
        };
        w32(&mut v, magic);
        let w16 = |v: &mut Vec<u8>, x: u16| {
            v.extend(if big_endian {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            })
        };
        w16(&mut v, 2);
        w16(&mut v, 4);
        for f in fields {
            w32(&mut v, f);
        }
        v
    }

    fn record(v: &mut Vec<u8>, big_endian: bool, sec: u32, frac: u32, data: &[u8], orig: u32) {
        for x in [sec, frac, data.len() as u32, orig] {
            v.extend(if big_endian {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            });
        }
        v.extend(data);
    }

    #[test]
    fn reads_all_four_magic_numbers() {
        for (magic, big_endian, ns) in [
            (0xA1B2_C3D4, false, false),
            (0xA1B2_3C4D, false, true),
            (0xA1B2_C3D4, true, false),
            (0xA1B2_3C4D, true, true),
        ] {
            let mut f = header(magic, big_endian, 1);
            let frac = if ns { 123_456_789 } else { 123_456 };
            record(&mut f, big_endian, 7, frac, b"abc", 3);
            let mut r = PcapReader::new(&f[..]).unwrap();
            assert_eq!(r.is_nanosecond(), ns);
            let mut buf = Vec::new();
            let info = r.next_record(&mut buf).unwrap().unwrap();
            let want = if ns { 7_123_456_789 } else { 7_123_456_000 };
            assert_eq!(
                info,
                RecordInfo {
                    ts_ns: want,
                    orig_len: 3
                }
            );
            assert_eq!(buf, b"abc");
            assert!(r.next_record(&mut buf).unwrap().is_none());
        }
    }

    #[test]
    fn rejects_pcapng_and_other_link_types() {
        let ng = [0x0A, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0];
        assert!(matches!(PcapReader::new(&ng[..]), Err(Error::NotPcap(m)) if m.contains("pcapng")));
        let sll = header(0xA1B2_3C4D, false, 113);
        assert!(matches!(
            PcapReader::new(&sll[..]),
            Err(Error::UnsupportedLinkType(113))
        ));
        assert!(matches!(
            PcapReader::new(&b"no"[..]),
            Err(Error::NotPcap(_))
        ));
    }

    #[test]
    fn reports_cut_off_files() {
        let mut f = header(0xA1B2_3C4D, false, 1);
        record(&mut f, false, 1, 0, b"abcdef", 6);
        let mut buf = Vec::new();
        let short = &f[..f.len() - 2];
        let mut r = PcapReader::new(short).unwrap();
        assert!(matches!(
            r.next_record(&mut buf),
            Err(Error::Corrupt { offset: 24, .. })
        ));
        let mid_header = &f[..24 + 7];
        let mut r = PcapReader::new(mid_header).unwrap();
        assert!(matches!(
            r.next_record(&mut buf),
            Err(Error::Corrupt { .. })
        ));
    }

    #[test]
    fn keeps_original_length_of_truncated_frames() {
        let mut f = header(0xA1B2_3C4D, false, 1);
        record(&mut f, false, 1, 0, b"abcd", 100);
        let mut r = PcapReader::new(&f[..]).unwrap();
        let mut buf = Vec::new();
        assert_eq!(r.next_record(&mut buf).unwrap().unwrap().orig_len, 100);
        assert_eq!(buf.len(), 4);
    }
}
