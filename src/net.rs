//! Ethernet (+ VLAN tags) / IPv4 / UDP: finds the UDP payload in a frame.

/// A UDP datagram found in a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udp<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// What a frame turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    Udp(Udp<'a>),
    /// Valid, but not IPv4/UDP (ARP, IPv6, TCP, ...): skipped.
    Other,
    /// An IPv4 fragment. Market data packets fit in one frame, so these are
    /// skipped and counted.
    Fragment,
    /// The frame is shorter than its headers say: usually cut by the
    /// capture's snaplen.
    Truncated,
}

const ETHERTYPE_IPV4: u16 = 0x0800;
/// 802.1Q, 802.1ad (QinQ) and the old QinQ tag.
const VLAN_TPIDS: [u16; 3] = [0x8100, 0x88A8, 0x9100];
const IPPROTO_UDP: u8 = 17;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// Finds the UDP payload in an Ethernet frame. Up to two VLAN tags are
/// handled. Ethernet padding after the IP packet is ignored.
pub fn parse_frame(frame: &[u8]) -> Frame<'_> {
    let Some(mut ethertype) = be16(frame, 12) else {
        return Frame::Truncated;
    };
    let mut ip = 14;
    for _ in 0..2 {
        if !VLAN_TPIDS.contains(&ethertype) {
            break;
        }
        let Some(t) = be16(frame, ip + 2) else {
            return Frame::Truncated;
        };
        ethertype = t;
        ip += 4;
    }
    if ethertype != ETHERTYPE_IPV4 {
        return Frame::Other;
    }
    let Some(&vihl) = frame.get(ip) else {
        return Frame::Truncated;
    };
    if vihl >> 4 != 4 {
        return Frame::Other;
    }
    let ihl = usize::from(vihl & 0x0F) * 4;
    if ihl < 20 || frame.len() < ip + ihl {
        return Frame::Truncated;
    }
    let total_len = usize::from(be16(frame, ip + 2).unwrap());
    let flags_frag = be16(frame, ip + 6).unwrap();
    let proto = frame[ip + 9];
    if flags_frag & 0x3FFF != 0 {
        // more-fragments bit set, or a non-zero fragment offset
        return Frame::Fragment;
    }
    if proto != IPPROTO_UDP {
        return Frame::Other;
    }
    let ip_end = ip + total_len;
    if total_len < ihl + 8 || frame.len() < ip_end {
        return Frame::Truncated;
    }
    let udp = ip + ihl;
    let udp_len = usize::from(be16(frame, udp + 4).unwrap());
    if udp_len < 8 || udp + udp_len > ip_end {
        return Frame::Truncated;
    }
    let ip4 = |at: usize| -> [u8; 4] { frame[at..at + 4].try_into().unwrap() };
    Frame::Udp(Udp {
        src_ip: ip4(ip + 12),
        dst_ip: ip4(ip + 16),
        src_port: be16(frame, udp).unwrap(),
        dst_port: be16(frame, udp + 2).unwrap(),
        payload: &frame[udp + 8..udp + udp_len],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tags: &[u16], flags_frag: u16, proto: u8, payload: &[u8], pad: usize) -> Vec<u8> {
        let mut f = vec![0x01, 0x00, 0x5E, 0x36, 0x0C, 0x6F, 2, 0, 0, 0, 0, 1];
        for &tpid in tags {
            f.extend(tpid.to_be_bytes());
            f.extend(12u16.to_be_bytes());
        }
        f.extend(ETHERTYPE_IPV4.to_be_bytes());
        let total = (20 + 8 + payload.len()) as u16;
        f.extend([0x45, 0]);
        f.extend(total.to_be_bytes());
        f.extend([0, 0]);
        f.extend(flags_frag.to_be_bytes());
        f.extend([64, proto, 0, 0, 10, 0, 0, 1, 233, 54, 12, 111]);
        f.extend(50000u16.to_be_bytes());
        f.extend(26477u16.to_be_bytes());
        f.extend((8 + payload.len() as u16).to_be_bytes());
        f.extend([0, 0]);
        f.extend(payload);
        f.extend(std::iter::repeat(0).take(pad));
        f
    }

    #[test]
    fn plain_vlan_and_qinq() {
        for tags in [&[][..], &[0x8100], &[0x88A8, 0x8100]] {
            let f = frame(tags, 0x4000, 17, b"hello", 0);
            let Frame::Udp(u) = parse_frame(&f) else {
                panic!("{tags:?}")
            };
            assert_eq!(u.payload, b"hello");
            assert_eq!((u.dst_ip, u.dst_port), ([233, 54, 12, 111], 26477));
        }
    }

    #[test]
    fn ignores_ethernet_padding() {
        let f = frame(&[], 0x4000, 17, b"hi", 20);
        let Frame::Udp(u) = parse_frame(&f) else {
            panic!()
        };
        assert_eq!(u.payload, b"hi");
    }

    #[test]
    fn skips_fragments_other_protocols_and_truncated_frames() {
        assert_eq!(
            parse_frame(&frame(&[], 0x2000, 17, b"x", 0)),
            Frame::Fragment
        );
        assert_eq!(
            parse_frame(&frame(&[], 0x0010, 17, b"x", 0)),
            Frame::Fragment
        );
        assert_eq!(parse_frame(&frame(&[], 0x4000, 6, b"x", 0)), Frame::Other);
        let mut arp = frame(&[], 0x4000, 17, b"x", 0);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(parse_frame(&arp), Frame::Other);
        let f = frame(&[], 0x4000, 17, b"hello", 0);
        assert_eq!(parse_frame(&f[..f.len() - 1]), Frame::Truncated);
        assert_eq!(parse_frame(&f[..10]), Frame::Truncated);
    }
}
