//! Decode raw exchange packet captures (pcap / pcap.zst) into standard
//! market-by-order (MBO) events, keeping both the exchange timestamp and the
//! capture timestamp.
//!
//! Status: pre-alpha. Captures are read through pcap, Ethernet/VLAN, IPv4,
//! UDP and MoldUDP64 ([`mold`]) and decoded as ITCH 5.0 ([`itch`]); MBO
//! output comes next.
//!
//! ```no_run
//! let stats = pcapmbo::mold::read_messages(&["capture.pcap.zst"], |m| {
//!     println!("{} seq {} type {}", m.ts_recv, m.seq, m.data[0] as char);
//! })?;
//! println!("{} messages, {} gaps", stats.messages, stats.gaps.len());
//! # Ok::<(), pcapmbo::pcap::Error>(())
//! ```

pub mod clock;
pub mod itch;
pub mod mbo;
pub mod mold;
pub mod net;
pub mod pcap;

/// The package version, as set in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "python")]
mod python;

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
