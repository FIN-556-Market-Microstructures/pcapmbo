//! Counts the MoldUDP64 messages in capture files, by ITCH message type.
//!
//!     cargo run --release --example count -- day.0.pcap.zst day.1.pcap.zst

use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: count FILE...");
        std::process::exit(2);
    }
    let start = Instant::now();
    let mut by_type = [0u64; 256];
    let stats = pcapmbo::mold::read_messages(&paths, |m| {
        if let Some(&t) = m.data.first() {
            by_type[usize::from(t)] += 1;
        }
    })?;
    let secs = start.elapsed().as_secs_f64();
    for (t, n) in by_type.iter().enumerate().filter(|(_, n)| **n > 0) {
        println!("{}  {n:>12}", t as u8 as char);
    }
    println!(
        "{} messages in {} packets, {} gaps, {} duplicate packets",
        stats.messages,
        stats.packets,
        stats.gaps.len(),
        stats.duplicate_packets
    );
    println!(
        "{secs:.3} s, {:.1}M messages/s",
        stats.messages as f64 / secs / 1e6
    );
    Ok(())
}
