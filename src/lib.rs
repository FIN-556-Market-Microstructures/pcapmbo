//! Decode raw exchange packet captures (pcap / pcap.zst) into standard
//! market-by-order (MBO) events, keeping both the exchange timestamp and the
//! capture timestamp.
//!
//! Status: pre-alpha. Nothing is decoded yet; this crate only sets up the
//! package. v0.1 targets Nasdaq TotalView-ITCH 5.0 over MoldUDP64.

/// The package version, as set in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "python")]
mod python {
    use pyo3::prelude::*;

    /// Python module `pcapmbo._pcapmbo`. The public Python API is re-exported
    /// from `python/pcapmbo/__init__.py`.
    #[pymodule]
    fn _pcapmbo(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("__version__", super::VERSION)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
