//! Decode raw exchange packet captures (pcap / pcap.zst) into standard
//! market-by-order (MBO) events, keeping both the exchange timestamp and the
//! capture timestamp.
//!
//! Status: pre-alpha. The capture layers are in place (pcap, Ethernet/VLAN,
//! IPv4, UDP, MoldUDP64); ITCH 5.0 decoding and MBO output come next.
//!
//! ```no_run
//! let stats = pcapmbo::mold::read_messages(&["capture.pcap.zst"], |m| {
//!     println!("{} seq {} type {}", m.ts_recv, m.seq, m.data[0] as char);
//! })?;
//! println!("{} messages, {} gaps", stats.messages, stats.gaps.len());
//! # Ok::<(), pcapmbo::pcap::Error>(())
//! ```

pub mod mold;
pub mod net;
pub mod pcap;

/// The package version, as set in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "python")]
mod python {
    use std::path::PathBuf;

    use pyo3::exceptions::{PyOSError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyDict, PyList};

    use crate::mold;
    use crate::pcap;

    fn to_py_err(e: pcap::Error) -> PyErr {
        match e {
            pcap::Error::Io(e) => PyOSError::new_err(e.to_string()),
            other => PyValueError::new_err(other.to_string()),
        }
    }

    /// Internal and unstable: every MoldUDP64 message in the files, in order,
    /// as ``(session, seq, ts_recv, data)``, plus a dict of counts. For tests
    /// while the real API is built.
    #[pyfunction]
    fn _read_messages<'py>(
        py: Python<'py>,
        paths: Vec<PathBuf>,
    ) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyDict>)> {
        let out = PyList::empty(py);
        let mut err = None;
        let stats = mold::read_messages(&paths, |m| {
            if err.is_some() {
                return;
            }
            let item = (
                PyBytes::new(py, &m.session),
                m.seq,
                m.ts_recv,
                PyBytes::new(py, m.data),
            );
            if let Err(e) = out.append(item) {
                err = Some(e);
            }
        })
        .map_err(to_py_err)?;
        if let Some(e) = err {
            return Err(e);
        }
        let d = PyDict::new(py);
        for (k, v) in [
            ("files", stats.files),
            ("frames", stats.frames),
            ("other_frames", stats.other_frames),
            ("fragments", stats.fragments),
            ("truncated_frames", stats.truncated_frames),
            ("not_mold", stats.not_mold),
            ("packets", stats.packets),
            ("heartbeats", stats.heartbeats),
            ("end_of_session", stats.end_of_session),
            ("duplicate_packets", stats.duplicate_packets),
            ("partial_duplicates", stats.partial_duplicates),
            ("malformed_packets", stats.malformed_packets),
            ("messages", stats.messages),
        ] {
            d.set_item(k, v)?;
        }
        let gaps = PyList::empty(py);
        for g in &stats.gaps {
            gaps.append((
                PyBytes::new(py, &g.session),
                g.first_missing,
                g.count,
                g.ts_recv,
            ))?;
        }
        d.set_item("gaps", gaps)?;
        let sessions = PyList::empty(py);
        for s in &stats.sessions {
            sessions.append((PyBytes::new(py, &s.session), s.first_seq))?;
        }
        d.set_item("sessions", sessions)?;
        Ok((out, d))
    }

    /// Python module `pcapmbo._pcapmbo`. The public Python API is re-exported
    /// from `python/pcapmbo/__init__.py`.
    #[pymodule]
    fn _pcapmbo(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("__version__", super::VERSION)?;
        m.add_function(wrap_pyfunction!(_read_messages, m)?)?;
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
