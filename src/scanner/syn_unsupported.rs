//! Stand-in for `syn.rs` on systems without SYN scan support.
//!
//! macOS and the BSDs do not deliver TCP packets to raw sockets, and Windows
//! does not allow sending TCP over them. Both would need packet capture (BPF
//! devices and Npcap).

use super::{ScanResults, Scanner};
use std::io;
use std::net::IpAddr;

/// Checks whether a SYN scan of `ips` is possible.
///
/// # Errors
///
/// Always returns an error: SYN scans only work on Linux.
pub fn check_syn_scan(_ips: &[IpAddr]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "it is only supported on Linux",
    ))
}

impl Scanner {
    pub(super) async fn syn_scan(
        &self,
        _ports: &[u16],
        _results: &mut ScanResults<'_>,
    ) -> io::Result<()> {
        check_syn_scan(&self.ips)
    }
}
