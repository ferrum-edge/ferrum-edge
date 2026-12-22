//! The outbound capture port the connect hooks redirect to.
//!
//! `connect4`/`connect6` rewrite a captured connection to this port,
//! `bind4`/`bind6` keep the pod's own processes off it, and `sock_ops` treats
//! only sockets accepted on it as captured, so all of them read it here.

use crate::maps::FERRUM_CAPTURE_CONFIG;
use ferrum_ebpf_common::{FERRUM_CAPTURE_CONFIG_KEY, OUTBOUND_CAPTURE_PORT};

/// Configured outbound capture port in host byte order, or the built-in default
/// while the node-agent has not published a capture config.
#[inline(always)]
pub(crate) fn outbound_capture_port() -> u32 {
    let key = FERRUM_CAPTURE_CONFIG_KEY;
    match unsafe { FERRUM_CAPTURE_CONFIG.get(&key) } {
        Some(config) if config.outbound_capture_port != 0 => config.outbound_capture_port & 0xffff,
        _ => OUTBOUND_CAPTURE_PORT as u32,
    }
}
