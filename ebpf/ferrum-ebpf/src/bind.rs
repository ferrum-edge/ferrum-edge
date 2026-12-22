//! cgroup/bind4 and cgroup/bind6 — keep the outbound capture port for the proxy.
//!
//! The connect hooks send every captured connection to one loopback port in the
//! pod's network namespace. Whichever process listens on that port receives the
//! pod's captured traffic, so a TCP `bind()` to it from the pod is refused with
//! `EPERM`, on any address.
//!
//! The kernel picks the program from the socket's cgroup, which is the cgroup of
//! the process that created the socket. A node proxy opens its listener inside
//! the pod's network namespace but from its own cgroup, so it never runs these
//! programs. A proxy that runs inside the pod is let through by its uid, with the
//! same map that keeps its own connections out of the redirect.
//!
//! These hooks run before the kernel takes the port, so a refused socket never
//! holds it. They see the requested port only: port 0 passes, and the kernel then
//! picks one from `net.ipv4.ip_local_port_range`.

use aya_ebpf::macros::cgroup_sock_addr;
use aya_ebpf::programs::SockAddrContext;

use crate::capture_port::outbound_capture_port;
use crate::maps::FERRUM_BYPASS_UIDS;
use ferrum_ebpf_common::{bind_claims_capture_port, sock_addr_user_port_to_host};

/// Verdict of a `cgroup/bind{4,6}` program: let the bind go on.
const ALLOW: i32 = 1;
/// Verdict of a `cgroup/bind{4,6}` program: fail the bind with `EPERM`.
const REFUSE: i32 = 0;

#[cgroup_sock_addr(bind4)]
pub fn ferrum_bind4(ctx: SockAddrContext) -> i32 {
    bind_verdict(&ctx)
}

#[cgroup_sock_addr(bind6)]
pub fn ferrum_bind6(ctx: SockAddrContext) -> i32 {
    bind_verdict(&ctx)
}

#[inline(always)]
fn bind_verdict(ctx: &SockAddrContext) -> i32 {
    // Scalar loads at constant context offsets, as the verifier requires (see
    // connect6).
    let sock_addr = unsafe { &*ctx.sock_addr };
    let sock_type = sock_addr.type_;
    let port = sock_addr_user_port_to_host(sock_addr.user_port);
    if !bind_claims_capture_port(sock_type, port, outbound_capture_port()) {
        return ALLOW;
    }

    let uid = (aya_ebpf::helpers::bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
    if unsafe { FERRUM_BYPASS_UIDS.get(&uid) }.is_some() {
        return ALLOW;
    }
    REFUSE
}
