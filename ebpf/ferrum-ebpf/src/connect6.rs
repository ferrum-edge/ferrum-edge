//! cgroup/connect6 — outbound IPv6 traffic capture.
//!
//! Same logic as connect4 but for IPv6. Rewrites TCP `SOCK_STREAM` destinations
//! to [::1]:15001. UDP `connect()` is left unrewritten (see connect4).
//!
//! The kernel also runs this program, and not connect4, when an `AF_INET6`
//! socket dials an IPv4 peer as `::ffff:a.b.c.d`. The IPv4 CIDR maps decide
//! those connects, so an IPv4 range means the same peers whichever socket family
//! the application uses. The rewrite goes to the IPv4 capture listener too,
//! except for a NodeWaypoint: see `captured_connect6_loopback_nbo`.

use aya_ebpf::macros::cgroup_sock_addr;
use aya_ebpf::maps::lpm_trie::Key as LpmKey;
use aya_ebpf::programs::SockAddrContext;
use aya_ebpf::EbpfContext;

use crate::maps::{
    FERRUM_BYPASS_UIDS, FERRUM_CAPTURE_CONFIG, FERRUM_CIDR_EXCLUDE4, FERRUM_CIDR_EXCLUDE6,
    FERRUM_CIDR_INCLUDE4, FERRUM_CIDR_INCLUDE6, FERRUM_INCLUDE_PORTS, FERRUM_ORIG_DST6,
    FERRUM_PORT_EXCLUDE, FERRUM_WORKLOAD_IDENTITY,
};
use crate::sock_ops_emit::emit_drop_reason;
use ferrum_ebpf_common::{
    host_port_to_sock_addr_user_port, is_tcp_stream_connect, sock_addr_user_port_to_host, CidrKey4,
    CidrKey6, IncludePortsPolicy, OrigDst6, OrigDstKey, WorkloadIdentity,
    FERRUM_CAPTURE_CONFIG_KEY, OUTBOUND_CAPTURE_PORT, SOCK_OPS_DROP_BYPASS_UID_HIT,
    SOCK_OPS_DROP_EXCLUDE_CIDR_HIT, SOCK_OPS_DROP_EXCLUDE_PORT_HIT,
    SOCK_OPS_DROP_NOT_IN_INCLUDE_CIDR,
};

#[cgroup_sock_addr(connect6)]
pub fn ferrum_connect6(ctx: SockAddrContext) -> i32 {
    match try_connect6(&ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

#[inline(always)]
fn try_connect6(ctx: &SockAddrContext) -> Result<i32, i64> {
    let sock_addr = unsafe { &*ctx.sock_addr };

    // `type_` is a 4-byte read-only scalar. Skip SOCK_DGRAM before any rewrite
    // (see connect4): UDP/DTLS connect() must keep the original destination.
    if !is_tcp_stream_connect(sock_addr.type_) {
        return Ok(1);
    }

    let uid = (aya_ebpf::helpers::bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
    if unsafe { FERRUM_BYPASS_UIDS.get(&uid) }.is_some() {
        emit_drop_reason(SOCK_OPS_DROP_BYPASS_UID_HIT);
        return Ok(1);
    }

    // Read the IPv6 destination element-by-element. The cgroup/connect6 ctx
    // (`bpf_sock_addr`) only permits direct scalar field loads at constant
    // offsets; copying `user_ip6` as a whole `[u32; 4]` makes LLVM take the
    // array base (ctx+8) into a register, and the verifier rejects the
    // resulting "modified ctx ptr" dereference. Per-element reads fold the
    // offset into each load (ctx+8/12/16/20), which the verifier accepts.
    let dst_ip = [
        sock_addr.user_ip6[0],
        sock_addr.user_ip6[1],
        sock_addr.user_ip6[2],
        sock_addr.user_ip6[3],
    ];
    // `bpf_sock_addr.user_port`: network-order port in the LOW 16 bits (see
    // connect4 / `sock_addr_user_port_to_host`), NOT the sock_ops high half.
    let dst_port = sock_addr_user_port_to_host(sock_addr.user_port);

    if unsafe { FERRUM_PORT_EXCLUDE.get(&dst_port) }.is_some() {
        emit_drop_reason(SOCK_OPS_DROP_EXCLUDE_PORT_HIT);
        return Ok(1);
    }

    if ferrum_ebpf_common::is_ipv6_loopback_nbo(dst_ip) {
        return Ok(1);
    }

    let (exclude_cidr_match, include_cidr_match) = cidr_matches(dst_ip);
    if exclude_cidr_match {
        emit_drop_reason(SOCK_OPS_DROP_EXCLUDE_CIDR_HIT);
        return Ok(1);
    }

    // When a pod has explicit includeOutboundPorts entries (non-wildcard),
    // that per-cgroup policy narrows capture and must not be widened by the
    // node-global implicit include CIDR default.
    if !capture_allowed(dst_port, include_cidr_match) {
        emit_drop_reason(SOCK_OPS_DROP_NOT_IN_INCLUDE_CIDR);
        return Ok(1);
    }

    // A captured connection is redirected to the pod-loopback capture listener;
    // if that listener is not ready yet, the redirect fails closed by connection
    // refusal.
    let cookie = unsafe { aya_ebpf::helpers::bpf_get_socket_cookie(ctx.as_ptr()) };
    let key = OrigDstKey { cookie };
    // Stamp the source pod's identity onto the orig-dst record (see connect4
    // for the rationale). Absent entry → all-zero sentinel = fail-closed.
    let identity = source_workload_identity();
    let orig = OrigDst6 {
        addr: dst_ip,
        port: dst_port as u32,
        _pad: 0,
        pod_uid: identity.pod_uid,
        workload_spiffe_hash: identity.workload_spiffe_hash,
    };
    let _ = FERRUM_ORIG_DST6.insert(&key, &orig, 0);

    let loopback =
        ferrum_ebpf_common::captured_connect6_loopback_nbo(dst_ip, is_node_waypoint_capture());
    let sock_addr = unsafe { &mut *ctx.sock_addr };
    // Per-element store for the same verifier reason as the read above.
    sock_addr.user_ip6[0] = loopback[0];
    sock_addr.user_ip6[1] = loopback[1];
    sock_addr.user_ip6[2] = loopback[2];
    sock_addr.user_ip6[3] = loopback[3];
    sock_addr.user_port = host_port_to_sock_addr_user_port(outbound_capture_port() as u16);

    Ok(1)
}

/// Whether the destination matches an exclude CIDR and an include CIDR of its
/// own address family. An IPv4-mapped destination is an IPv4 peer.
#[inline(always)]
fn cidr_matches(dst_ip: [u32; 4]) -> (bool, bool) {
    match ferrum_ebpf_common::ipv4_mapped_nbo(dst_ip) {
        Some(ipv4) => {
            let key = LpmKey::new(32, CidrKey4::host(ipv4));
            (
                FERRUM_CIDR_EXCLUDE4.get(&key).is_some(),
                FERRUM_CIDR_INCLUDE4.get(&key).is_some(),
            )
        }
        None => {
            let key = LpmKey::new(128, CidrKey6::host(dst_ip));
            (
                FERRUM_CIDR_EXCLUDE6.get(&key).is_some(),
                FERRUM_CIDR_INCLUDE6.get(&key).is_some(),
            )
        }
    }
}

/// Whether the captured connection is handed to a NodeWaypoint. The node agent
/// publishes the relay's authorization mark in that mode only.
#[inline(always)]
fn is_node_waypoint_capture() -> bool {
    let key = FERRUM_CAPTURE_CONFIG_KEY;
    match unsafe { FERRUM_CAPTURE_CONFIG.get(&key) } {
        Some(config) => config.node_waypoint_inbound_auth_mark != 0,
        None => false,
    }
}

/// Look up the source pod's identity for the current cgroup. See the connect4
/// helper for the full rationale; returns the all-zero sentinel when the
/// node-agent has not enrolled this cgroup.
#[inline(always)]
fn source_workload_identity() -> WorkloadIdentity {
    let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    match unsafe { FERRUM_WORKLOAD_IDENTITY.get(&cgroup_id) } {
        Some(identity) => *identity,
        None => WorkloadIdentity::unknown(),
    }
}

#[inline(always)]
fn outbound_capture_port() -> u32 {
    let key = FERRUM_CAPTURE_CONFIG_KEY;
    match unsafe { FERRUM_CAPTURE_CONFIG.get(&key) } {
        Some(config) if config.outbound_capture_port != 0 => config.outbound_capture_port & 0xffff,
        _ => OUTBOUND_CAPTURE_PORT as u32,
    }
}

/// Decide whether this connection should be captured for proxying.
///
/// Same semantics as the connect4 helper — see its doc comment for the
/// full precedence rules.
#[inline(always)]
fn capture_allowed(dst_port: u16, include_cidr_match: bool) -> bool {
    let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    let Some(policy) = (unsafe { FERRUM_INCLUDE_PORTS.get(&cgroup_id) }) else {
        return include_cidr_match;
    };

    if policy.all_ports != 0 {
        return true;
    }

    let count = policy.port_count as usize;
    if count == 0 {
        return include_cidr_match;
    }

    policy_admits_port(policy, dst_port)
}

/// Check whether `dst_port` appears in the policy's explicit port list.
///
/// Callers (`capture_allowed`) must handle `all_ports` and `count == 0`
/// before calling — this function only walks the port array.
#[inline(always)]
fn policy_admits_port(policy: &IncludePortsPolicy, dst_port: u16) -> bool {
    let count = policy.port_count as usize;
    let mut i = 0;
    while i < count && i < policy.ports.len() {
        if policy.ports[i] == dst_port {
            return true;
        }
        i += 1;
    }
    false
}
