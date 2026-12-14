//! The SOCK_OPS program reads the smoothed RTT from the `bpf_sock_ops.srtt_us`
//! ctx field, not from RTT_CB's args[1], which kernels before 6.10 pass as 0
//! (issue #7821). The program only builds for the BPF target, so this pins the
//! source contract on the host; `build-ebpf` checks the offset against aya's
//! `bpf_sock_ops` bindings at compile time.

const SOCK_OPS: &str = include_str!("../../../ebpf/ferrum-ebpf/src/sock_ops.rs");

fn rtt_cb_arm() -> &'static str {
    let start = SOCK_OPS
        .find("BPF_SOCK_OPS_RTT_CB => {")
        .expect("RTT_CB arm");
    let rest = &SOCK_OPS[start..];
    let end = rest.find("        _ => {").expect("end of RTT_CB arm");
    &rest[..end]
}

#[test]
fn rtt_samples_come_from_the_srtt_ctx_field() {
    let arm = rtt_cb_arm();
    assert!(
        arm.contains("read_ctx_u32(ctx, SK_OPS_SRTT_US_OFF) >> 3"),
        "{arm}"
    );
    assert!(
        !arm.contains("ctx.arg("),
        "RTT_CB must not read callback args: {arm}"
    );
    assert!(arm.contains("SOCK_OPS_EVENT_RTT_SAMPLE"), "{arm}");
}

#[test]
fn the_srtt_offset_matches_the_uapi_layout_and_is_compile_checked() {
    // uapi `struct bpf_sock_ops`: op@0, args/reply union@4..20, family@20,
    // remote_ip4@24, local_ip4@28, remote_ip6@32, local_ip6@48,
    // remote_port@64, local_port@68, is_fullsock@72, snd_cwnd@76, srtt_us@80.
    assert!(SOCK_OPS.contains("const SK_OPS_SRTT_US_OFF: usize = 80;"));
    let compact: String = SOCK_OPS.split_whitespace().collect();
    assert!(compact.contains(
        "const_:()=assert!(core::mem::offset_of!(aya_ebpf::bindings::bpf_sock_ops,srtt_us)==SK_OPS_SRTT_US_OFF);"
    ));
}
