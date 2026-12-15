//! Functional coverage for the node_agent kernel fallback.

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::common::GatewayChildGuard;

/// Puts a fake `sh` first on `PATH` that records each `sh -c <command>` it is
/// asked to run (one per line in `log_path`) and exits 0, so the test sees every
/// iptables command the agent would execute without touching the host.
fn prepend_recording_shell(command: &mut Command, temp_dir: &Path, log_path: &Path) {
    let bin_dir = temp_dir.join("bin");
    fs::create_dir_all(&bin_dir).expect("create fake shell bin dir");

    let shell_path = bin_dir.join(if cfg!(windows) { "sh.cmd" } else { "sh" });
    fs::write(
        &shell_path,
        if cfg!(windows) {
            "@echo off\r\nexit /b 0\r\n"
        } else {
            "#!/bin/sh\nprintf '%s\\n' \"$2\" >> \"$FERRUM_TEST_FAKE_SH_LOG\"\nexit 0\n"
        },
    )
    .expect("write fake sh");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(&shell_path)
            .expect("stat fake sh")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&shell_path, permissions).expect("chmod fake sh");
    }

    let mut paths = vec![bin_dir];
    if let Some(existing_path) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing_path));
    }
    let path = env::join_paths(paths).expect("join PATH for fake sh");
    command.env("PATH", path);
    command.env("FERRUM_TEST_FAKE_SH_LOG", log_path);
}

/// Issue #7851: the node-agent DaemonSet runs `hostNetwork: true`, and the old
/// `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` path installed the pod-netns TCP
/// capture chains in the host netns, redirecting every host connection to ports
/// nothing there serves. On a node that fails the kernel probe the agent must
/// now only delete stale Ferrum host chains and exit nonzero like `fail`.
#[ignore]
#[tokio::test]
async fn node_agent_iptables_fallback_refuses_without_installing_host_capture() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // A missing cgroup root forces the kernel probe to degrade.
    let cgroup_root = tmp.path().join("missing-cgroup-root");
    let log_path = tmp.path().join("node-agent.log");
    let sh_log_path = tmp.path().join("sh-commands.log");
    let log_file = fs::File::create(&log_path).expect("node_agent log file");
    let log_err = log_file.try_clone().expect("clone node_agent log file");
    let mut command = Command::new(crate::common::gateway_binary_path());
    crate::common::configure_coverage_gateway_command(&mut command);
    command.arg("run");
    prepend_recording_shell(&mut command, tmp.path(), &sh_log_path);
    command
        .env("FERRUM_MODE", "node_agent")
        .env(
            "FERRUM_TLS_MANAGED_STORE_PATH",
            tmp.path().join("managed-tls"),
        )
        .env("FERRUM_POOL_SHARD_AMOUNT", "1")
        .env("FERRUM_NODE_AGENT_NODE_NAME", "functional-node")
        .env("FERRUM_NODE_AGENT_PROXY_MODE", "node_waypoint")
        .env("FERRUM_NODE_AGENT_ADMIN_ENABLED", "false")
        .env("FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT", "16008")
        .env("FERRUM_NODE_AGENT_CGROUP_ROOT", &cgroup_root)
        // The only supported in-container bpffs mount (issue #6698).
        .env("FERRUM_NODE_AGENT_BPF_FS_PATH", "/sys/fs/bpf")
        .env("FERRUM_NODE_AGENT_FALLBACK_MODE", "iptables")
        .env("FERRUM_ADMIN_HTTP_PORT", "0")
        .env("FERRUM_ADMIN_HTTPS_PORT", "0")
        .env("FERRUM_LOG_LEVEL", "info")
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    let mut child = GatewayChildGuard::new(command.spawn().expect("spawn node_agent"));

    let mut status = None;
    for _ in 0..200 {
        if let Some(exited) = child.child_mut().try_wait().expect("poll node_agent") {
            status = Some(exited);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    child.shutdown();
    let captured = fs::read_to_string(&log_path).unwrap_or_default();
    let status = status.unwrap_or_else(|| {
        panic!("node_agent kept running with the iptables fallback; output:\n{captured}")
    });
    assert!(
        !status.success(),
        "the iptables fallback must refuse startup like fail; output:\n{captured}"
    );
    assert!(
        captured.contains("no longer installs node-global host iptables capture"),
        "{captured}"
    );
    assert!(
        captured.contains("FERRUM_NODE_AGENT_FALLBACK_MODE=iptables is deprecated"),
        "{captured}"
    );
    assert!(!captured.contains("injector NodeSelector"), "{captured}");

    if cfg!(unix) {
        let commands = fs::read_to_string(&sh_log_path).unwrap_or_default();
        assert!(
            commands.contains("-D OUTPUT -p tcp -j FERRUM_MESH_OUTBOUND"),
            "stale host capture jumps must be removed; commands:\n{commands}"
        );
        for line in commands.lines() {
            for installing in [" -A ", " -I ", " -N ", "REDIRECT", "TPROXY"] {
                assert!(
                    !line.contains(installing),
                    "the fallback must never install host capture state, got: {line}"
                );
            }
        }
    }
}
