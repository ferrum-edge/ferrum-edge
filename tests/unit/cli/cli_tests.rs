//! Unit tests for CLI argument parsing, path resolution, and subcommand behavior.

use clap::Parser;
use ferrum_edge::_test_support::{
    reload_cmdline_is_gateway_candidate_for_test as procfs_cmdline_is_gateway_candidate,
    reload_gateway_pids_from_procfs_for_test as gateway_pids_from_procfs,
};
use ferrum_edge::cli::{
    AmbientUdpPreflightArgs, Cli, Command, HealthArgs, ReloadArgs, RunArgs, ValidateArgs,
    VersionArgs, execute_health, resolve_settings_path, resolve_spec_path, select_gateway_pid,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use tempfile::TempDir;

/// Serialize env-var-mutating tests against *every* other env-touching test in
/// the `unit_tests` binary, not just the ones in this file. A file-private
/// mutex only orders this module against itself, which is not what
/// `std::env::set_var`'s Rust 2024 safety contract requires: it is a data race
/// against any concurrent `getenv` anywhere in the process, and the secrets and
/// config suites read the same `FERRUM_*` variables these tests write. The
/// shared helpers also isolate ambient `FERRUM_*` from a local gateway.
use crate::unit::env_lock::{with_env_vars, without_env_vars};

// ── Clap parsing tests ──────────────────────────────────────────────────────

#[test]
fn test_parse_no_args() {
    assert!(Cli::try_parse_from(["ferrum-edge"]).is_err());
}

#[test]
fn test_parse_version_subcommand() {
    let cli = Cli::try_parse_from(["ferrum-edge", "version"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(Command::Version(VersionArgs { json: false }))
    ));
}

#[test]
fn test_parse_version_json() {
    let cli = Cli::try_parse_from(["ferrum-edge", "version", "--json"]).unwrap();
    match cli.command {
        Some(Command::Version(args)) => assert!(args.json),
        _ => panic!("Expected Version command"),
    }
}

#[test]
fn test_parse_run_no_options() {
    let cli = Cli::try_parse_from(["ferrum-edge", "run"]).unwrap();
    match cli.command {
        Some(Command::Run(args)) => {
            assert!(args.settings.is_none());
            assert!(args.spec.is_none());
            assert!(args.mode.is_none());
            assert_eq!(args.verbose, 0);
        }
        _ => panic!("Expected Run command"),
    }
}

#[test]
fn test_parse_run_all_options() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "run",
        "--settings",
        "/etc/ferrum.conf",
        "--spec",
        "/etc/resources.yaml",
        "--mode",
        "file",
        "-vvv",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Run(args)) => {
            assert_eq!(args.settings.unwrap().to_str().unwrap(), "/etc/ferrum.conf");
            assert_eq!(args.spec.unwrap().to_str().unwrap(), "/etc/resources.yaml");
            assert_eq!(args.mode.as_deref(), Some("file"));
            assert_eq!(args.verbose, 3);
        }
        _ => panic!("Expected Run command"),
    }
}

#[test]
fn test_parse_run_short_flags() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "run",
        "-s",
        "f.conf",
        "-c",
        "r.yaml",
        "-m",
        "cp",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Run(args)) => {
            assert_eq!(args.settings.unwrap().to_str().unwrap(), "f.conf");
            assert_eq!(args.spec.unwrap().to_str().unwrap(), "r.yaml");
            assert_eq!(args.mode.as_deref(), Some("cp"));
        }
        _ => panic!("Expected Run command"),
    }
}

#[test]
fn test_parse_run_verbose_levels() {
    for (flags, expected) in [
        (vec!["ferrum-edge", "run", "-v"], 1),
        (vec!["ferrum-edge", "run", "-vv"], 2),
        (vec!["ferrum-edge", "run", "-vvv"], 3),
        (vec!["ferrum-edge", "run", "--verbose", "--verbose"], 2),
    ] {
        let cli = Cli::try_parse_from(flags).unwrap();
        match cli.command {
            Some(Command::Run(args)) => assert_eq!(args.verbose, expected),
            _ => panic!("Expected Run command"),
        }
    }
}

#[test]
fn test_parse_validate_with_spec() {
    let cli =
        Cli::try_parse_from(["ferrum-edge", "validate", "--spec", "/path/to/config.yaml"]).unwrap();
    match cli.command {
        Some(Command::Validate(args)) => {
            assert_eq!(args.spec.unwrap().to_str().unwrap(), "/path/to/config.yaml");
            assert!(args.settings.is_none());
            assert!(args.mode.is_none());
            assert_eq!(args.verbose, 0);
            assert!(!args.allow_empty_namespace);
        }
        _ => panic!("Expected Validate command"),
    }
}

#[test]
fn test_parse_validate_with_mode_and_spec() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "validate",
        "-m",
        "file",
        "-c",
        "/path/to/config.yaml",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Validate(args)) => {
            assert_eq!(args.mode.as_deref(), Some("file"));
            assert_eq!(args.spec.unwrap().to_str().unwrap(), "/path/to/config.yaml");
            assert_eq!(args.verbose, 0);
        }
        _ => panic!("Expected Validate command"),
    }
}

#[test]
fn test_parse_validate_with_mode_verbose() {
    let cli = Cli::try_parse_from(["ferrum-edge", "validate", "-m", "file", "-vv"]).unwrap();
    match cli.command {
        Some(Command::Validate(args)) => {
            assert_eq!(args.mode.as_deref(), Some("file"));
            assert_eq!(args.verbose, 2);
        }
        _ => panic!("Expected Validate command"),
    }
}

#[test]
fn test_parse_validate_allow_empty_namespace() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "validate",
        "--allow-empty-namespace",
        "-m",
        "file",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Validate(args)) => {
            assert!(args.allow_empty_namespace);
            assert_eq!(args.mode.as_deref(), Some("file"));
        }
        _ => panic!("Expected Validate command"),
    }
}

#[test]
fn test_parse_validate_short_flags() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "validate",
        "-s",
        "f.conf",
        "-c",
        "r.yaml",
        "-m",
        "cp",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Validate(args)) => {
            assert_eq!(args.settings.unwrap().to_str().unwrap(), "f.conf");
            assert_eq!(args.spec.unwrap().to_str().unwrap(), "r.yaml");
            assert_eq!(args.mode.as_deref(), Some("cp"));
        }
        _ => panic!("Expected Validate command"),
    }
}

#[test]
fn test_parse_validate_verbose_levels() {
    for (flags, expected) in [
        (vec!["ferrum-edge", "validate", "-v"], 1),
        (vec!["ferrum-edge", "validate", "-vv"], 2),
        (vec!["ferrum-edge", "validate", "-vvv"], 3),
        (vec!["ferrum-edge", "validate", "--verbose", "--verbose"], 2),
    ] {
        let cli = Cli::try_parse_from(flags).unwrap();
        match cli.command {
            Some(Command::Validate(args)) => assert_eq!(args.verbose, expected),
            _ => panic!("Expected Validate command"),
        }
    }
}

#[test]
fn test_parse_reload_with_pid() {
    let cli = Cli::try_parse_from(["ferrum-edge", "reload", "--pid", "42195"]).unwrap();
    match cli.command {
        Some(Command::Reload(args)) => assert_eq!(args.pid, Some(42195)),
        _ => panic!("Expected Reload command"),
    }
}

#[test]
fn test_parse_reload_no_pid() {
    let cli = Cli::try_parse_from(["ferrum-edge", "reload"]).unwrap();
    match cli.command {
        Some(Command::Reload(args)) => assert!(args.pid.is_none()),
        _ => panic!("Expected Reload command"),
    }
}

#[test]
fn test_parse_ambient_udp_preflight_defaults() {
    let cli = Cli::try_parse_from(["ferrum-edge", "ambient-udp-preflight"]).unwrap();
    match cli.command {
        Some(Command::AmbientUdpPreflight(args)) => {
            assert!(args.settings.is_none());
            assert_eq!(args.timeout_seconds, 300);
            assert_eq!(args.verbose, 0);
        }
        _ => panic!("Expected AmbientUdpPreflight command"),
    }
}

#[test]
fn test_parse_ambient_udp_preflight_settings_and_verbose() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "ambient-udp-preflight",
        "--settings",
        "/etc/ferrum.conf",
        "--timeout-seconds",
        "45",
        "-vv",
    ])
    .unwrap();
    match cli.command {
        Some(Command::AmbientUdpPreflight(args)) => {
            assert_eq!(
                args.settings.as_deref().and_then(std::path::Path::to_str),
                Some("/etc/ferrum.conf")
            );
            assert_eq!(args.timeout_seconds, 45);
            assert_eq!(args.verbose, 2);
        }
        _ => panic!("Expected AmbientUdpPreflight command"),
    }
}

// ── gateway_pids_from_procfs tests (issue #7577) ─────────────────────────────

/// Write a fake `<root>/<entry>/comm` holding `comm` exactly.
fn write_fake_proc_entry(root: &Path, entry: &str, comm: &str) {
    let dir = root.join(entry);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("comm"), comm).unwrap();
}

/// Give a fake process its NUL-separated `cmdline`.
fn write_fake_cmdline(root: &Path, entry: &str, args: &[&str]) {
    let mut cmdline = Vec::new();
    for arg in args {
        cmdline.extend_from_slice(arg.as_bytes());
        cmdline.push(0);
    }
    std::fs::write(root.join(entry).join("cmdline"), cmdline).unwrap();
}

#[test]
fn test_gateway_pids_from_procfs_skips_concurrent_cli_invocations() {
    // The image HEALTHCHECK runs `ferrum-edge health` every 30 s; a reload
    // overlapping it must still find exactly the gateway.
    let root = TempDir::new().unwrap();
    write_fake_proc_entry(root.path(), "1", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "1", &["/app/ferrum-edge", "run"]);
    // Non-serving invocations, as the CLI's own parser reads them.
    let cli_only: [(&str, &[&str]); 16] = [
        ("30", &["health"]),
        ("31", &["health", "--live"]),
        ("32", &["version"]),
        ("33", &["validate"]),
        ("34", &["reload"]),
        ("35", &["help"]),
        ("36", &["--help"]),
        ("37", &["--version"]),
        ("38", &["run", "--help"]),
        ("39", &["run", "-s", "x.conf", "-h"]),
        // Short-flag clusters that include help.
        ("43", &["run", "-vh"]),
        ("44", &["run", "-hv"]),
        // No arguments: clap prints help and exits.
        ("45", &[]),
        // Known non-serving subcommands whose options fail to parse, still
        // writing clap's error.
        ("47", &["health", "--port", "invalid"]),
        ("48", &["reload", "--pid", "x"]),
        ("49", &["help", "no-such-subcommand"]),
    ];
    for (pid, args) in cli_only {
        let mut argv = vec!["/app/ferrum-edge"];
        argv.extend_from_slice(args);
        write_fake_proc_entry(root.path(), pid, "ferrum-edge\n");
        write_fake_cmdline(root.path(), pid, &argv);
    }
    // A gateway whose later arguments merely mention a subcommand or help.
    write_fake_proc_entry(root.path(), "40", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "40", &["ferrum-edge", "run", "-s", "health"]);
    write_fake_proc_entry(root.path(), "42", "ferrum-edge\n");
    write_fake_cmdline(
        root.path(),
        "42",
        &["ferrum-edge", "run", "-s", "/etc/help/--help.conf"],
    );
    // `-svh` attaches `vh` as the settings path: a real `run`.
    write_fake_proc_entry(root.path(), "46", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "46", &["ferrum-edge", "run", "-svh"]);
    // A cmdline that exists but cannot be read (a directory here, standing in
    // for a permission error): kept, since ambiguity is safer than a wrong pick.
    write_fake_proc_entry(root.path(), "41", "ferrum-edge\n");
    std::fs::create_dir(root.path().join("41").join("cmdline")).unwrap();

    let pids = gateway_pids_from_procfs(root.path()).unwrap();
    assert_eq!(pids, vec![1, 40, 41, 42, 46]);
}

#[test]
fn test_gateway_pids_from_procfs_skips_exited_processes() {
    // A health probe that already exited but is not yet reaped is a zombie:
    // Linux keeps its `comm` and serves an empty `cmdline`. One that vanished
    // between the `comm` and `cmdline` reads has no `cmdline` at all. Neither
    // may make the reload ambiguous.
    let root = TempDir::new().unwrap();
    write_fake_proc_entry(root.path(), "1", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "1", &["/app/ferrum-edge", "run"]);
    write_fake_proc_entry(root.path(), "53", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "53", &[]);
    write_fake_proc_entry(root.path(), "54", "ferrum-edge\n");

    let pids = gateway_pids_from_procfs(root.path()).unwrap();
    assert_eq!(pids, vec![1]);
    assert_eq!(select_gateway_pid(pids, 60).unwrap(), 1);
}

#[test]
fn test_procfs_cmdline_read_errors_classify_exited_processes() {
    // ENOENT: reaped before `cmdline` was opened. ESRCH: reaped after it was
    // opened but before it was read. Both are gone, never candidates.
    let not_found: std::io::Result<Vec<u8>> =
        Err(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert!(!procfs_cmdline_is_gateway_candidate(&not_found));
    #[cfg(unix)]
    {
        let esrch: std::io::Result<Vec<u8>> = Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        assert!(!procfs_cmdline_is_gateway_candidate(&esrch));
    }
    // Any other read failure keeps the process.
    let denied: std::io::Result<Vec<u8>> =
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    assert!(procfs_cmdline_is_gateway_candidate(&denied));
    // Zombie: empty cmdline.
    assert!(!procfs_cmdline_is_gateway_candidate(&Ok(Vec::new())));
    assert!(procfs_cmdline_is_gateway_candidate(&Ok(
        b"/app/ferrum-edge\0run\0".to_vec()
    )));
    // Bare argv0: clap prints help and exits.
    assert!(!procfs_cmdline_is_gateway_candidate(&Ok(
        b"/app/ferrum-edge\0".to_vec()
    )));
    assert!(!procfs_cmdline_is_gateway_candidate(&Ok(
        b"/app/ferrum-edge\0help\0".to_vec()
    )));
    // A command line this build cannot parse (another build's flags) is kept.
    assert!(procfs_cmdline_is_gateway_candidate(&Ok(
        b"/app/ferrum-edge\0run\0--flag-from-another-build\0".to_vec()
    )));
    // ... as is an unknown subcommand, which another build could serve with.
    assert!(procfs_cmdline_is_gateway_candidate(&Ok(
        b"/app/ferrum-edge\0serve-from-another-build\0".to_vec()
    )));
}

#[cfg(unix)]
#[test]
fn test_gateway_pids_from_pgrep_output_separates_no_match_from_failure() {
    use ferrum_edge::_test_support::reload_gateway_pids_from_pgrep_output_for_test as gateway_pids_from_pgrep_output;
    use std::os::unix::process::ExitStatusExt;
    // Raw wait statuses: exit code N is `N << 8`, a signal is its number.
    let exited = |code: i32| std::process::ExitStatus::from_raw(code << 8);

    assert_eq!(
        gateway_pids_from_pgrep_output(exited(0), b"1\n42\n").unwrap(),
        vec![1, 42]
    );
    assert!(
        gateway_pids_from_pgrep_output(exited(1), b"")
            .unwrap()
            .is_empty(),
        "exit 1 is pgrep's no-match result"
    );
    for status in [exited(2), exited(3), std::process::ExitStatus::from_raw(9)] {
        let error = gateway_pids_from_pgrep_output(status, b"").unwrap_err();
        assert!(
            error.contains("pgrep could not search") && error.contains("--pid"),
            "{status}: {error}"
        );
    }
    let error = gateway_pids_from_pgrep_output(exited(0), b"abc\n").unwrap_err();
    assert!(
        error.contains("non-numeric") && error.contains("--pid"),
        "{error}"
    );
}

#[test]
fn test_gateway_pids_from_procfs_matches_exact_process_name() {
    let root = TempDir::new().unwrap();
    // The kernel writes `comm` with a trailing newline.
    write_fake_proc_entry(root.path(), "1", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "1", &["/app/ferrum-edge", "run"]);
    write_fake_proc_entry(root.path(), "42", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "42", &["ferrum-edge", "run"]);
    // Neighbours that `pgrep -x ferrum-edge` would not match either, each with
    // a live gateway-like command line so only the name check excludes them.
    for (pid, name) in [("7", "ferrum-edge-x\n"), ("8", "ferrum\n"), ("9", "sh\n")] {
        write_fake_proc_entry(root.path(), pid, name);
        write_fake_cmdline(root.path(), pid, &["/app/ferrum-edge", "run"]);
    }
    // Non-PID entries (`self`, `sys`, ...) are not processes.
    write_fake_proc_entry(root.path(), "self", "ferrum-edge\n");
    // A process that exited between readdir and the `comm` read.
    std::fs::create_dir_all(root.path().join("99")).unwrap();
    std::fs::write(root.path().join("uptime"), "1.0 1.0\n").unwrap();

    let pids = gateway_pids_from_procfs(root.path()).unwrap();
    assert_eq!(pids, vec![1, 42]);
}

#[test]
fn test_gateway_pids_from_procfs_feeds_single_gateway_selection() {
    // The distroless image shape: the gateway is PID 1 and the reload CLI is a
    // second `ferrum-edge` process. Selection must pick PID 1.
    let root = TempDir::new().unwrap();
    write_fake_proc_entry(root.path(), "1", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "1", &["/app/ferrum-edge", "run"]);
    write_fake_proc_entry(root.path(), "17", "ferrum-edge\n");
    write_fake_cmdline(root.path(), "17", &["/app/ferrum-edge", "reload"]);
    let pids = gateway_pids_from_procfs(root.path()).unwrap();
    assert_eq!(select_gateway_pid(pids, 17).unwrap(), 1);
}

#[test]
fn test_gateway_pids_from_procfs_unlistable_root_is_an_error() {
    let root = TempDir::new().unwrap();
    assert!(gateway_pids_from_procfs(&root.path().join("missing")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn test_gateway_pids_from_real_procfs_lists_only_named_processes() {
    // The test binary is not named `ferrum-edge`, so the real /proc scan must
    // succeed and must not report this process.
    let pids = gateway_pids_from_procfs(Path::new("/proc")).unwrap();
    assert!(!pids.contains(&std::process::id()));
}

// ── select_gateway_pid tests ─────────────────────────────────────────────────

#[test]
fn test_select_gateway_pid_only_self_returns_not_found() {
    let self_pid = 12345;
    let result = select_gateway_pid(vec![self_pid], self_pid);
    assert!(result.is_err());
    let msg = result.unwrap_err();
    assert!(
        msg.contains("No running ferrum-edge process"),
        "expected 'no process' error, got: {msg}"
    );
}

#[test]
fn test_select_gateway_pid_one_gateway_plus_self_returns_gateway() {
    let self_pid = 12345;
    let gw_pid = 999;
    let result = select_gateway_pid(vec![gw_pid, self_pid], self_pid);
    assert_eq!(result.unwrap(), gw_pid);
}

#[test]
fn test_select_gateway_pid_two_gateways_plus_self_returns_error() {
    let self_pid = 12345;
    let a = 100;
    let b = 200;
    let result = select_gateway_pid(vec![a, b, self_pid], self_pid);
    assert!(result.is_err());
    let msg = result.unwrap_err();
    assert!(
        msg.contains("Found 2 ferrum-edge processes"),
        "expected 'found 2' error, got: {msg}"
    );
    assert!(msg.contains("100"), "error should list PID 100: {msg}");
    assert!(msg.contains("200"), "error should list PID 200: {msg}");
    assert!(
        !msg.contains("12345"),
        "error must not list the self PID: {msg}"
    );
}

#[test]
fn test_select_gateway_pid_empty_returns_not_found() {
    let self_pid = 12345;
    let result = select_gateway_pid(vec![], self_pid);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .contains("No running ferrum-edge process")
    );
}

#[test]
fn test_select_gateway_pid_two_gateways_without_self_returns_error() {
    let self_pid = 12345;
    let a = 100;
    let b = 200;
    let result = select_gateway_pid(vec![a, b], self_pid);
    assert!(result.is_err());
    let msg = result.unwrap_err();
    assert!(msg.contains("Found 2 ferrum-edge processes"), "got: {msg}");
}

#[test]
fn test_select_gateway_pid_self_not_in_list_returns_gateway() {
    let self_pid = 12345;
    let gw_pid = 999;
    let result = select_gateway_pid(vec![gw_pid], self_pid);
    assert_eq!(result.unwrap(), gw_pid);
}

#[test]
fn test_select_gateway_pid_excludes_self_from_many() {
    let self_pid = 12345;
    let gw_pid = 999;
    let result = select_gateway_pid(vec![gw_pid, self_pid, self_pid], self_pid);
    assert_eq!(result.unwrap(), gw_pid);
}

#[test]
fn test_parse_unknown_subcommand_fails() {
    let result = Cli::try_parse_from(["ferrum-edge", "start"]);
    assert!(result.is_err());
}

// ── health --live parsing ───────────────────────────────────────────────────

#[test]
fn test_parse_health_defaults_to_readiness() {
    let cli = Cli::try_parse_from(["ferrum-edge", "health"]).unwrap();
    match cli.command {
        Some(Command::Health(args)) => {
            assert!(!args.live, "health without --live must probe readiness");
            assert!(!args.tls);
            assert!(args.port.is_none());
        }
        _ => panic!("Expected Health command"),
    }
}

#[test]
fn test_parse_health_live_flag() {
    let cli = Cli::try_parse_from(["ferrum-edge", "health", "--live"]).unwrap();
    match cli.command {
        Some(Command::Health(args)) => assert!(args.live, "--live must select liveness probe"),
        _ => panic!("Expected Health command"),
    }
}

#[test]
fn test_parse_health_live_with_port_and_host() {
    let cli = Cli::try_parse_from([
        "ferrum-edge",
        "health",
        "--live",
        "-p",
        "9001",
        "--host",
        "127.0.0.1",
    ])
    .unwrap();
    match cli.command {
        Some(Command::Health(args)) => {
            assert!(args.live);
            assert_eq!(args.port, Some(9001));
            assert_eq!(args.host.as_deref(), Some("127.0.0.1"));
        }
        _ => panic!("Expected Health command"),
    }
}

// ── Smart path resolution tests ─────────────────────────────────────────────

#[test]
fn test_resolve_settings_explicit_absolute_path() {
    let result = resolve_settings_path(Some(Path::new("/explicit/ferrum.conf")));
    assert_eq!(result.unwrap().to_str().unwrap(), "/explicit/ferrum.conf");
}

#[test]
fn test_resolve_settings_explicit_relative_path() {
    let result = resolve_settings_path(Some(Path::new("relative/ferrum.conf")));
    let resolved = result.unwrap();
    // Should be resolved against CWD
    assert!(resolved.is_absolute());
    assert!(resolved.to_str().unwrap().ends_with("relative/ferrum.conf"));
}

#[test]
fn test_resolve_settings_respects_env_var() {
    // When FERRUM_CONF_PATH is set, smart defaults should not override it.
    with_env_vars(&[("FERRUM_CONF_PATH", "/env/ferrum.conf")], || {
        let result = resolve_settings_path(None);
        assert!(result.is_none());
    });
}

#[test]
fn test_resolve_settings_finds_local_file() {
    without_env_vars(&["FERRUM_CONF_PATH"], || {
        // The repo has a ./ferrum.conf in the project root, so this should find it.
        let result = resolve_settings_path(None);
        if Path::new("./ferrum.conf").exists() {
            assert!(result.is_some());
        }
    });
}

#[test]
fn test_resolve_spec_explicit_absolute_path() {
    let result = resolve_spec_path(Some(Path::new("/etc/ferrum/resources.yaml")));
    assert_eq!(
        result.unwrap().to_str().unwrap(),
        "/etc/ferrum/resources.yaml"
    );
}

#[test]
fn test_resolve_spec_respects_env_var() {
    with_env_vars(&[("FERRUM_FILE_CONFIG_PATH", "/env/config.yaml")], || {
        let result = resolve_spec_path(None);
        assert!(result.is_none());
    });
}

#[test]
fn test_resolve_spec_searches_candidates() {
    // Create a temp dir with a resources.yaml file and run from there.
    let temp_dir = TempDir::new().unwrap();
    let spec_path = temp_dir.path().join("resources.yaml");
    std::fs::write(
        &spec_path,
        "proxies: []\nconsumers: []\nplugin_configs: []\n",
    )
    .unwrap();

    without_env_vars(&["FERRUM_FILE_CONFIG_PATH"], || {
        // The CWD won't have resources.yaml (unless the repo does), but this verifies
        // the function doesn't panic and returns None when no candidates exist.
        let result = resolve_spec_path(None);
        // We can't guarantee what the test CWD contains, just that it doesn't crash.
        let _ = result;
    });
}

#[test]
fn test_resolve_spec_no_candidates_returns_none() {
    without_env_vars(&["FERRUM_FILE_CONFIG_PATH"], || {
        // With no env var and likely no ./resources.yaml etc., should return None
        // (unless the repo happens to have one, in which case it returns Some).
        let result = resolve_spec_path(None);
        // Either way, no panic
        let _ = result;
    });
}

// ── apply_run_overrides tests ───────────────────────────────────────────────

#[test]
fn test_apply_run_overrides_sets_mode() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let args = RunArgs {
                settings: None,
                spec: None,
                mode: Some("database".to_string()),
                verbose: 0,
                fips_mode: None,
            };
            ferrum_edge::cli::apply_run_overrides(&args);
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "database");
            // Cleanup
            unsafe { std::env::remove_var("FERRUM_MODE") };
        },
    );
}

#[test]
fn test_apply_run_overrides_verbose_levels() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            for (level, expected) in [(1, "info"), (2, "debug"), (3, "trace"), (4, "trace")] {
                let args = RunArgs {
                    settings: None,
                    spec: None,
                    mode: Some("file".to_string()),
                    verbose: level,
                    fips_mode: None,
                };
                ferrum_edge::cli::apply_run_overrides(&args);
                assert_eq!(std::env::var("FERRUM_LOG_LEVEL").unwrap(), expected);
                unsafe {
                    std::env::remove_var("FERRUM_LOG_LEVEL");
                    std::env::remove_var("FERRUM_MODE");
                };
            }
        },
    );
}

#[test]
fn test_apply_run_overrides_no_verbose_does_not_set_log_level() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let args = RunArgs {
                settings: None,
                spec: None,
                mode: Some("file".to_string()),
                verbose: 0,
                fips_mode: None,
            };
            ferrum_edge::cli::apply_run_overrides(&args);
            assert!(std::env::var("FERRUM_LOG_LEVEL").is_err());
            unsafe { std::env::remove_var("FERRUM_MODE") };
        },
    );
}

/// Point `FERRUM_CONF_PATH` at a real, value-free settings file so
/// `ConfFile::load()` inside `infer_file_mode()` yields an empty settings file.
///
/// Without this the inference tests would consult whatever `./ferrum.conf` the
/// test process happens to sit next to, which is the repository's own operator
/// template — a file that could start declaring `FERRUM_MODE` at any time.
///
/// The pinned file must EXIST. Since issue #3776 an explicitly configured
/// `FERRUM_CONF_PATH` that is absent is a fail-closed load *error*, and
/// `ConfFile::load()` memoizes its outcome — accepted snapshot **or** sticky
/// error — into the process-wide `CONF_FILE_CACHE` for the rest of the test
/// binary. Pinning an absent path would therefore let whichever inference test
/// happens to reach the cache first pin an `Err`, which
/// `EnvConfig::from_env()` propagates verbatim: every later
/// `EnvConfig::from_env().unwrap()` in this binary would then panic. An empty
/// accepted snapshot is indistinguishable from the all-commented repository
/// template, so it is safe for every other test in the binary to observe.
fn pin_empty_conf_file(temp_dir: &TempDir) {
    let empty = temp_dir.path().join("empty-ferrum.conf");
    std::fs::write(&empty, "# no settings configured\n").unwrap();
    unsafe { std::env::set_var("FERRUM_CONF_PATH", &empty) };
}

/// The settings path the inference tests pin must satisfy the fail-closed load
/// contract on its own.
///
/// `infer_file_mode()` reaches `ConfFile::load()`, which memoizes its outcome
/// into the process-wide `CONF_FILE_CACHE` — and since issue #3776 that cache
/// holds a `Result`, so a pinned path that cannot load caches a *sticky error*
/// which `EnvConfig::from_env()` propagates to every later test in this binary.
/// Exercise the production selection rule against the pinned value so a helper
/// that regresses back to an absent path fails here rather than as a remote
/// panic in an unrelated `EnvConfig::from_env().unwrap()`.
#[test]
fn pinned_inference_settings_path_loads_and_cannot_poison_the_process_cache() {
    without_env_vars(&["FERRUM_CONF_PATH"], || {
        let temp_dir = TempDir::new().unwrap();
        pin_empty_conf_file(&temp_dir);
        let configured = std::env::var("FERRUM_CONF_PATH").expect("helper pins the settings path");

        let (path, absent_ok) =
            ferrum_edge::config::conf_file::conf_path_selection(Some(configured.as_str()));
        assert_eq!(path, std::path::PathBuf::from(&configured));
        assert!(
            !absent_ok,
            "an explicit FERRUM_CONF_PATH stays fail-closed, so the pinned file must exist"
        );

        let conf = ferrum_edge::config::conf_file::ConfFile::load_from_path(&path, absent_ok)
            .expect("the pinned inference settings file must load without a sticky error");
        assert!(
            conf.is_empty(),
            "the pinned file must declare no values so it cannot supply FERRUM_MODE"
        );
        assert!(conf.get("FERRUM_MODE").is_none());
    });
}

fn write_non_file_conf(path: &Path, mode: &str) {
    std::fs::write(
        path,
        format!(
            "FERRUM_MODE = {mode}\n\
             FERRUM_DB_TYPE = sqlite\n\
             FERRUM_DB_URL = sqlite::memory:\n\
             FERRUM_ADMIN_JWT_SECRET = fixture-admin-jwt-secret-not-a-real-credential\n"
        ),
    )
    .unwrap();
}

fn write_empty_resources(path: &Path) {
    std::fs::write(
        path,
        "version: \"1\"\nproxies: []\nconsumers: []\nplugin_configs: []\n",
    )
    .unwrap();
}

/// Mode inference is no longer part of `apply_*_overrides`; it is a separate,
/// explicitly-ordered step that `main()` runs *after* startup secret
/// resolution. See `cli::infer_file_mode`.
#[test]
fn test_infer_file_mode_from_spec_path() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = RunArgs {
                settings: None,
                spec: Some("/tmp/some-spec.yaml".into()),
                mode: None,
                verbose: 0,
                fips_mode: None,
            };
            ferrum_edge::cli::apply_run_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_FILE_CONFIG_PATH").unwrap(),
                "/tmp/some-spec.yaml"
            );
            // Applying overrides alone must NOT materialize a mode: doing so
            // before secret resolution is what created a synthetic second
            // source for a `FERRUM_MODE_*` deployment.
            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "overrides must not synthesize a mode before secret resolution"
            );

            ferrum_edge::cli::infer_file_mode();
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
        },
    );
}

#[test]
fn test_apply_run_overrides_explicit_mode_not_overridden_by_spec() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = RunArgs {
                settings: None,
                spec: Some("/tmp/spec.yaml".into()),
                mode: Some("database".to_string()),
                verbose: 0,
                fips_mode: None,
            };
            ferrum_edge::cli::apply_run_overrides(&args);
            ferrum_edge::cli::infer_file_mode();
            // Mode should remain "database", not inferred to "file"
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "database");
        },
    );
}

/// A mode already present in the environment — which is where startup secret
/// resolution materializes `FERRUM_MODE_FILE`/`_VAULT`/`_AWS`/`_AZURE`/`_GCP`
/// before this runs — is an explicit env source and outranks the smart default,
/// even with a spec path configured.
#[test]
fn test_infer_file_mode_yields_to_resolved_mode_env_var() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            unsafe {
                std::env::set_var("FERRUM_MODE", "database");
                std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/tmp/spec.yaml");
            }

            ferrum_edge::cli::infer_file_mode();

            assert_eq!(
                std::env::var("FERRUM_MODE").unwrap(),
                "database",
                "an externally resolved FERRUM_MODE must not be downgraded to the smart default"
            );
        },
    );
}

/// `ferrum.conf` sits above smart defaults in `CLI > env > conf file > smart
/// defaults > hardcoded`. Materializing `FERRUM_MODE=file` as an env var would
/// invert that, because `EnvConfig` gives the environment precedence over the
/// settings file.
#[test]
fn test_infer_file_mode_yields_to_conf_file_mode() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            unsafe { std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/tmp/spec.yaml") };

            ferrum_edge::cli::infer_file_mode_from_conf(Some("database"), None);

            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "a configured conf-file mode must not be overridden by the file-mode smart default"
            );
        },
    );
}

/// A blank `FERRUM_MODE` in the settings file is not a configured mode, so the
/// smart default still applies rather than falling through to a parse error.
#[test]
fn test_infer_file_mode_treats_blank_conf_mode_as_unset() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            let conf_path = temp_dir.path().join("ferrum.conf");
            std::fs::write(&conf_path, "FERRUM_MODE = \"\"\n").unwrap();
            unsafe {
                std::env::set_var("FERRUM_CONF_PATH", &conf_path);
                std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/tmp/spec.yaml");
            }

            ferrum_edge::cli::infer_file_mode_from_conf(Some(""), None);

            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
        },
    );
}

/// An exported but empty `FERRUM_MODE=` is not a configured mode either: the
/// spec-path smart default still selects file mode. Before the fix the blank
/// variable counted as set, inference was skipped, and startup failed with
/// "FERRUM_MODE is not set".
#[test]
fn test_infer_file_mode_treats_blank_env_mode_as_unset() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            for blank in ["", "  "] {
                unsafe {
                    std::env::set_var("FERRUM_MODE", blank);
                    std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/tmp/spec.yaml");
                }

                ferrum_edge::cli::infer_file_mode_from_conf(None, None);

                assert_eq!(
                    std::env::var("FERRUM_MODE").unwrap(),
                    "file",
                    "FERRUM_MODE={blank:?}"
                );
            }
        },
    );
}

/// An explicit `--mode` must name a mode: a blank flag is refused at parse
/// time rather than overwriting an exported mode with a value that now reads
/// as unset.
#[test]
fn test_blank_mode_flag_is_refused() {
    for subcommand in ["run", "validate"] {
        for blank in ["", " ", "\t"] {
            assert!(
                Cli::try_parse_from(["ferrum-edge", subcommand, "--mode", blank]).is_err(),
                "{subcommand} --mode {blank:?} must be refused"
            );
        }
        assert!(Cli::try_parse_from(["ferrum-edge", subcommand, "--mode", "file"]).is_ok());
    }
}

/// A blank exported `FERRUM_MODE` does not hide the settings file's mode from
/// the smart default either: the conf-file mode still wins.
#[test]
fn test_infer_file_mode_blank_env_mode_yields_to_conf_file_mode() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            unsafe {
                std::env::set_var("FERRUM_MODE", "");
                std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/tmp/spec.yaml");
            }

            ferrum_edge::cli::infer_file_mode_from_conf(Some("database"), None);

            assert_eq!(
                std::env::var("FERRUM_MODE").unwrap(),
                "",
                "the conf-file mode must not be overridden by the file-mode smart default"
            );
        },
    );
}

/// A `FERRUM_FILE_CONFIG_PATH` set only in the settings file selects file mode
/// too: the seam the tests drive is the implementation `infer_file_mode()` runs.
#[test]
fn test_infer_file_mode_honors_conf_file_spec_path() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            ferrum_edge::cli::infer_file_mode_from_conf(None, Some("/tmp/spec.yaml"));

            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
            assert!(
                std::env::var("FERRUM_FILE_CONFIG_PATH").is_err(),
                "a settings-file spec path must not be replaced by discovery"
            );
        },
    );
}

/// Explicit `--spec` installs the resources path but must not promote file mode
/// over a non-file `FERRUM_MODE` in the selected settings file (`run` path).
#[test]
fn test_run_explicit_spec_does_not_override_conf_file_mode() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            let conf_path = temp_dir.path().join("ferrum.conf");
            let spec_path = temp_dir.path().join("resources.yaml");
            write_non_file_conf(&conf_path, "database");
            write_empty_resources(&spec_path);

            let args = RunArgs {
                settings: Some(conf_path.clone()),
                spec: Some(spec_path.clone()),
                mode: None,
                verbose: 0,
                fips_mode: None,
            };
            ferrum_edge::cli::apply_run_overrides(&args);
            assert!(
                std::env::var("FERRUM_FILE_CONFIG_PATH")
                    .unwrap()
                    .ends_with("resources.yaml"),
                "explicit --spec must install FERRUM_FILE_CONFIG_PATH"
            );
            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "overrides must not synthesize a mode before inference"
            );

            ferrum_edge::cli::infer_file_mode_from_conf(Some("database"), None);

            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "explicit --spec must not promote file mode over ferrum.conf FERRUM_MODE=database"
            );
        },
    );
}

/// Same `--spec` / conf-mode contract on the `validate` override path.
#[test]
fn test_validate_explicit_spec_does_not_override_conf_file_mode() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            let conf_path = temp_dir.path().join("ferrum.conf");
            let spec_path = temp_dir.path().join("resources.yaml");
            write_non_file_conf(&conf_path, "cp");
            write_empty_resources(&spec_path);

            let args = ValidateArgs {
                settings: Some(conf_path),
                spec: Some(spec_path),
                mode: None,
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            ferrum_edge::cli::infer_file_mode_from_conf(Some("cp"), None);

            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "explicit --spec must not promote file mode over ferrum.conf FERRUM_MODE=cp"
            );
            assert!(
                std::env::var("FERRUM_FILE_CONFIG_PATH")
                    .unwrap()
                    .ends_with("resources.yaml"),
                "explicit --spec must still install the resources path"
            );
        },
    );
}

// ── apply_validate_overrides tests ──────────────────────────────────────────

#[test]
fn test_apply_validate_overrides_sets_spec_path() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = ValidateArgs {
                settings: None,
                spec: Some("/etc/ferrum/config.yaml".into()),
                mode: None,
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_FILE_CONFIG_PATH").unwrap(),
                "/etc/ferrum/config.yaml"
            );
            ferrum_edge::cli::infer_file_mode();
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
        },
    );
}

#[test]
fn test_apply_validate_overrides_sets_mode() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = ValidateArgs {
                settings: None,
                spec: None,
                mode: Some("file".to_string()),
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
        },
    );
}

#[test]
fn test_apply_validate_overrides_explicit_mode_not_overridden_by_spec() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = ValidateArgs {
                settings: None,
                spec: Some("/tmp/spec.yaml".into()),
                mode: Some("database".to_string()),
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            ferrum_edge::cli::infer_file_mode();
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "database");
        },
    );
}

#[test]
fn test_apply_validate_overrides_verbose_levels() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            for (level, expected) in [(1, "info"), (2, "debug"), (3, "trace"), (4, "trace")] {
                let args = ValidateArgs {
                    settings: None,
                    spec: None,
                    mode: Some("file".to_string()),
                    verbose: level,
                    fips_mode: None,
                    allow_empty_namespace: false,
                    backup: None,
                };
                ferrum_edge::cli::apply_validate_overrides(&args);
                assert_eq!(std::env::var("FERRUM_LOG_LEVEL").unwrap(), expected);
                unsafe {
                    std::env::remove_var("FERRUM_LOG_LEVEL");
                    std::env::remove_var("FERRUM_MODE");
                };
            }
        },
    );
}

#[test]
fn test_apply_validate_overrides_no_verbose_does_not_set_log_level() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let args = ValidateArgs {
                settings: None,
                spec: None,
                mode: Some("file".to_string()),
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert!(std::env::var("FERRUM_LOG_LEVEL").is_err());
        },
    );
}

#[test]
fn test_validate_mode_and_spec_sets_env_before_infer() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            let temp_dir = TempDir::new().unwrap();
            pin_empty_conf_file(&temp_dir);
            let args = ValidateArgs {
                settings: None,
                spec: Some("/tmp/config.yaml".into()),
                mode: Some("file".to_string()),
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_FILE_CONFIG_PATH").unwrap(),
                "/tmp/config.yaml"
            );
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
            ferrum_edge::cli::infer_file_mode();
            assert_eq!(std::env::var("FERRUM_MODE").unwrap(), "file");
        },
    );
}

#[test]
fn test_apply_validate_overrides_mode_wins_over_env() {
    without_env_vars(
        &["FERRUM_MODE", "FERRUM_CONF_PATH", "FERRUM_FILE_CONFIG_PATH"],
        || {
            // Seed a lower-precedence env value, then apply CLI `-m`.
            unsafe { std::env::set_var("FERRUM_MODE", "database") };
            let args = ValidateArgs {
                settings: None,
                spec: None,
                mode: Some("file".to_string()),
                verbose: 0,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_MODE").unwrap(),
                "file",
                "CLI -m must overwrite a pre-existing FERRUM_MODE env value"
            );
            unsafe { std::env::remove_var("FERRUM_MODE") };
        },
    );
}

#[test]
fn test_apply_validate_overrides_verbose_wins_over_env() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            unsafe { std::env::set_var("FERRUM_LOG_LEVEL", "error") };
            let args = ValidateArgs {
                settings: None,
                spec: None,
                mode: None,
                verbose: 2,
                fips_mode: None,
                allow_empty_namespace: false,
                backup: None,
            };
            ferrum_edge::cli::apply_validate_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_LOG_LEVEL").unwrap(),
                "debug",
                "CLI -vv must overwrite a pre-existing FERRUM_LOG_LEVEL env value"
            );
            unsafe { std::env::remove_var("FERRUM_LOG_LEVEL") };
        },
    );
}

// ── apply_ambient_udp_preflight_overrides tests ─────────────────────────────

#[test]
fn test_apply_ambient_udp_preflight_overrides_sets_settings_path() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let args = AmbientUdpPreflightArgs {
                settings: Some("/etc/ferrum/preflight.conf".into()),
                timeout_seconds: 300,
                host_proc_root: None,
                verbose: 0,
            };
            ferrum_edge::cli::apply_ambient_udp_preflight_overrides(&args);
            assert_eq!(
                std::env::var("FERRUM_CONF_PATH").unwrap(),
                "/etc/ferrum/preflight.conf"
            );
            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "the preflight must not parse or inject a serving mode"
            );
            unsafe { std::env::remove_var("FERRUM_CONF_PATH") };
        },
    );
}

#[test]
fn test_apply_ambient_udp_preflight_overrides_verbose_levels() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            for (level, expected) in [(1, "info"), (2, "debug"), (3, "trace"), (4, "trace")] {
                let args = AmbientUdpPreflightArgs {
                    settings: None,
                    timeout_seconds: 300,
                    host_proc_root: None,
                    verbose: level,
                };
                ferrum_edge::cli::apply_ambient_udp_preflight_overrides(&args);
                assert_eq!(std::env::var("FERRUM_LOG_LEVEL").unwrap(), expected);
                unsafe {
                    std::env::remove_var("FERRUM_LOG_LEVEL");
                };
            }
        },
    );
}

#[test]
fn test_apply_ambient_udp_preflight_overrides_no_verbose_does_not_set_log_level() {
    without_env_vars(
        &[
            "FERRUM_MODE",
            "FERRUM_LOG_LEVEL",
            "FERRUM_CONF_PATH",
            "FERRUM_FILE_CONFIG_PATH",
        ],
        || {
            let args = AmbientUdpPreflightArgs {
                settings: None,
                timeout_seconds: 300,
                host_proc_root: None,
                verbose: 0,
            };
            ferrum_edge::cli::apply_ambient_udp_preflight_overrides(&args);
            assert!(std::env::var("FERRUM_LOG_LEVEL").is_err());
            assert!(
                std::env::var("FERRUM_MODE").is_err(),
                "the preflight must not inject FERRUM_MODE"
            );
        },
    );
}

// ── execute_version tests ───────────────────────────────────────────────────

#[test]
fn test_execute_version_does_not_panic() {
    // Just verify it doesn't panic — output goes to stdout which we can't easily capture
    // in a unit test without additional infrastructure.
    ferrum_edge::cli::execute_version(&VersionArgs { json: false });
    ferrum_edge::cli::execute_version(&VersionArgs { json: true });
}

// ── execute_reload tests ────────────────────────────────────────────────────

#[test]
fn test_execute_reload_invalid_pid() {
    let result = ferrum_edge::cli::execute_reload(&ReloadArgs {
        pid: Some(999_999_999),
    });
    assert!(result.is_err());
}

#[cfg(unix)]
#[test]
fn test_execute_reload_rejects_pid_zero() {
    // Must fail closed before POSIX kill: pid 0 means this process group.
    let result = ferrum_edge::cli::execute_reload(&ReloadArgs { pid: Some(0) });
    assert!(result.is_err(), "reload --pid 0 must not invoke kill");
    let msg = result.unwrap_err();
    assert!(
        msg.contains("invalid --pid 0") && msg.contains("process group"),
        "expected process-group diagnostic, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn test_execute_reload_rejects_self_pid() {
    let self_pid = std::process::id();
    let result = ferrum_edge::cli::execute_reload(&ReloadArgs {
        pid: Some(self_pid),
    });
    assert!(result.is_err(), "reload must not signal this CLI process");
    let msg = result.unwrap_err();
    assert!(
        msg.contains("invalid --pid") && msg.contains("this CLI process"),
        "expected self-PID diagnostic, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn test_execute_reload_rejects_pid_outside_pid_t() {
    let result = ferrum_edge::cli::execute_reload(&ReloadArgs {
        pid: Some(u32::MAX),
    });
    assert!(result.is_err());
    let msg = result.unwrap_err();
    assert!(
        msg.contains("invalid --pid") && msg.contains("outside the range"),
        "expected pid_t range diagnostic, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn test_parse_reload_rejects_pid_zero_at_clap() {
    let result = Cli::try_parse_from(["ferrum-edge", "reload", "--pid", "0"]);
    assert!(result.is_err(), "clap must reject the POSIX special PID 0");
}

#[cfg(unix)]
#[test]
fn test_execute_reload_no_pid_when_no_process_running() {
    // With no ferrum-edge process running, auto-detect should fail gracefully.
    let result = ferrum_edge::cli::execute_reload(&ReloadArgs { pid: None });
    // This may succeed if a ferrum-edge process happens to be running, but
    // in CI/test environments it should typically fail. Either way, no panic.
    let _ = result;
}

// ── execute_health path selection ───────────────────────────────────────────

/// Spawn a one-shot plaintext server on loopback, run `execute_health`, and
/// return the CLI result plus the captured request line.
fn run_health_against_plain_server<F>(live: bool, serve: F) -> (Result<(), String>, String)
where
    F: FnOnce(&mut std::net::TcpStream) + Send + 'static,
{
    use std::io::Read;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("loopback should be available for CLI health tests");
    let port = listener.local_addr().unwrap().port();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).into_owned();
        serve(&mut stream);
        request.lines().next().unwrap_or("").to_string()
    });

    let args = HealthArgs {
        settings: None,
        port: Some(port),
        host: Some("127.0.0.1".to_string()),
        tls: false,
        tls_no_verify: false,
        live,
    };
    let result = execute_health(&args);
    let request_line = server.join().unwrap();
    (result, request_line)
}

/// Spawn a one-shot plaintext server that replies with `response`.
fn run_health_against_response(live: bool, response: &[u8]) -> (Result<(), String>, String) {
    use std::io::Write;

    let response = response.to_vec();
    run_health_against_plain_server(live, move |stream| {
        stream.write_all(&response).unwrap();
    })
}

/// Spawn a one-shot TLS server that replies with `response` and run the health
/// command with certificate verification disabled.
fn run_health_against_tls_response(response: &[u8]) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::Arc;

    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate TLS key");
    let params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("certificate params");
    let certificate = params
        .self_signed(&key_pair)
        .expect("self-sign certificate");

    let certificate_pem = certificate.pem();
    let certificate_chain: Vec<_> = CertificateDer::pem_slice_iter(certificate_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("parse certificate");
    let key_pem = key_pair.serialize_pem();
    let private_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse private key");
    let server_config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_no_client_auth()
            .with_single_cert(certificate_chain, private_key)
            .expect("configure TLS server certificate");

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("loopback should be available for CLI health TLS tests");
    let port = listener.local_addr().unwrap().port();
    let response = response.to_vec();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection =
            rustls::ServerConnection::new(Arc::new(server_config)).expect("TLS server connection");
        let mut tls_stream = rustls::StreamOwned::new(connection, stream);
        let mut request = [0u8; 1024];
        let read = tls_stream.read(&mut request).expect("read TLS request");
        assert!(read > 0, "TLS health request must not be empty");
        tls_stream.write_all(&response).expect("write TLS response");
        tls_stream.flush().expect("flush TLS response");
    });

    let result = execute_health(&HealthArgs {
        settings: None,
        port: Some(port),
        host: Some("127.0.0.1".to_string()),
        tls: true,
        tls_no_verify: true,
        live: false,
    });
    server.join().unwrap();
    result
}

/// Spawn a one-shot HTTP server on loopback that captures the request line,
/// run `execute_health`, and return the request line the CLI sent.
fn capture_health_request_line(live: bool) -> String {
    let (result, request_line) =
        run_health_against_response(live, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    result.expect("health check against a 200 server should succeed");
    request_line
}

#[test]
fn test_execute_health_default_targets_health_endpoint() {
    let request_line = capture_health_request_line(false);
    assert!(
        request_line.starts_with("GET /health "),
        "default health check must probe readiness /health, got: {request_line}"
    );
}

#[test]
fn test_execute_health_live_targets_live_endpoint() {
    let request_line = capture_health_request_line(true);
    assert!(
        request_line.starts_with("GET /live "),
        "--live must probe liveness /live, got: {request_line}"
    );
}

// ── execute_health status-line parsing ──────────────────────────────────────

#[test]
fn test_execute_health_http10_200_succeeds() {
    let (result, _) =
        run_health_against_response(false, b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert!(result.is_ok(), "HTTP/1.0 200 must be healthy: {result:?}");
}

#[test]
fn test_execute_health_http11_200_without_reason_phrase_succeeds() {
    let (result, _) = run_health_against_response(false, b"HTTP/1.1 200\r\n\r\n");
    assert!(
        result.is_ok(),
        "HTTP/1.1 200 without a reason phrase must be healthy: {result:?}"
    );
}

#[test]
fn test_execute_health_rejects_503_with_200_ok_body() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\n\r\n200 OK",
    );
    let err = result.expect_err("503 with '200 OK' body must be unhealthy");
    assert!(
        err.contains("HTTP status 503"),
        "error should report the real status code, got: {err}"
    );
}

/// The `health` command prints its error through the startup renderer, which
/// withholds quoted spans. The numeric status must survive that rendering so
/// an operator can tell 503 from 401/404/500 (issue #7229).
#[test]
fn test_execute_health_rendered_error_keeps_numeric_status() {
    for (response, code) in [
        (
            &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"[..],
            "503",
        ),
        (
            &b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"[..],
            "401",
        ),
    ] {
        let (result, _) = run_health_against_response(false, response);
        let err = result.expect_err("a non-200 status must be unhealthy");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(err), &[]);
        assert_eq!(rendered, format!("Unhealthy: HTTP status {code}"));
    }
}

#[test]
fn test_execute_health_rejects_503_with_200_ok_header() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 503 Service Unavailable\r\nX-Status: 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    assert!(
        result.is_err(),
        "503 with '200 OK' header value must be unhealthy"
    );
}

#[test]
fn test_execute_health_rejects_non200_status() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nok",
    );
    assert!(result.is_err(), "404 must be unhealthy");
}

#[test]
fn test_execute_health_rejects_malformed_status_line() {
    let (result, _) = run_health_against_response(false, b"200 OK\r\nContent-Length: 2\r\n\r\nok");
    let err = result.expect_err("a status line missing the HTTP version must be rejected");
    assert!(
        err.contains("malformed HTTP status line"),
        "error should describe the malformed status line, got: {err}"
    );
}

#[test]
fn test_execute_health_rejects_empty_response() {
    let (result, _) = run_health_against_response(false, b"");
    assert!(result.is_err(), "an empty response must be unhealthy");
}

#[test]
fn test_execute_health_consumes_multiple_informational_responses() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n\
          HTTP/1.1 100 Continue\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(
        result.is_ok(),
        "a final 200 after complete informational responses must be healthy: {result:?}"
    );
}

#[test]
fn test_execute_health_uses_final_non200_after_informational_response() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 103 Early Hints\r\n\r\n\
          HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\n\r\n200 OK",
    );
    let error = result.expect_err("the final 503 must be unhealthy");
    assert!(error.contains("HTTP status 503"), "{error}");
}

#[test]
fn test_execute_health_treats_101_as_final_unhealthy_response() {
    let (result, _) = run_health_against_response(
        false,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\
          HTTP/1.1 200 OK\r\n\r\n",
    );
    let error = result.expect_err("101 must not be skipped in search of a later 200");
    assert!(error.contains("HTTP status 101"), "{error}");
}

#[test]
fn test_execute_health_bounds_informational_response_sections() {
    let mut response = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(9);
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
    let (result, _) = run_health_against_response(false, &response);
    let error = result.expect_err("too many informational responses must be rejected");
    assert!(error.contains("8 informational sections"), "{error}");
}

#[test]
fn test_execute_health_rejects_invalid_http_versions() {
    for status_line in ["HTTP/", "HTTP/garbage", "HTTP/1.1junk"] {
        let response = format!("{status_line} 200 OK\r\n\r\n");
        let (result, _) = run_health_against_response(false, response.as_bytes());
        assert!(result.is_err(), "{status_line:?} must be rejected");
    }
}

#[test]
fn test_execute_health_rejects_missing_or_malformed_status_codes() {
    for status_line in ["HTTP/1.1", "HTTP/1.1 OK", "HTTP/1.1 20", "HTTP/1.1 2000"] {
        let response = format!("{status_line}\r\n\r\n");
        let (result, _) = run_health_against_response(false, response.as_bytes());
        assert!(result.is_err(), "{status_line:?} must be rejected");
    }
}

#[test]
fn test_execute_health_requires_crlf_terminated_status_and_head() {
    for response in [
        b"HTTP/1.1 200".as_slice(),
        b"HTTP/1.1 200\r\n".as_slice(),
        b"HTTP/1.1 200\n\n".as_slice(),
    ] {
        let (result, _) = run_health_against_response(false, response);
        assert!(result.is_err(), "incomplete or LF-only framing must fail");
    }
}

#[test]
fn test_execute_health_rejects_leading_empty_status_line() {
    for response in [
        b"\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
        b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
    ] {
        let (result, _) = run_health_against_response(false, response);
        assert!(result.is_err(), "a leading empty status line must fail");
    }
}

#[test]
fn test_execute_health_rejects_malformed_header_syntax() {
    for response in [
        b"HTTP/1.1 200 OK\r\nMissing-Colon\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nBad Header: value\r\n\r\n".as_slice(),
    ] {
        let (result, _) = run_health_against_response(false, response);
        assert!(result.is_err(), "malformed header syntax must fail");
    }
}

#[test]
fn test_execute_health_rejects_invalid_utf8_response_head() {
    let (result, _) =
        run_health_against_response(false, b"HTTP/1.1 200 OK\r\nX-Invalid: \xff\r\n\r\n");
    let error = result.expect_err("invalid UTF-8 in a response head must fail");
    assert!(error.contains("not valid UTF-8"), "{error}");
}

#[test]
fn test_execute_health_escapes_untrusted_status_text() {
    let (result, _) =
        run_health_against_response(false, b"HTTP/1.1 503 unsafe\x1b[31mreason\r\n\r\n");
    let error = result.expect_err("status controls must fail closed");
    assert!(
        !error.contains('\x1b'),
        "raw escape reached error text: {error:?}"
    );
    assert!(
        error.contains("\\u{1b}"),
        "escape was not rendered safely: {error}"
    );
}

/// A non-200 reason phrase is peer-controlled text: the error reports only the
/// parsed numeric status (issue #7229), so neither a raw control nor any of
/// the reason text reaches it.
#[test]
fn test_execute_health_omits_non200_reason_text() {
    let response = "HTTP/1.1 503 unsafe\u{85}reason\r\n\r\n";
    let (result, _) = run_health_against_response(false, response.as_bytes());
    let error = result.expect_err("503 must be unhealthy");
    assert!(
        !error.contains('\u{85}'),
        "raw control reached error text: {error:?}"
    );
    assert_eq!(error, "Unhealthy: HTTP status 503");
}

#[test]
fn test_execute_health_bounds_total_response_head_bytes() {
    let response = format!(
        "HTTP/1.1 103 Early Hints\r\nX-Fill: {}\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        "a".repeat(17 * 1024)
    );
    let (result, _) = run_health_against_response(false, response.as_bytes());
    let error = result.expect_err("oversized response heads must fail");
    assert!(error.contains("16384-byte limit"), "{error}");
}

#[test]
fn test_execute_health_enforces_one_overall_response_deadline() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let started = Instant::now();
    let (result, _) = run_health_against_plain_server(false, |stream| {
        for _ in 0..40 {
            if stream.write_all(b"H").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    let elapsed = started.elapsed();
    let error = result.expect_err("a trickling peer must hit the overall deadline");
    assert!(error.contains("Timed out reading plaintext"), "{error}");
    assert!(
        elapsed < Duration::from_secs(7),
        "per-read timeout was reset by trickled bytes: {elapsed:?}"
    );
}

#[test]
fn test_execute_health_tls_uses_shared_interim_response_parser() {
    let result =
        run_health_against_tls_response(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200\r\n\r\n");
    assert!(
        result.is_ok(),
        "TLS must accept the same bounded interim/final framing: {result:?}"
    );
}

// ── docs/cli.md parity ──────────────────────────────────────────────────────

const CLI_MD: &str = include_str!("../../../docs/cli.md");

fn cli_md_section<'a>(doc: &'a str, heading: &str, next_heading: &str) -> &'a str {
    let start = doc
        .find(heading)
        .unwrap_or_else(|| panic!("docs/cli.md must contain {heading:?}"));
    let body = &doc[start + heading.len()..];
    let end = body
        .find(next_heading)
        .unwrap_or_else(|| panic!("docs/cli.md must contain {next_heading:?} after {heading:?}"));
    &body[..end]
}

/// `RunArgs` and `ValidateArgs` both expose `--fips-mode`; the canonical CLI
/// reference must document it on both subcommands and in the precedence list.
#[test]
fn cli_md_documents_fips_mode_on_run_validate_and_precedence() {
    let run_section = cli_md_section(CLI_MD, "## run", "## validate");
    let validate_section = cli_md_section(CLI_MD, "## validate", "## reload");
    let precedence_section = cli_md_section(
        CLI_MD,
        "## Configuration Precedence",
        "## Smart Path Defaults",
    );

    for (name, section) in [
        ("run options table", run_section),
        ("validate options table", validate_section),
    ] {
        assert!(
            section.contains("`--fips-mode <MODE>`"),
            "{name} must document --fips-mode in docs/cli.md"
        );
    }

    for section in [run_section, validate_section] {
        assert!(
            section.contains("`off` (default) or `enforce`"),
            "run/validate tables must document off (default) and enforce"
        );
        assert!(
            section.contains("ferrum.conf") && section.contains("crypto provider"),
            "run/validate tables must document the ferrum.conf-only late-request refusal"
        );
        assert!(
            section.contains("[FIPS mode](fips.md)"),
            "run/validate tables must link to docs/fips.md"
        );
    }

    assert!(
        precedence_section.contains("`--fips-mode`")
            && precedence_section.contains("`FERRUM_FIPS_MODE`"),
        "precedence must pair the CLI flag with FERRUM_FIPS_MODE"
    );
}

/// `ValidateArgs` exposes `--allow-empty-namespace`; the canonical CLI
/// reference must document the flag, the fail-closed empty-filter exit, and
/// the namespace summary lines.
#[test]
fn cli_md_documents_validate_allow_empty_namespace() {
    let validate_section = cli_md_section(CLI_MD, "## validate", "## reload");
    assert!(
        validate_section.contains("`--allow-empty-namespace`"),
        "validate options table must document --allow-empty-namespace"
    );
    assert!(
        validate_section.contains("Namespace:"),
        "validate sample output must print the active namespace"
    );
    assert!(
        validate_section.contains("exit code 1"),
        "validate docs must document the empty-filter failure exit code"
    );
}
