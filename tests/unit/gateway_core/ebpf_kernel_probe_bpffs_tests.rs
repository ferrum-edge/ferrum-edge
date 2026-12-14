//! The node-agent kernel probe recognizes bpffs by filesystem type, not by a
//! directory existing at the path (issue #7817).

use ferrum_edge::ebpf::kernel_probe::{BPF_FS_MAGIC, is_bpf_fs_mount, probe_kernel};

#[test]
fn the_bpffs_magic_matches_linux_magic_h() {
    assert_eq!(BPF_FS_MAGIC, 0xcafe_4a11);
}

/// The issue's case: an ordinary directory (as `/sys/fs/bpf` is where bpffs is
/// not mounted) must not count as bpffs.
#[test]
fn a_plain_directory_is_not_bpffs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_str().expect("utf-8 tempdir");
    assert!(std::path::Path::new(path).is_dir());
    assert!(!is_bpf_fs_mount(path));

    let probe = probe_kernel(path, path);
    assert!(!probe.bpf_fs_available);
    assert!(!probe.supports_ebpf());
}

#[test]
fn missing_and_unrepresentable_paths_are_not_bpffs() {
    assert!(!is_bpf_fs_mount("/nonexistent/ferrum/bpf"));
    assert!(!is_bpf_fs_mount(""));
    assert!(!is_bpf_fs_mount("/sys/fs/bpf\0/x"));
}

/// Unmounted `/sys/fs/bpf` is a sysfs directory; sysfs itself must not pass.
#[cfg(target_os = "linux")]
#[test]
fn sysfs_is_not_bpffs() {
    assert!(!is_bpf_fs_mount("/sys"));
}

/// Wherever the host does have bpffs mounted, the probe recognizes it. Skips
/// (without asserting) on hosts with no bpffs mount.
#[cfg(target_os = "linux")]
#[test]
fn a_mounted_bpffs_is_recognized() {
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let bpf_mounts: Vec<&str> = mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _device = fields.next()?;
            let mount_point = fields.next()?;
            (fields.next()? == "bpf").then_some(mount_point)
        })
        // `/proc/self/mounts` octal-escapes whitespace; skip such paths.
        .filter(|mount_point| !mount_point.contains('\\'))
        .collect();
    for mount_point in &bpf_mounts {
        assert!(is_bpf_fs_mount(mount_point), "{mount_point} is a bpf mount");
    }
    if bpf_mounts.is_empty() {
        eprintln!("skipping: no bpffs mounted on this host");
    }
}
