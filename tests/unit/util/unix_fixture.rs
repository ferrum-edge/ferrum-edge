//! Unix-socket fixtures with an explicit mode (issue #7640).
//!
//! Socket admission refuses a group- or world-writable socket or directory
//! (`mode & 0o022`). `bind(2)` and `mkdir(2)` honour the process umask (and
//! `tempfile::TempDir::new()` creates its directory with the default
//! `0o777 & !umask`), so under Ubuntu's default `umask 0002` a plain fixture is
//! created group-writable and
//! every test that expects normal operation is refused instead. These helpers
//! give fixtures the mode they mean (`0o755`) regardless of the umask, without
//! touching the process-wide umask that parallel tests share. A test about a
//! specific mode still sets it explicitly afterwards.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

/// The mode a fixture socket or directory gets under the conventional `0022`
/// umask: owner-writable only.
pub(crate) const FIXTURE_MODE: u32 = 0o755;

/// A temporary directory created `0o700`, like the per-user temp dirs it lives
/// in, whatever the umask.
pub(crate) fn fixture_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("temp dir")
}

/// Give a freshly bound fixture socket [`FIXTURE_MODE`] and hand the listener
/// back, so a bind expression can be wrapped in place.
pub(crate) fn fixture_socket<L>(path: impl AsRef<Path>, listener: L) -> L {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(FIXTURE_MODE))
        .expect("set fixture socket mode");
    listener
}

/// `std::fs::create_dir` with [`FIXTURE_MODE`]. `0o755` has no group/other
/// write bits, so no umask can add them.
pub(crate) fn fixture_dir(path: impl AsRef<Path>) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(FIXTURE_MODE).create(path)
}

/// `std::fs::create_dir_all` with [`FIXTURE_MODE`] on every created component.
pub(crate) fn fixture_dir_all(path: impl AsRef<Path>) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(FIXTURE_MODE)
        .create(path)
}
