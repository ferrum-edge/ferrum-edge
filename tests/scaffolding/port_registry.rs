//! Cross-process leases for the entire test socket namespace (TCP/UDP, all addresses).
//!
//! A global advisory lock serializes allocation, binding and lease-table updates. Each
//! allocator holds a separate owner lock for its lifetime. An unlocked owner is dead, so
//! the next allocation reclaims its table even after a panic, SIGKILL or nextest timeout.
//! Lock files and tables are separate because Windows file locks also exclude reads.
//!
//! Bare port numbers and native sockets cannot carry a Rust lease guard. Their leases
//! stay in the process table until process exit (one test under nextest). Explicit
//! `PortLease` users release on drop. Neither path consumes a descriptor per port.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::future::{Ready, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct PortRegistry {
    root: PathBuf,
    owner: PathBuf,
    _owner_lock: File,
    retained: Mutex<BTreeSet<u16>>,
    candidate_offset: usize,
}

pub struct PortLease {
    registry: Arc<PortRegistry>,
    pub port: u16,
    release_on_drop: AtomicBool,
}

/// Name the registry path and operation in an error while keeping its kind, so
/// a registry filesystem failure is distinguishable from a socket bind failure
/// (issue #7642: a foreign-owned lease file surfaced as `bind proxy: Permission
/// denied`).
fn registry_error(operation: &str, path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "test port registry: {operation} {}: {error}",
            path.display()
        ),
    )
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// `allocation.lock` another user created (for example a live test run as root
/// in a private network namespace against the same target directory) falls back
/// to a read-only open rather than being refused; an exclusive `flock` on a
/// local filesystem needs only a readable descriptor. Read-write is still tried
/// first: on NFS an exclusive `flock` is emulated with a write lock and needs a
/// writable descriptor.
fn open_existing_lock(path: &Path) -> io::Result<File> {
    match open_lock(path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => File::open(path),
        result => result,
    }
}

/// Another owner's lock is only probed, so it is opened read-only (it may
/// belong to another user) and without `create`: a missing owner lock means its
/// table has no live owner and must not be recreated.
fn open_owner_lock(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Only `<uuid>.ports` files are registry tables, so a registry pointed at a
/// shared directory never counts or deletes an unrelated `*.ports` file.
fn is_registry_table(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "ports")
        && path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| uuid::Uuid::parse_str(stem).is_ok())
}

fn allocation_lock(root: &Path) -> io::Result<File> {
    let path = root.join("allocation.lock");
    let file = open_existing_lock(&path).map_err(|error| registry_error("open", &path, error))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out locking the test port registry",
                ));
            }
            Err(TryLockError::Error(error)) => {
                return Err(registry_error("lock", &path, error));
            }
        }
    }
}

impl PortRegistry {
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Arc<Self>> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let mut hasher = DefaultHasher::new();
        (std::process::id(), nonce).hash(&mut hasher);
        Self::with_candidate_offset(root, hasher.finish() as usize)
    }

    pub(super) fn with_candidate_offset(
        root: impl Into<PathBuf>,
        candidate_offset: usize,
    ) -> io::Result<Arc<Self>> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|error| registry_error("create", &root, error))?;
        let _allocation = allocation_lock(&root)?;
        let owner = root.join(format!("{}.ports", uuid::Uuid::new_v4()));
        let owner_lock_path = owner.with_extension("owner");
        let owner_lock = File::create_new(&owner_lock_path)
            .map_err(|error| registry_error("create", &owner_lock_path, error))?;
        owner_lock
            .try_lock()
            .map_err(|error| registry_error("lock", &owner_lock_path, io::Error::from(error)))?;
        fs::write(&owner, b"[]").map_err(|error| registry_error("write", &owner, error))?;
        Ok(Arc::new(Self {
            root,
            owner,
            _owner_lock: owner_lock,
            retained: Mutex::new(BTreeSet::new()),
            candidate_offset,
        }))
    }

    /// Start inside the eligible range and wrap once. Filter excluded ports before
    /// rotating so offsets inside the source range do not all land on its upper edge.
    /// The process registry keeps one PID/time-derived offset for its lifetime.
    pub fn candidates(
        &self,
        ports: impl Iterator<Item = u16> + Clone,
    ) -> impl Iterator<Item = u16> {
        let offset = self.candidate_offset % ports.clone().count().max(1);
        ports.clone().skip(offset).chain(ports.take(offset))
    }

    fn read_ports(path: &Path) -> io::Result<BTreeSet<u16>> {
        let bytes = fs::read(path).map_err(|error| registry_error("read", path, error))?;
        serde_json::from_slice(&bytes)
            .map_err(|error| registry_error("parse", path, io::Error::other(error)))
    }

    // Called only under allocation.lock. Never infer liveness from a PID, which
    // can be reused, or unlink the permanent allocation lock (inode split race).
    //
    // Another owner's lock file is opened read-only and probed with a shared
    // lock: it may belong to a different user (issue #7642: a root-run live test
    // in a private network namespace leaves root-owned 0644 tables in a shared
    // target directory). A dead owner's ports are never occupied, so when its
    // files cannot be unlinked they are skipped rather than failing every later
    // allocation.
    fn occupied_ports(&self) -> io::Result<BTreeSet<u16>> {
        let mut occupied = BTreeSet::new();
        let entries =
            fs::read_dir(&self.root).map_err(|error| registry_error("list", &self.root, error))?;
        for entry in entries {
            let path = entry
                .map_err(|error| registry_error("list", &self.root, error))?
                .path();
            if !is_registry_table(&path) {
                continue;
            }
            if path != self.owner {
                let owner_path = path.with_extension("owner");
                let owner = match open_owner_lock(&owner_path) {
                    Ok(owner) => owner,
                    // An owner lock is created before its table and removed
                    // after it, so a table without one has no live owner.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        Self::remove_dead_owner_file(&path)?;
                        continue;
                    }
                    Err(error) => return Err(registry_error("open", &owner_path, error)),
                };
                // A live owner holds its lock exclusively for its lifetime, so
                // a shared lock succeeds only for a dead one. Shared, because a
                // read lock needs only a readable descriptor even where `flock`
                // is emulated with POSIX locks (NFS); allocation.lock already
                // serializes reclamation.
                match owner.try_lock_shared() {
                    Ok(()) => {
                        Self::remove_dead_owner_file(&path)?;
                        drop(owner);
                        Self::remove_dead_owner_file(&owner_path)?;
                        continue;
                    }
                    Err(TryLockError::WouldBlock) => {}
                    Err(TryLockError::Error(error)) => {
                        return Err(registry_error("lock", &owner_path, error));
                    }
                }
            }
            occupied.extend(Self::read_ports(&path)?);
        }
        Ok(occupied)
    }

    /// Reclaim one file of a dead owner. A file this user may not unlink stays
    /// behind harmlessly: its owner is dead, so its ports are not counted.
    fn remove_dead_owner_file(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(registry_error("remove", path, error)),
        }
    }

    fn write_ports(&self, ports: &BTreeSet<u16>) -> io::Result<()> {
        fs::write(
            &self.owner,
            serde_json::to_vec(ports).map_err(io::Error::other)?,
        )
        .map_err(|error| registry_error("write", &self.owner, error))
    }

    /// Lease the first available candidate, retaining its bound socket until the
    /// table records ownership. Candidate 0 asks the OS to choose; rejected sockets
    /// stay bound until selection finishes so the OS cannot keep returning them.
    pub fn lease_with<S>(
        self: &Arc<Self>,
        candidates: impl IntoIterator<Item = u16>,
        mut bind: impl FnMut(u16) -> io::Result<(u16, S)>,
    ) -> io::Result<(PortLease, S)> {
        let _allocation = allocation_lock(&self.root)?;
        let occupied = self.occupied_ports()?;
        let mut rejected = Vec::new();
        for candidate in candidates {
            if occupied.contains(&candidate) {
                continue;
            }
            let (port, socket) = match bind(candidate) {
                Ok(bound) => bound,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => return Err(error),
            };
            if port == 0 {
                return Err(io::Error::other(
                    "a test port lease must have a nonzero port",
                ));
            }
            if occupied.contains(&port) {
                rejected.push(socket);
                continue;
            }
            let mut owned = Self::read_ports(&self.owner)?;
            owned.insert(port);
            self.write_ports(&owned)?;
            return Ok((
                PortLease {
                    registry: Arc::clone(self),
                    port,
                    release_on_drop: AtomicBool::new(true),
                },
                socket,
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no unleased test port available",
        ))
    }

    fn bind_owned<S>(&self, port: u16, bind: impl FnOnce() -> io::Result<S>) -> io::Result<S> {
        let _allocation = allocation_lock(&self.root)?;
        if Self::read_ports(&self.owner)?.contains(&port) {
            let socket = bind()?;
            self.retained
                .lock()
                .map_err(|_| io::Error::other("test port retention lock poisoned"))?
                .insert(port);
            Ok(socket)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("test listener port {port} must be leased before binding"),
            ))
        }
    }
}

impl PortLease {
    /// Preserve ownership across a socket drop or a subprocess handoff. The owner
    /// lock releases all retained leases when this nextest process exits.
    pub fn retain_for_process(&self) -> u16 {
        self.release_on_drop.store(false, Ordering::Relaxed);
        self.port
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        if !self.release_on_drop.load(Ordering::Relaxed) {
            return;
        }
        let release = || -> io::Result<()> {
            let _allocation = allocation_lock(&self.registry.root)?;
            if self
                .registry
                .retained
                .lock()
                .map_err(|_| io::Error::other("test port retention lock poisoned"))?
                .contains(&self.port)
            {
                return Ok(());
            }
            let mut owned = PortRegistry::read_ports(&self.registry.owner)?;
            owned.remove(&self.port);
            self.registry.write_ports(&owned)
        };
        if let Err(error) = release() {
            // A failed release must never make the number available optimistically.
            eprintln!("failed to release test port {}: {error}", self.port);
        }
    }
}

pub fn process_registry() -> io::Result<&'static Arc<PortRegistry>> {
    static REGISTRY: OnceLock<Result<Arc<PortRegistry>, io::Error>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| {
            // A runner in a private network namespace shares no socket
            // namespace with ordinary runs, so it can point at its own registry
            // without changing where prebuilt artifacts are found (issue #7642).
            if let Some(root) = std::env::var_os("FERRUM_TEST_PORT_REGISTRY_DIR") {
                return PortRegistry::new(PathBuf::from(root));
            }
            let target = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
            PortRegistry::new(target.join("test-port-leases-v1"))
        })
        .as_ref()
        .map_err(|error| io::Error::new(error.kind(), error.to_string()))
}

/// Mesh listeners must also avoid the kernel's automatic source-port range.
/// Call in the actual network namespace where the gateway will bind.
pub fn unbound_port_outside(excluded: std::ops::RangeInclusive<u16>) -> io::Result<u16> {
    let registry = process_registry()?;
    let candidates =
        registry.candidates((10_240..=u16::MAX).filter(|port| !excluded.contains(port)));
    let (lease, sockets) = registry.lease_with(candidates, |port| {
        let tcp = bind_tcp_listener(SocketAddr::from(([0, 0, 0, 0], port)))?;
        let udp = bind_udp_socket(SocketAddr::from(([0, 0, 0, 0], port)))?;
        Ok((port, (tcp, udp)))
    })?;
    let port = lease.retain_for_process();
    drop(sockets);
    Ok(port)
}

/// Match the gateway's exclusive TCP bind, including rejection of TIME_WAIT ports.
/// `std::net::TcpListener::bind` enables SO_REUSEADDR on Unix and cannot prove this.
pub fn bind_tcp_socket(addr: SocketAddr) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(false)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub fn bind_tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind_tcp_socket(addr)?;
    socket.listen(1024)?;
    Ok(socket.into())
}

/// Keep UDP/DTLS reservations and native fixtures exclusive, just like TCP.
/// The registry lease must survive any socket release for a gateway handoff.
pub fn bind_udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_reuse_address(false)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn bind_registered<S>(
    addr: impl ToSocketAddrs,
    bind: impl Fn(SocketAddr) -> io::Result<S>,
    local_addr: impl Fn(&S) -> io::Result<SocketAddr>,
) -> io::Result<S> {
    let addr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::other("test socket address resolved to no addresses"))?;
    let registry = process_registry()?;
    if addr.port() != 0 {
        return registry.bind_owned(addr.port(), || bind(addr));
    }
    let (lease, socket) = registry.lease_with(std::iter::repeat_n(0, 256), |_| {
        let socket = bind(addr)?;
        Ok((local_addr(&socket)?.port(), socket))
    })?;
    lease.retain_for_process();
    Ok(socket)
}

/// Native socket construction with registry ownership. Nonzero ports must already
/// belong to this process; use port 0 for fixtures and keep the returned socket.
/// Tokio bindings return an immediately ready future after registering a native
/// nonblocking socket. No registry lock is held across an await.
pub trait TestSocket: Sized {
    type Binding;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding;
}

impl TestSocket for TcpListener {
    type Binding = io::Result<Self>;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding {
        bind_registered(addr, bind_tcp_listener, Self::local_addr)
    }
}

impl TestSocket for UdpSocket {
    type Binding = io::Result<Self>;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding {
        bind_registered(addr, bind_udp_socket, Self::local_addr)
    }
}

impl TestSocket for tokio::net::TcpListener {
    type Binding = Ready<io::Result<Self>>;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding {
        ready(TcpListener::bind_test(addr).and_then(|listener| {
            listener.set_nonblocking(true)?;
            Self::from_std(listener)
        }))
    }
}

impl TestSocket for tokio::net::UdpSocket {
    type Binding = Ready<io::Result<Self>>;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding {
        ready(UdpSocket::bind_test(addr).and_then(|socket| {
            socket.set_nonblocking(true)?;
            Self::from_std(socket)
        }))
    }
}

impl TestSocket for tokio::net::TcpSocket {
    type Binding = io::Result<Self>;

    fn bind_test(addr: impl ToSocketAddrs) -> Self::Binding {
        bind_registered(
            addr,
            |addr| {
                let socket = if addr.is_ipv4() {
                    Self::new_v4()?
                } else {
                    Self::new_v6()?
                };
                socket.set_reuseaddr(false)?;
                socket.bind(addr)?;
                Ok(socket)
            },
            Self::local_addr,
        )
    }
}
