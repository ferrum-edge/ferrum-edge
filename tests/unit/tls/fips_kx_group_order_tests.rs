//! Key-exchange group order of the base rustls provider on both profiles
//! (issue #8063).
//!
//! rustls 0.23.48 reordered the default groups of both of its providers:
//! `ring` moved `secp384r1` ahead of `X25519`, and AWS-LC put
//! `X25519MLKEM768` first and `secp384r1` ahead of `secp256r1`. The first
//! group a provider lists is the key share every ClientHello built straight
//! from it carries, so a dependency patch silently changed the handshake.
//! `ferrum_edge::fips` pins the order instead. These tests spell the expected
//! order out literally, so the next rustls bump (or an edit to the pinned
//! constants) has to be made on purpose.
//!
//! The module name starts with `fips_` on purpose: the FIPS Build & Test lane
//! runs the unit binary with the `tls::fips_` filter, so the FIPS-profile case
//! below runs there, on the build it describes.

use ferrum_edge::fips;
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

fn names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

#[test]
fn the_pinned_orders_are_the_ones_shipped_through_rustls_0_23_47() {
    assert_eq!(
        fips::ORDINARY_PROFILE_KX_GROUP_ORDER,
        [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(
        fips::FIPS_PROFILE_KX_GROUP_ORDER,
        [
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
            NamedGroup::X25519MLKEM768
        ]
    );
}

#[cfg(not(feature = "fips"))]
#[test]
fn the_ordinary_base_provider_leads_with_x25519_on_every_record_layer_backend() {
    use ferrum_edge::fips::aead_backend::{self, AeadBackend};

    let expected = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    assert_eq!(names(&fips::base_crypto_provider()), expected);
    for backend in [AeadBackend::Ring, AeadBackend::AwsLc] {
        let provider = aead_backend::crypto_provider_with_backend(backend)
            .expect("the ordinary build links both record-layer backends");
        assert_eq!(names(&provider), expected, "{backend:?}");
    }
}

#[cfg(feature = "fips")]
#[test]
fn the_fips_base_provider_leads_with_the_approved_classical_groups() {
    use ferrum_edge::fips::aead_backend::{self, AeadBackend};

    let providers = [
        fips::base_crypto_provider(),
        aead_backend::crypto_provider_with_backend(AeadBackend::AwsLcFips)
            .expect("the fips build links the AWS-LC FIPS module"),
    ];
    for provider in &providers {
        // The module decides the set (it drops X25519, which is not an
        // approved scheme, and keeps the hybrid because rustls classifies
        // ML-KEM as FIPS whenever the module runs in FIPS mode); the pin
        // decides the order. Exact equality, so losing a shipped group fails
        // here as loudly as reordering one.
        assert_eq!(names(provider), fips::FIPS_PROFILE_KX_GROUP_ORDER);
        assert!(provider.kx_groups.iter().all(|group| group.fips()));
    }
}

#[test]
fn the_ring_test_fixture_offers_the_ordinary_profile_order() {
    // Fixtures stand in for the gateway's ordinary-profile peers, so they must
    // not drift onto rustls's new `ring` default order.
    assert_eq!(
        names(&crate::ring_provider::provider()),
        fips::ORDINARY_PROFILE_KX_GROUP_ORDER
    );
}

#[test]
fn ordering_only_reorders_and_keeps_unnamed_groups_in_place() {
    use rustls::crypto::ring::kx_group;

    let mut groups: Vec<&'static dyn SupportedKxGroup> =
        vec![kx_group::SECP384R1, kx_group::SECP256R1, kx_group::X25519];

    // A preference naming a group the provider lacks adds nothing.
    fips::order_kx_groups(
        &mut groups,
        &[NamedGroup::X25519MLKEM768, NamedGroup::X25519],
    );
    let names: Vec<NamedGroup> = groups.iter().map(|group| group.name()).collect();
    assert_eq!(
        names,
        [
            NamedGroup::X25519,
            // Not named: they follow, in the order the provider had them.
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
        ]
    );

    fips::order_kx_groups(&mut groups, fips::ORDINARY_PROFILE_KX_GROUP_ORDER);
    let names: Vec<NamedGroup> = groups.iter().map(|group| group.name()).collect();
    assert_eq!(names, fips::ORDINARY_PROFILE_KX_GROUP_ORDER);
}

// ── Database TLS process-default provider inheritance (issue #8098) ─────────

const SQLX_KX_ORDER_CHILD: &str = "SQLX_KX_ORDER_TEST_CHILD";

/// Bound every wait in these tests, so a driver that never dials (or never
/// answers) fails the assertion instead of hanging the test binary.
async fn bounded<T>(what: &str, future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(30), future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

fn run_sqlx_child(test_name: &str) {
    let test_path = format!("unit::tls::fips_kx_group_order_tests::{test_name}");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test_path.as_str(), "--nocapture"])
        .env(SQLX_KX_ORDER_CHILD, "1")
        .env_remove("FERRUM_FIPS_MODE")
        .env_remove("FERRUM_TLS_AEAD_BACKEND")
        .output()
        .expect("spawn child test process");
    assert!(
        output.status.success(),
        "child {test_name} failed: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "child {test_name} did not run: {output:?}"
    );
}

fn expected_profile_kx_groups() -> &'static [NamedGroup] {
    #[cfg(not(feature = "fips"))]
    {
        fips::ORDINARY_PROFILE_KX_GROUP_ORDER
    }
    #[cfg(feature = "fips")]
    {
        fips::FIPS_PROFILE_KX_GROUP_ORDER
    }
}

async fn accept_client_hello_groups(socket: &mut tokio::net::TcpStream) -> Vec<NamedGroup> {
    use tokio::io::AsyncReadExt;

    let mut acceptor = rustls::server::Acceptor::default();
    let mut buf = [0u8; 4096];
    let accepted = loop {
        let n = socket.read(&mut buf).await.expect("read TLS ClientHello");
        assert!(n > 0, "peer closed before completing TLS ClientHello");
        acceptor
            .read_tls(&mut &buf[..n])
            .expect("feed ClientHello bytes");
        if let Some(accepted) = acceptor
            .accept()
            .map_err(|(err, _)| err)
            .expect("parse TLS ClientHello")
        {
            break accepted;
        }
    };
    accepted
        .client_hello()
        .named_groups()
        .expect("ClientHello must advertise supported_groups")
        .to_vec()
}

fn mysql_ssl_handshake_packet() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(10); // protocol_version
    payload.extend_from_slice(b"8.0.0\0"); // server_version
    payload.extend_from_slice(&1u32.to_le_bytes()); // connection_id
    payload.extend_from_slice(&[0x41u8; 8]); // auth_plugin_data_1
    payload.push(0); // reserved
    let caps_lo: u16 = 0x0200 | 0x0800; // CLIENT_PROTOCOL_41 | CLIENT_SSL
    payload.extend_from_slice(&caps_lo.to_le_bytes());
    payload.push(45); // utf8mb4_0900_ai_ci
    payload.extend_from_slice(&0u16.to_le_bytes()); // status
    payload.extend_from_slice(&0u16.to_le_bytes()); // capabilities_2
    payload.push(0); // auth_plugin_data_len
    payload.extend_from_slice(&[0u8; 10]); // reserved

    let len = payload.len();
    let mut packet = Vec::with_capacity(4 + len);
    packet.push((len & 0xff) as u8);
    packet.push(((len >> 8) & 0xff) as u8);
    packet.push(((len >> 16) & 0xff) as u8);
    packet.push(0); // sequence_id
    packet.extend_from_slice(&payload);
    packet
}

async fn serve_postgres_ssl_and_capture_groups(
    listener: tokio::net::TcpListener,
) -> Vec<NamedGroup> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut socket, _) = listener.accept().await.expect("accept Postgres TCP peer");
    let mut ssl_request = [0u8; 8];
    socket
        .read_exact(&mut ssl_request)
        .await
        .expect("read Postgres SSLRequest");
    assert_eq!(ssl_request, [0, 0, 0, 8, 4, 210, 22, 47]);
    socket
        .write_all(b"S")
        .await
        .expect("approve Postgres TLS upgrade");
    accept_client_hello_groups(&mut socket).await
}

async fn serve_mysql_ssl_and_capture_groups(listener: tokio::net::TcpListener) -> Vec<NamedGroup> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut socket, _) = listener.accept().await.expect("accept MySQL TCP peer");
    socket
        .write_all(&mysql_ssl_handshake_packet())
        .await
        .expect("write MySQL HandshakeV10");
    let mut ssl_request = [0u8; 36];
    socket
        .read_exact(&mut ssl_request)
        .await
        .expect("read MySQL SSLRequest");
    accept_client_hello_groups(&mut socket).await
}

#[test]
fn sqlx_postgres_and_mysql_tls_use_process_default_provider_order() {
    if std::env::var_os(SQLX_KX_ORDER_CHILD).is_none() {
        run_sqlx_child("sqlx_postgres_and_mysql_tls_use_process_default_provider_order");
        return;
    }

    use sqlx::Connection;

    fips::install_crypto_provider().expect("bootstrap installs process-default provider");
    sqlx::any::install_default_drivers();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let expected = expected_profile_kx_groups();

    runtime.block_on(async {
        let pg_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake Postgres listener");
        let pg_port = pg_listener
            .local_addr()
            .expect("Postgres local addr")
            .port();
        let pg_server = tokio::spawn(serve_postgres_ssl_and_capture_groups(pg_listener));
        let pg_url = format!("postgres://ferrum:pw@127.0.0.1:{pg_port}/ferrum?sslmode=require");
        let _ = bounded(
            "the PostgreSQL connect",
            sqlx::AnyConnection::connect(&pg_url),
        )
        .await;
        let pg_groups = bounded("the PostgreSQL ClientHello", pg_server)
            .await
            .expect("Postgres server task");
        assert_eq!(
            pg_groups, expected,
            "PostgreSQL TLS ClientHello must inherit Ferrum's pinned process-default KX order"
        );

        let mysql_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake MySQL listener");
        let mysql_port = mysql_listener
            .local_addr()
            .expect("MySQL local addr")
            .port();
        let mysql_server = tokio::spawn(serve_mysql_ssl_and_capture_groups(mysql_listener));
        let mysql_url =
            format!("mysql://ferrum:pw@127.0.0.1:{mysql_port}/ferrum?ssl-mode=REQUIRED");
        let _ = bounded(
            "the MySQL connect",
            sqlx::AnyConnection::connect(&mysql_url),
        )
        .await;
        let mysql_groups = bounded("the MySQL ClientHello", mysql_server)
            .await
            .expect("MySQL server task");
        assert_eq!(
            mysql_groups, expected,
            "MySQL TLS ClientHello must inherit Ferrum's pinned process-default KX order"
        );
    });
}

#[test]
fn sqlx_lazy_pool_installs_pinned_provider_when_bootstrap_did_not_run() {
    if std::env::var_os(SQLX_KX_ORDER_CHILD).is_none() {
        run_sqlx_child("sqlx_lazy_pool_installs_pinned_provider_when_bootstrap_did_not_run");
        return;
    }

    assert!(
        CryptoProvider::get_default().is_none(),
        "child process must start without a bootstrapped process-default provider"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let expected = expected_profile_kx_groups();

    runtime.block_on(async {
        let pg_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake Postgres listener");
        let pg_port = pg_listener
            .local_addr()
            .expect("Postgres local addr")
            .port();
        let pg_server = tokio::spawn(serve_postgres_ssl_and_capture_groups(pg_listener));

        let backend = ferrum_edge::config::EffectiveSqlBackend {
            db_type: "postgres".to_string(),
            effective_url: format!(
                "postgres://ferrum:pw@127.0.0.1:{pg_port}/ferrum?sslmode=require"
            ),
        };
        let pool = backend
            .connect_lazy(
                sqlx::any::AnyPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(std::time::Duration::from_secs(2)),
                5,
            )
            .await
            .expect("EffectiveSqlBackend::connect_lazy installs pinned provider and builds pool");
        assert!(
            CryptoProvider::get_default().is_some(),
            "connect_lazy must install Ferrum's pinned process-default provider"
        );

        let acquire = tokio::spawn(async move {
            let _ = pool.acquire().await;
        });
        let pg_groups = bounded("the PostgreSQL ClientHello", pg_server)
            .await
            .expect("Postgres server task");
        acquire.abort();
        assert_eq!(
            pg_groups, expected,
            "library-constructed SQL pool must advertise Ferrum's pinned KX order"
        );
    });
}

#[cfg(feature = "fips")]
#[test]
fn fips_sqlx_tls_refuses_non_fips_process_default_provider() {
    if std::env::var_os(SQLX_KX_ORDER_CHILD).is_none() {
        run_sqlx_child("fips_sqlx_tls_refuses_non_fips_process_default_provider");
        return;
    }

    use sqlx::Connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Simulate a non-FIPS provider installed ahead of SQLx on a FIPS build.
    // Vendored sqlx-core patch 003 must fail closed rather than silently
    // running PostgreSQL or MySQL TLS through the non-FIPS provider.
    CryptoProvider::install_default(crate::ring_provider::provider())
        .expect("install non-FIPS ring provider in child");
    sqlx::any::install_default_drivers();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    runtime.block_on(async {
        let pg_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake Postgres listener");
        let pg_port = pg_listener
            .local_addr()
            .expect("Postgres local addr")
            .port();
        let pg_server = tokio::spawn(async move {
            let (mut socket, _) = pg_listener.accept().await.expect("accept Postgres peer");
            let mut ssl_request = [0u8; 8];
            socket
                .read_exact(&mut ssl_request)
                .await
                .expect("read Postgres SSLRequest");
            socket
                .write_all(b"S")
                .await
                .expect("approve Postgres TLS upgrade");
            let mut trailing = [0u8; 16];
            socket
                .read(&mut trailing)
                .await
                .expect("read after Postgres TLS refusal")
        });
        let pg_url = format!("postgres://ferrum:pw@127.0.0.1:{pg_port}/ferrum?sslmode=require");
        let pg_err = bounded(
            "the PostgreSQL connect",
            sqlx::AnyConnection::connect(&pg_url),
        )
        .await
        .expect_err("FIPS build must refuse non-FIPS process default for PostgreSQL");
        assert!(
            matches!(pg_err, sqlx::Error::Tls(_))
                && pg_err.to_string().contains("not FIPS-approved"),
            "expected FIPS refusal for PostgreSQL, got: {pg_err:?}"
        );
        assert_eq!(
            bounded("the PostgreSQL disconnect", pg_server)
                .await
                .expect("Postgres server task"),
            0,
            "PostgreSQL must close without sending a TLS ClientHello"
        );

        let mysql_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake MySQL listener");
        let mysql_port = mysql_listener
            .local_addr()
            .expect("MySQL local addr")
            .port();
        let mysql_server = tokio::spawn(async move {
            let (mut socket, _) = mysql_listener.accept().await.expect("accept MySQL peer");
            socket
                .write_all(&mysql_ssl_handshake_packet())
                .await
                .expect("write MySQL HandshakeV10");
            let mut trailing = [0u8; 16];
            socket
                .read(&mut trailing)
                .await
                .expect("read after MySQL TLS refusal")
        });
        let mysql_url =
            format!("mysql://ferrum:pw@127.0.0.1:{mysql_port}/ferrum?ssl-mode=REQUIRED");
        let mysql_err = bounded(
            "the MySQL connect",
            sqlx::AnyConnection::connect(&mysql_url),
        )
        .await
        .expect_err("FIPS build must refuse non-FIPS process default for MySQL");
        assert!(
            matches!(mysql_err, sqlx::Error::Tls(_))
                && mysql_err.to_string().contains("not FIPS-approved"),
            "expected FIPS refusal for MySQL, got: {mysql_err:?}"
        );
        assert_eq!(
            bounded("the MySQL disconnect", mysql_server)
                .await
                .expect("MySQL server task"),
            0,
            "MySQL must close without sending SSLRequest or a TLS ClientHello"
        );
    });
}
