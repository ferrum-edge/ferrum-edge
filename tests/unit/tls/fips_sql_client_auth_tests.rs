//! Login of an enforcing gateway to a PostgreSQL or MySQL config store
//! (issue #8110): a client certificate, and no password from any source the
//! driver reads.
//!
//! Like `fips_policy_tests`, most cases call the `_enforced` entry point,
//! because an ordinary test process never establishes enforcement. The last
//! test does, in a child process, on the FIPS build. The module name starts
//! with `fips_` so that the FIPS lane's `tls::fips_` filter selects it.

use std::io::Write;
use std::sync::{Arc, Mutex};

use ferrum_edge::cli::{ValidateArgs, execute_validate};
use ferrum_edge::config::env_config::{DbTlsMode, EnvConfig};
use ferrum_edge::config::sql_store_url::{SqlDriver, UnreadableUrl};
use ferrum_edge::fips::inventory;
use ferrum_edge::fips::policy::check_env_config_enforced;
use ferrum_edge::fips::sql_client_auth::{
    PasswordLookupError, PasswordSource, password_source, password_source_within,
    without_ambient_password,
};

use crate::unit::env_lock::EnvGuard;

const SECRET: &str = "s3cret-canary";

/// Certificate login with everything in the URL.
const PG_CERT_URL: &str = "postgres://ferrum@db.example/ferrum\
                           ?sslmode=verify-full&sslcert=/certs/c.crt&sslkey=/certs/c.key";
const MYSQL_CERT_URL: &str = "mysql://ferrum@db.example/ferrum\
                              ?ssl-mode=VERIFY_IDENTITY&ssl-cert=/certs/c.crt&ssl-key=/certs/c.key";

/// Hold the environment lock with no ambient PostgreSQL or MySQL credential, and
/// nothing else that decides which line of a password file matches.
fn clean_env() -> EnvGuard {
    let keys = [
        "HOME",
        "PGPORT",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLCERT",
        "PGSSLKEY",
        "MYSQL_PWD",
    ];
    let env = EnvGuard::new(&keys);
    for key in keys {
        env.unset(key);
    }
    // The driver also reads `.pgpass` in the home directory. Without `HOME` it
    // would ask the user database for one.
    env.set("HOME", "/nonexistent");
    env
}

/// A password file with one matching line, readable by its owner only.
fn password_file(host: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("create password file");
    writeln!(file, "{host}:5432:ferrum:ferrum:{SECRET}").expect("write password file");
    file
}

fn store(db_type: &str, url: &str) -> EnvConfig {
    EnvConfig {
        db_type: Some(db_type.to_string()),
        db_url: Some(url.to_string()),
        ..EnvConfig::default()
    }
}

/// The refusal for `env_config`, checked to name nothing from the URL.
fn refusal(env_config: &EnvConfig) -> String {
    let err = check_env_config_enforced(env_config).expect_err("the config store is refused");
    for value in [SECRET, "db.example", "/certs/"] {
        assert!(!err.contains(value), "leaked {value}: {err}");
    }
    err
}

#[test]
fn a_client_certificate_without_a_password_is_admitted() {
    let _env = clean_env();
    for (db_type, url) in [
        ("postgres", PG_CERT_URL.to_string()),
        (
            "postgres",
            PG_CERT_URL.replacen("postgres://", "postgresql://", 1),
        ),
        ("postgres", PG_CERT_URL.replace("&ssl", "&ssl-")),
        ("mysql", MYSQL_CERT_URL.to_string()),
        (
            "mysql",
            MYSQL_CERT_URL.replacen("mysql://", "mariadb://", 1),
        ),
    ] {
        check_env_config_enforced(&store(db_type, &url))
            .unwrap_or_else(|err| panic!("{url} is admitted: {err}"));
    }

    // The same through FERRUM_DB_TLS_*, for every URL at once.
    for db_type in ["postgres", "mysql"] {
        let env_config = EnvConfig {
            db_tls_mode: Some(DbTlsMode::VerifyFull),
            db_tls_client_cert_path: Some("/certs/c.crt".to_string()),
            db_tls_client_key_path: Some("/certs/c.key".to_string()),
            db_failover_urls: vec![format!("{db_type}://ferrum@standby.example/ferrum")],
            db_read_replica_url: Some(format!("{db_type}://ferrum@replica.example/ferrum")),
            ..store(db_type, &format!("{db_type}://ferrum@db.example/ferrum"))
        };
        check_env_config_enforced(&env_config)
            .unwrap_or_else(|err| panic!("{db_type} is admitted: {err}"));
    }
}

#[test]
fn a_password_in_the_url_is_refused() {
    let _env = clean_env();
    for (db_type, url, source) in [
        (
            "postgres",
            PG_CERT_URL.replacen("ferrum@", &format!("ferrum:{SECRET}@"), 1),
            "the user information of the URL",
        ),
        (
            "postgres",
            format!("{PG_CERT_URL}&password={SECRET}"),
            "the `password` query parameter of the URL",
        ),
        (
            "mysql",
            MYSQL_CERT_URL.replacen("ferrum@", &format!("ferrum:{SECRET}@"), 1),
            "the user information of the URL",
        ),
    ] {
        let err = refusal(&store(db_type, &url));
        assert!(err.starts_with("FERRUM_DB_URL is refused"), "{err}");
        assert!(err.contains(source), "{err}");
        assert!(!err.contains("has no client certificate"), "{err}");
        assert!(err.contains("docs/fips.md"), "{err}");
    }
}

#[test]
fn a_postgres_password_outside_the_url_is_refused() {
    let env = clean_env();
    let config = store("postgres", PG_CERT_URL);

    env.set("PGPASSWORD", SECRET);
    let err = refusal(&config);
    assert!(err.contains("the PGPASSWORD environment variable"), "{err}");

    // An empty password in the URL is what the driver would use instead.
    check_env_config_enforced(&store("postgres", &format!("{PG_CERT_URL}&password=")))
        .expect("the driver ignores PGPASSWORD when the URL sets the password");
    env.unset("PGPASSWORD");

    let file = password_file("db.example");
    env.set("PGPASSFILE", file.path().to_str().expect("UTF-8 path"));
    let err = refusal(&config);
    assert!(err.contains("the PostgreSQL password file"), "{err}");
    assert!(
        !err.contains(file.path().to_str().expect("UTF-8 path")),
        "{err}"
    );

    let other_host = password_file("other.example");
    env.set(
        "PGPASSFILE",
        other_host.path().to_str().expect("UTF-8 path"),
    );
    check_env_config_enforced(&config).expect("no line of the password file matches this URL");
}

/// Opening a FIFO waits for a writer, here for ever.
#[cfg(unix)]
#[test]
fn a_password_file_that_never_opens_does_not_hold_up_admission() {
    let env = clean_env();
    let dir = tempfile::tempdir().expect("temp dir");
    let fifo = dir.path().join("pgpass");
    let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).expect("fifo path");
    // SAFETY: `c_path` is a valid NUL-terminated path for the call's duration.
    let created = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(created, 0, "mkfifo failed");
    env.set("PGPASSFILE", fifo.to_str().expect("UTF-8 path"));

    let lookup = |url: &str| {
        password_source_within(
            SqlDriver::Postgres,
            url,
            std::time::Duration::from_millis(200),
        )
    };
    assert_eq!(lookup(PG_CERT_URL), Err(PasswordLookupError::TimedOut));
    // The driver does not look for a password that the URL sets.
    let empty = format!("{PG_CERT_URL}&password=");
    assert_eq!(
        password_source_within(
            SqlDriver::Postgres,
            &empty,
            std::time::Duration::from_secs(30)
        ),
        Ok(None)
    );
    // Release the abandoned reader.
    drop(std::fs::OpenOptions::new().write(true).open(&fifo));
}

#[test]
fn sources_the_mysql_driver_does_not_read_are_not_passwords() {
    let env = clean_env();
    env.set("PGPASSWORD", SECRET);
    env.set("MYSQL_PWD", SECRET);
    check_env_config_enforced(&store(
        "mysql",
        &format!("{MYSQL_CERT_URL}&password={SECRET}"),
    ))
    .expect("the MySQL driver takes a password from the user information only");
}

#[test]
fn a_missing_or_partial_client_identity_is_refused() {
    let env = clean_env();
    // libpq's own variables reach the driver, but not Ferrum's TLS snapshot.
    env.set("PGSSLCERT", "/certs/c.crt");
    env.set("PGSSLKEY", "/certs/c.key");

    for (db_type, url, params) in [
        ("postgres", PG_CERT_URL, ["&sslcert=/", "&sslkey=/"]),
        ("mysql", MYSQL_CERT_URL, ["&ssl-cert=/", "&ssl-key=/"]),
    ] {
        let (cert, key) = (params[0], params[1]);
        for incomplete in [
            url.replace(cert, "&charset=/").replace(key, "&charset=/"),
            url.replace(cert, "&charset=/"),
            url.replace(key, "&charset=/"),
            // The last value wins in the driver, and this one is blank.
            format!("{url}{}", cert.trim_end_matches('/')),
        ] {
            let err = refusal(&store(db_type, &incomplete));
            assert!(
                err.contains("it has no client certificate and key"),
                "{err}"
            );
            assert!(err.contains("FERRUM_DB_TLS_CLIENT_CERT_PATH"), "{err}");
            assert!(!err.contains("takes a password"), "{err}");
        }
    }

    // Both problems are reported at once.
    let err = refusal(&store(
        "postgres",
        &format!("postgres://ferrum:{SECRET}@db.example/ferrum?sslmode=verify-full"),
    ));
    assert!(err.contains("takes a password"), "{err}");
    assert!(err.contains("no client certificate"), "{err}");
}

#[test]
fn every_store_url_is_held_to_the_rule_and_named() {
    let _env = clean_env();
    let with_password = PG_CERT_URL.replacen("ferrum@", &format!("ferrum:{SECRET}@"), 1);

    let failover = EnvConfig {
        db_failover_urls: vec![PG_CERT_URL.to_string(), with_password.clone()],
        ..store("postgres", PG_CERT_URL)
    };
    let err = refusal(&failover);
    assert!(err.starts_with("FERRUM_DB_FAILOVER_URLS[#2] is"), "{err}");

    let replica = EnvConfig {
        db_read_replica_url: Some(with_password),
        ..store("postgres", PG_CERT_URL)
    };
    let err = refusal(&replica);
    assert!(err.starts_with("FERRUM_DB_READ_REPLICA_URL is"), "{err}");
}

#[test]
fn the_database_type_must_name_the_driver_the_url_selects() {
    let _env = clean_env();
    // The pool picks its driver from the URL. With any other type the TLS
    // parameters would be read for the wrong driver, or not at all.
    for (db_type, url, expected) in [
        ("POSTGRES", PG_CERT_URL, "must be `postgres`"),
        ("postgresql", PG_CERT_URL, "must be `postgres`"),
        ("sqlite", PG_CERT_URL, "must be `postgres`"),
        ("sqlite", MYSQL_CERT_URL, "must be `mysql`"),
        ("mariadb", MYSQL_CERT_URL, "must be `mysql`"),
    ] {
        let err = refusal(&store(db_type, url));
        assert!(err.contains(expected), "{db_type}: {err}");
        assert!(err.starts_with("FERRUM_DB_URL "), "{err}");
    }

    for (db_type, url, expected) in [
        ("postgres", MYSQL_CERT_URL, "must be `mysql`"),
        ("mysql", PG_CERT_URL, "must be `postgres`"),
        ("postgres", "sqlite:///tmp/x.db", "is not a PostgreSQL URL"),
        ("mysql", "not a url", "is not a MySQL URL"),
    ] {
        // The mode comes from the environment here, so the server check has
        // nothing to say about the URL itself.
        let env_config = EnvConfig {
            db_tls_mode: Some(DbTlsMode::VerifyFull),
            ..store(db_type, url)
        };
        let err = refusal(&env_config);
        assert!(err.contains(expected), "{db_type}: {err}");
    }

    check_env_config_enforced(&store("sqlite", "sqlite:///tmp/ferrum.db"))
        .expect("SQLite has no login");
}

#[test]
fn a_url_the_driver_cannot_read_is_refused_without_quoting_it() {
    let _env = clean_env();
    let url = format!("{PG_CERT_URL}&port={SECRET}");
    assert_eq!(
        password_source(SqlDriver::Postgres, &url),
        Err(UnreadableUrl)
    );
    let err = refusal(&store("postgres", &url));
    assert!(
        err.contains("cannot be read by the PostgreSQL driver"),
        "{err}"
    );
}

#[test]
fn an_awkward_user_or_host_does_not_disturb_the_check() {
    let _env = clean_env();
    // The driver exports its options by formatting a URL from the decoded user
    // name. The check must neither panic on that nor misread the password.
    for user in ["fer%40rum", "fer%2Frum", "fer%3Ax", "fer%23rum"] {
        for (driver, scheme) in [
            (SqlDriver::Postgres, "postgres"),
            (SqlDriver::MySql, "mysql"),
        ] {
            let plain = format!("{scheme}://{user}@[2001:db8::1]:7000/ferrum");
            assert_eq!(password_source(driver, &plain), Ok(None), "{plain}");
            let secret = format!("{scheme}://{user}:{SECRET}@[2001:db8::1]:7000/ferrum");
            assert_eq!(
                password_source(driver, &secret),
                Ok(Some(PasswordSource::UserInfo)),
                "{secret}"
            );
        }
    }
    assert_eq!(
        password_source(SqlDriver::Postgres, "postgres://%2Frun%2Fpg/ferrum"),
        Ok(None)
    );
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured(action: impl FnOnce()) -> String {
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    tracing::subscriber::with_default(subscriber, action);
    let bytes = logs.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn the_check_does_not_log_what_the_driver_would() {
    let _env = clean_env();
    let url = format!("{PG_CERT_URL}&unknown_parameter={SECRET}");

    let driver_alone = captured(|| {
        url.parse::<sqlx::postgres::PgConnectOptions>()
            .expect("an unknown parameter is only a warning");
    });
    assert!(
        driver_alone.contains(SECRET),
        "the driver no longer logs parameter values, so this test proves nothing: {driver_alone}"
    );

    let check = captured(|| {
        assert_eq!(password_source(SqlDriver::Postgres, &url), Ok(None));
    });
    assert!(!check.contains(SECRET), "{check}");
}

#[test]
fn a_password_that_appears_after_admission_is_not_used() {
    let env = clean_env();
    let guarded = without_ambient_password(PG_CERT_URL.to_string());
    assert_eq!(guarded, format!("{PG_CERT_URL}&password="));

    env.set("PGPASSWORD", SECRET);
    assert_eq!(
        password_source(SqlDriver::Postgres, PG_CERT_URL),
        Ok(Some(PasswordSource::PgPasswordEnv))
    );
    assert_eq!(password_source(SqlDriver::Postgres, &guarded), Ok(None));
    env.unset("PGPASSWORD");

    let file = password_file("db.example");
    env.set("PGPASSFILE", file.path().to_str().expect("UTF-8 path"));
    assert_eq!(
        password_source(SqlDriver::Postgres, PG_CERT_URL),
        Ok(Some(PasswordSource::PgPassFile))
    );
    assert_eq!(password_source(SqlDriver::Postgres, &guarded), Ok(None));

    for unchanged in [
        MYSQL_CERT_URL,
        "sqlite://ferrum.db?mode=rwc",
        "mongodb://a.example,b.example/ferrum",
        "not a url",
    ] {
        assert_eq!(without_ambient_password(unchanged.to_string()), unchanged);
    }
}

/// `ferrum-edge validate` in the current environment.
fn validate() -> Result<(), String> {
    execute_validate(&ValidateArgs {
        settings: None,
        spec: None,
        mode: None,
        verbose: 0,
        fips_mode: None,
        allow_empty_namespace: false,
        backup: None,
    })
}

/// A database-mode environment around `db_type` and `url`.
fn set_database_mode(env: &EnvGuard, db_type: &str, url: &str) {
    for (key, value) in [
        ("FERRUM_MODE", "database"),
        ("FERRUM_ADMIN_BIND_ADDRESS", "127.0.0.1"),
        (
            "FERRUM_ADMIN_JWT_SECRET",
            "fips-sql-client-auth-test-admin-secret",
        ),
        ("FERRUM_DB_TYPE", db_type),
        ("FERRUM_DB_URL", url),
    ] {
        env.set(key, value);
    }
}

#[test]
fn password_login_is_unchanged_when_fips_mode_is_off() {
    let env = clean_env();
    env.set("PGPASSWORD", SECRET);
    for (db_type, url) in [
        ("postgres", "postgres://ferrum:pw@db.example/ferrum"),
        ("postgres", "postgres://ferrum@db.example/ferrum"),
        ("mysql", "mysql://ferrum:pw@db.example/ferrum"),
        ("sqlite", "sqlite://ferrum.db?mode=rwc"),
    ] {
        set_database_mode(&env, db_type, url);
        env.set("FERRUM_DB_FAILOVER_URLS", url);
        env.set("FERRUM_DB_READ_REPLICA_URL", url);

        let config = EnvConfig::from_env().expect("startup accepts the store");
        validate().expect("validate accepts the store");
        assert_eq!(config.effective_db_url(), Ok(Some(url.to_string())));
        assert_eq!(
            config.effective_db_failover_urls(),
            Ok(vec![url.to_string()])
        );
        assert_eq!(
            config.effective_db_read_replica_url(),
            Ok(Some(url.to_string()))
        );
    }
}

#[test]
fn the_inventory_records_password_authentication_for_both_drivers() {
    for driver in ["sqlx-postgres", "sqlx-mysql"] {
        assert!(
            inventory::rejected().any(|entry| entry.implementation.contains(driver)
                && entry.operation.contains("password authentication")),
            "{driver} password authentication is a rejected inventory row"
        );
    }
}

/// Startup and `validate` in a process that really enforces FIPS mode.
#[cfg(feature = "fips")]
#[test]
fn startup_and_validate_reach_the_same_verdict_under_enforcement() {
    const CHILD: &str = "SQL_CLIENT_AUTH_ENFORCING_CHILD";
    const NAME: &str = "unit::tls::fips_sql_client_auth_tests::\
                        startup_and_validate_reach_the_same_verdict_under_enforcement";
    if std::env::var_os(CHILD).is_none() {
        // Enforcement is process-wide and permanent, so it needs its own process.
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("spawn child test process");
        assert!(output.status.success(), "child failed: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child did not run the test: {output:?}"
        );
        return;
    }

    let env = clean_env();
    env.set("FERRUM_FIPS_MODE", "enforce");
    ferrum_edge::fips::install_crypto_provider().expect("bootstrap with FIPS mode enforced");
    assert!(ferrum_edge::fips::is_enforcing());

    for (db_type, url, guard) in [
        ("postgres", PG_CERT_URL, "&password="),
        ("mysql", MYSQL_CERT_URL, ""),
    ] {
        set_database_mode(&env, db_type, url);
        env.set("FERRUM_DB_FAILOVER_URLS", url);
        env.set("FERRUM_DB_READ_REPLICA_URL", url);

        let config = EnvConfig::from_env().expect("startup accepts a client certificate");
        validate().expect("validate accepts a client certificate");
        let opened = format!("{url}{guard}");
        assert_eq!(config.effective_db_url(), Ok(Some(opened.clone())));
        assert_eq!(
            config.effective_db_failover_urls(),
            Ok(vec![opened.clone()])
        );
        assert_eq!(config.effective_db_read_replica_url(), Ok(Some(opened)));
    }

    let with_password = |url: &str| url.replacen("ferrum@", &format!("ferrum:{SECRET}@"), 1);
    let without_key = |url: &str| {
        let (rest, key) = url.rsplit_once('&').expect("the key is the last parameter");
        assert!(key.contains("key="), "{key}");
        rest.to_string()
    };
    env.unset("FERRUM_DB_FAILOVER_URLS");
    env.unset("FERRUM_DB_READ_REPLICA_URL");
    for (db_type, url, reason) in [
        ("postgres", with_password(PG_CERT_URL), "takes a password"),
        ("mysql", with_password(MYSQL_CERT_URL), "takes a password"),
        (
            "postgres",
            without_key(PG_CERT_URL),
            "no client certificate",
        ),
        (
            "mysql",
            without_key(MYSQL_CERT_URL),
            "no client certificate",
        ),
        ("POSTGRES", PG_CERT_URL.to_string(), "must be `postgres`"),
    ] {
        set_database_mode(&env, db_type, &url);
        let startup = EnvConfig::from_env().expect_err("startup refuses the store");
        let validated = validate().expect_err("validate refuses the store");
        for err in [startup, validated] {
            assert!(err.contains("FERRUM_DB_URL"), "{err}");
            assert!(err.contains(reason), "{err}");
            assert!(!err.contains(SECRET), "{err}");
        }
    }

    set_database_mode(&env, "postgres", PG_CERT_URL);
    env.set("PGPASSWORD", SECRET);
    for err in [
        EnvConfig::from_env().expect_err("startup refuses PGPASSWORD"),
        validate().expect_err("validate refuses PGPASSWORD"),
    ] {
        assert!(err.contains("the PGPASSWORD environment variable"), "{err}");
        assert!(!err.contains(SECRET), "{err}");
    }
}
