//! What the SQL drivers make of a PostgreSQL or MySQL config-store URL, and what
//! the gateway refuses or reports because of it.

use std::sync::{Arc, Mutex};

use ferrum_edge::cli::{ValidateArgs, execute_validate};
use ferrum_edge::config::env_config::{DbTlsMode, EnvConfig};
use ferrum_edge::config::sql_store_url::{
    CaSource, EffectiveTlsMode, SqlDriver, UnreadableUrl, ca_source, effective_tls_mode,
    skipped_parameters,
};
use sqlx::postgres::PgConnectOptions;

use crate::unit::env_lock::EnvGuard;

const CANARY: &str = "s3cret-canary";

/// Hold the environment lock with nothing the PostgreSQL driver would read.
fn clean_env() -> EnvGuard {
    let keys = ["PGPASSWORD", "PGPASSFILE", "PGSSLMODE", "PGSSLROOTCERT"];
    let env = EnvGuard::new(&keys);
    for key in keys {
        env.unset(key);
    }
    env
}

/// A database-mode environment around one store.
fn set_store(env: &EnvGuard, db_type: &str, url: &str, tls_mode: Option<&str>) {
    for (key, value) in [
        ("FERRUM_MODE", "database"),
        ("FERRUM_ADMIN_BIND_ADDRESS", "127.0.0.1"),
        (
            "FERRUM_ADMIN_JWT_SECRET",
            "sql-store-url-test-admin-jwt-secret",
        ),
        ("FERRUM_DB_TYPE", db_type),
        ("FERRUM_DB_URL", url),
    ] {
        env.set(key, value);
    }
    match tls_mode {
        Some(mode) => env.set("FERRUM_DB_TLS_MODE", mode),
        None => env.unset("FERRUM_DB_TLS_MODE"),
    }
}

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

/// The startup error, checked to carry nothing from the URL.
fn refusal() -> String {
    let err = EnvConfig::from_env().expect_err("startup refuses the store");
    assert!(!err.contains(CANARY), "{err}");
    assert!(!err.contains("db.example"), "{err}");
    err
}

fn store_url(db_type: &str, query: &str) -> String {
    format!("{db_type}://ferrum@db.example/ferrum?{query}")
}

#[test]
fn the_tls_mode_is_the_one_the_driver_reads() {
    let env = clean_env();
    use DbTlsMode::{Disable, Prefer, Require, VerifyCa, VerifyFull};
    for (driver, query, mode, parameter) in [
        (SqlDriver::Postgres, "", Prefer, None),
        (
            SqlDriver::Postgres,
            "sslmode=verify-full",
            VerifyFull,
            Some("sslmode"),
        ),
        (
            SqlDriver::Postgres,
            "ssl-mode=VERIFY-CA",
            VerifyCa,
            Some("ssl-mode"),
        ),
        // The last value wins, whichever name it has.
        (
            SqlDriver::Postgres,
            "sslmode=verify-full&ssl-mode=disable",
            Disable,
            Some("ssl-mode"),
        ),
        (
            SqlDriver::Postgres,
            "ssl-mode=disable&sslmode=verify-full",
            VerifyFull,
            Some("sslmode"),
        ),
        // Names are matched exactly, and a fragment is not a query.
        (SqlDriver::Postgres, "SSLMode=verify-full", Prefer, None),
        (SqlDriver::Postgres, "ssl_mode=verify-full", Prefer, None),
        (
            SqlDriver::Postgres,
            "user=a#&sslmode=verify-full",
            Prefer,
            None,
        ),
        (SqlDriver::MySql, "", Prefer, None),
        (
            SqlDriver::MySql,
            "ssl-mode=VERIFY_IDENTITY",
            VerifyFull,
            Some("ssl-mode"),
        ),
        (
            SqlDriver::MySql,
            "ssl-mode=VERIFY_CA&sslmode=required",
            Require,
            Some("sslmode"),
        ),
        (SqlDriver::MySql, "ssl_mode=VERIFY_IDENTITY", Prefer, None),
        (SqlDriver::MySql, "SSL-Mode=VERIFY_IDENTITY", Prefer, None),
    ] {
        let scheme = match driver {
            SqlDriver::Postgres => "postgres",
            SqlDriver::MySql => "mysql",
        };
        assert_eq!(
            effective_tls_mode(driver, &store_url(scheme, query)),
            Ok(EffectiveTlsMode { mode, parameter }),
            "{driver:?} {query}"
        );
    }

    for unreadable in [
        store_url("postgres", "sslmode=verify_full"),
        store_url("postgres", "port=high"),
        "not a url".to_string(),
    ] {
        assert_eq!(
            effective_tls_mode(SqlDriver::Postgres, &unreadable),
            Err(UnreadableUrl),
            "{unreadable}"
        );
    }

    // The driver's own default for a URL that sets no mode.
    env.set("PGSSLMODE", "verify-full");
    assert_eq!(
        effective_tls_mode(SqlDriver::Postgres, &store_url("postgres", "")),
        Ok(EffectiveTlsMode {
            mode: VerifyFull,
            parameter: None
        })
    );
}

#[test]
fn a_configured_tls_mode_is_the_mode_of_every_opened_url() {
    let _env = clean_env();
    for (db_type, driver, queries) in [
        (
            "postgres",
            SqlDriver::Postgres,
            [
                "",
                "application_name=edge%231",
                "sslmode=disable",
                "ssl-mode=require&",
            ],
        ),
        (
            "mysql",
            SqlDriver::MySql,
            [
                "",
                "charset=utf8mb4&",
                "ssl-mode=DISABLED",
                "sslmode=REQUIRED",
            ],
        ),
    ] {
        for query in queries {
            for mode in [
                DbTlsMode::Disable,
                DbTlsMode::Allow,
                DbTlsMode::Prefer,
                DbTlsMode::Require,
                DbTlsMode::VerifyCa,
                DbTlsMode::VerifyFull,
            ] {
                if db_type == "mysql" && mode == DbTlsMode::Allow {
                    continue;
                }
                let url = store_url(db_type, query);
                let config = EnvConfig {
                    db_type: Some(db_type.to_string()),
                    db_url: Some(url.clone()),
                    db_failover_urls: vec![url.clone(), url.clone()],
                    db_read_replica_url: Some(url),
                    db_tls_mode: Some(mode),
                    db_tls_ca_cert_path: Some("/certs/ca.pem".to_string()),
                    ..EnvConfig::default()
                };
                let mut opened = config.effective_db_failover_urls().unwrap();
                opened.extend(config.effective_db_url().unwrap());
                opened.extend(config.effective_db_read_replica_url().unwrap());
                assert_eq!(opened.len(), 4);
                for url in opened {
                    let effective = effective_tls_mode(driver, &url).unwrap();
                    assert_eq!(effective.mode, mode, "{url}");
                }
            }
        }
    }
}

#[test]
fn a_tls_parameter_the_driver_ignores_is_refused() {
    let env = clean_env();
    let unknown = format!("password=a&tls-{CANARY}");
    for (db_type, query, named, remedy) in [
        (
            "postgres",
            "SSLMode=verify-full",
            "`SSLMode`",
            "Use `sslmode`",
        ),
        (
            "postgres",
            "ssl_mode=verify-full",
            "`ssl_mode`",
            "Use `sslmode`",
        ),
        ("postgres", "ssl=true", "`ssl`", "or FERRUM_DB_TLS_MODE"),
        (
            "postgres",
            "sslmode=verify-ca&ssl_ca=/ca.pem",
            "`ssl_ca`",
            "Use `sslrootcert`",
        ),
        (
            "postgres",
            "sslmode=verify-full&sslcrl=/crl.pem",
            "`sslcrl`",
            "Remove it.",
        ),
        ("postgres", unknown.as_str(), "(number 2)", "Remove it."),
        (
            "mysql",
            "ssl_mode=VERIFY_IDENTITY",
            "`ssl_mode`",
            "Use `ssl-mode`",
        ),
        (
            "mysql",
            "SSL-Mode=VERIFY_IDENTITY",
            "`SSL-Mode`",
            "Use `ssl-mode`",
        ),
        ("mysql", "useSSL=true", "`useSSL`", "Use `ssl-mode`"),
        (
            "mysql",
            "ssl-mode=VERIFY_CA&sslrootcert=/ca.pem",
            "`sslrootcert`",
            "or FERRUM_DB_TLS_CA_CERT_PATH",
        ),
        (
            "mysql",
            "ssl-mode=REQUIRED&ssl_cert=/c.pem",
            "`ssl_cert`",
            "Use `ssl-cert`",
        ),
        (
            "mysql",
            "ssl-mode=REQUIRED&ssl_key=/k.pem",
            "`ssl_key`",
            "Use `ssl-key`",
        ),
    ] {
        for tls_mode in [None, Some("verify-full")] {
            set_store(&env, db_type, &store_url(db_type, query), tls_mode);
            let err = refusal();
            assert!(err.starts_with("FERRUM_DB_URL "), "{query}: {err}");
            assert!(err.contains(named), "{query}: {err}");
            assert!(err.contains(remedy), "{query}: {err}");
            assert!(!err.contains("pem"), "{query}: {err}");
        }
    }

    // Every spelling the drivers read stays accepted.
    for (db_type, query) in [
        (
            "postgres",
            "sslmode=verify-ca&sslrootcert=/a&sslcert=/b&sslkey=/c",
        ),
        (
            "postgres",
            "ssl-mode=verify-ca&ssl-root-cert=/a&ssl-cert=/b&ssl-key=/c",
        ),
        ("postgres", "sslmode=verify-ca&ssl-ca=/a"),
        (
            "mysql",
            "ssl-mode=VERIFY_CA&ssl-ca=/a&ssl-cert=/b&ssl-key=/c&tls-sni-servername=db",
        ),
        ("mysql", "sslmode=VERIFY_CA&sslca=/a&sslcert=/b&sslkey=/c"),
    ] {
        let url = store_url(db_type, query);
        set_store(&env, db_type, &url, None);
        let config = EnvConfig::from_env().unwrap_or_else(|err| panic!("{query}: {err}"));
        assert_eq!(config.effective_db_url(), Ok(Some(url)));
    }
}

#[test]
fn a_fragment_is_refused_because_the_driver_ignores_it() {
    let env = clean_env();
    for db_type in ["postgres", "mysql"] {
        for query in [
            format!("user=edge#{CANARY}"),
            format!("user=edge#{CANARY}&sslmode=verify-full"),
            "user=edge#".to_string(),
        ] {
            for tls_mode in [None, Some("verify-full")] {
                set_store(&env, db_type, &store_url(db_type, &query), tls_mode);
                let err = refusal();
                assert!(err.starts_with("FERRUM_DB_URL contains a `#`"), "{err}");
                assert!(err.contains("`%23`"), "{err}");
                assert!(!err.contains("edge"), "{err}");
            }
        }
    }

    // SQLite has its own URL rules.
    set_store(&env, "sqlite", "sqlite://ferrum.db?mode=rwc#note", None);
    EnvConfig::from_env().expect("a SQLite URL is not read by a network driver");
}

#[test]
fn a_tls_mode_that_cannot_take_effect_is_refused() {
    let env = clean_env();
    let port = format!("port={CANARY}");
    for (db_type, url, reason) in [
        (
            "POSTGRES",
            store_url("postgres", ""),
            "FERRUM_DB_TYPE must be `postgres`",
        ),
        (
            "postgres",
            store_url("mysql", ""),
            "FERRUM_DB_TYPE must be `mysql`",
        ),
        (
            "mysql",
            store_url("postgresql", ""),
            "FERRUM_DB_TYPE must be `postgres`",
        ),
        (
            "mysql",
            "sqlite://ferrum.db".to_string(),
            "is not a MySQL URL",
        ),
        (
            "postgres",
            store_url("postgres", &port),
            "so its `sslmode` cannot be checked against FERRUM_DB_TLS_MODE",
        ),
        (
            "mysql",
            store_url("mysql", "ssl-mode=verify-full"),
            "so its `ssl-mode` cannot be checked against FERRUM_DB_TLS_MODE",
        ),
    ] {
        set_store(&env, db_type, &url, Some("verify-full"));
        let err = refusal();
        assert!(err.starts_with("FERRUM_DB_URL "), "{err}");
        assert!(err.contains(reason), "{db_type} {url}: {err}");
    }
}

#[test]
fn every_store_and_every_entry_point_is_held_to_the_same_rules() {
    let env = clean_env();
    for (bad_query, tls_mode, reason) in [
        ("ssl_mode=verify-full", Some("require"), "`ssl_mode`"),
        ("user=edge#1", Some("require"), "contains a `#`"),
        (
            "port=high",
            Some("require"),
            "cannot be read by the PostgreSQL driver",
        ),
        ("sslmode=verify-ca", None, "without a CA certificate"),
    ] {
        for (key, value, named) in [
            (
                "FERRUM_DB_URL",
                store_url("postgres", bad_query),
                "FERRUM_DB_URL ",
            ),
            (
                "FERRUM_DB_FAILOVER_URLS",
                format!(
                    "{},{}",
                    store_url("postgres", ""),
                    store_url("postgres", bad_query)
                ),
                "FERRUM_DB_FAILOVER_URLS[#2] ",
            ),
            (
                "FERRUM_DB_READ_REPLICA_URL",
                store_url("postgres", bad_query),
                "FERRUM_DB_READ_REPLICA_URL ",
            ),
        ] {
            set_store(&env, "postgres", &store_url("postgres", ""), tls_mode);
            env.unset("FERRUM_DB_FAILOVER_URLS");
            env.unset("FERRUM_DB_READ_REPLICA_URL");
            env.set(key, &value);

            let startup = refusal();
            let validated = validate().expect_err("validate refuses the store");
            env.set("FERRUM_MODE", "migrate");
            env.set("FERRUM_MIGRATE_ACTION", "up");
            let migrate = refusal();
            for err in [startup, validated, migrate] {
                assert!(err.contains(named), "{key} {bad_query}: {err}");
                assert!(err.contains(reason), "{key} {bad_query}: {err}");
            }
        }
    }

    // The URLs are refused where they are built as well, for consumers that do
    // not run the whole startup validation.
    let config = EnvConfig {
        db_type: Some("mysql".to_string()),
        db_url: Some(store_url("mysql", "ssl_mode=VERIFY_IDENTITY")),
        db_failover_urls: vec![store_url("mysql", "user=a#b")],
        db_read_replica_url: Some(store_url("postgres", "")),
        db_tls_mode: Some(DbTlsMode::VerifyFull),
        ..EnvConfig::default()
    };
    for (err, named) in [
        (config.effective_db_url().unwrap_err(), "FERRUM_DB_URL "),
        (
            config.effective_db_failover_urls().unwrap_err(),
            "FERRUM_DB_FAILOVER_URLS[#1] ",
        ),
        (
            config.effective_db_read_replica_url().unwrap_err(),
            "FERRUM_DB_READ_REPLICA_URL ",
        ),
        (
            config.effective_sql_backend().unwrap_err(),
            "FERRUM_DB_URL ",
        ),
    ] {
        assert!(err.starts_with(named), "{err}");
    }
}

#[test]
fn the_ca_is_the_one_the_driver_holds() {
    let env = clean_env();
    use CaSource::{Environment, Url};
    use SqlDriver::{MySql, Postgres};
    let check = |driver: SqlDriver, query: &str, expected: Option<CaSource>| {
        let scheme = match driver {
            Postgres => "postgres",
            MySql => "mysql",
        };
        assert_eq!(
            ca_source(driver, &store_url(scheme, query)),
            Ok(expected),
            "{driver:?} {query}"
        );
    };

    for (driver, query, expected) in [
        (Postgres, "", None),
        (Postgres, "sslrootcert=/ca.pem", Some(Url)),
        (Postgres, "ssl-root-cert=/ca.pem", Some(Url)),
        (Postgres, "ssl-ca=/ca.pem", Some(Url)),
        (Postgres, "ssl_ca=/ca.pem", None),
        // An empty value is a path the driver fails to open.
        (Postgres, "sslrootcert=", None),
        (Postgres, "sslrootcert=%20", None),
        // The last value wins, whichever name it has.
        (Postgres, "sslrootcert=/ca.pem&ssl-ca=", None),
        (Postgres, "ssl-ca=&sslrootcert=/ca.pem", Some(Url)),
        (MySql, "", None),
        (MySql, "ssl-ca=/ca.pem", Some(Url)),
        (MySql, "sslca=/ca.pem", Some(Url)),
        (MySql, "sslrootcert=/ca.pem", None),
        (MySql, "ssl-ca=", None),
        (MySql, "ssl-ca=/ca.pem&sslca=", None),
        (MySql, "sslca=&ssl-ca=/ca.pem", Some(Url)),
    ] {
        check(driver, query, expected);
    }

    // Only the PostgreSQL driver has a variable for it. A URL parameter
    // replaces the variable, an empty one included.
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for ca in ["/ca.pem", pem] {
        env.set("PGSSLROOTCERT", ca);
        check(Postgres, "", Some(Environment));
        check(Postgres, "sslrootcert=/other.pem", Some(Url));
        check(Postgres, "sslrootcert=", None);
        check(MySql, "", None);
    }
    env.set("PGSSLROOTCERT", "");
    check(Postgres, "", None);

    assert_eq!(
        ca_source(Postgres, &store_url("postgres", "port=high")),
        Err(UnreadableUrl)
    );
}

#[test]
fn verify_ca_in_a_url_needs_a_ca() {
    let env = clean_env();
    for (db_type, query, named) in [
        (
            "postgres",
            "sslmode=verify-ca",
            ["`verify-ca`, set by `sslmode`", "`sslrootcert`"],
        ),
        (
            "postgres",
            "ssl-mode=VERIFY-CA&sslrootcert=",
            ["`verify-ca`, set by `ssl-mode`", "`sslrootcert`"],
        ),
        (
            "postgres",
            "sslmode=verify-ca&sslrootcert=/ca.pem&ssl-root-cert=",
            ["`verify-ca`, set by `sslmode`", "`sslrootcert`"],
        ),
        (
            "mysql",
            "ssl-mode=VERIFY_CA",
            ["`VERIFY_CA`, set by `ssl-mode`", "`ssl-ca`"],
        ),
        (
            "mysql",
            "sslmode=verify_ca&ssl-ca=/ca.pem&sslca=",
            ["`VERIFY_CA`, set by `sslmode`", "`ssl-ca`"],
        ),
    ] {
        set_store(&env, db_type, &store_url(db_type, query), None);
        let err = refusal();
        assert!(err.starts_with("FERRUM_DB_URL "), "{query}: {err}");
        assert!(err.contains("`verify-full`"), "{query}: {err}");
        assert!(!err.contains("pem"), "{query}: {err}");
        for part in named {
            assert!(err.contains(part), "{query}: {err}");
        }
    }

    // The other modes do not depend on a configured CA.
    for (db_type, query) in [
        ("postgres", ""),
        ("postgres", "sslmode=require"),
        ("postgres", "sslmode=verify-full"),
        ("postgres", "sslmode=verify-ca&sslmode=verify-full"),
        ("mysql", "ssl-mode=REQUIRED"),
        ("mysql", "ssl-mode=VERIFY_IDENTITY"),
    ] {
        set_store(&env, db_type, &store_url(db_type, query), None);
        EnvConfig::from_env().unwrap_or_else(|err| panic!("{query}: {err}"));
    }
}

#[test]
fn verify_ca_from_the_driver_environment_needs_a_ca_too() {
    let env = clean_env();
    env.set("PGSSLMODE", "verify-ca");
    let start = |url: &str, tls_mode: Option<&str>| {
        set_store(&env, "postgres", url, tls_mode);
        EnvConfig::from_env().map(|_| ())
    };
    let plain = store_url("postgres", "");

    let err = start(&plain, None).expect_err("PGSSLMODE sets the mode of the URL");
    assert!(err.starts_with("FERRUM_DB_URL "), "{err}");
    assert!(err.contains("set by `PGSSLMODE`"), "{err}");

    // A mode in the URL or in FERRUM_DB_TLS_MODE replaces it.
    let own_mode = store_url("postgres", "sslmode=require");
    start(&own_mode, None).expect("the URL sets the mode");
    start(&plain, Some("require")).expect("FERRUM_DB_TLS_MODE sets the mode");
    let own_ca = store_url("postgres", "sslrootcert=/ca.pem");
    start(&own_ca, None).expect("the URL has a CA");

    // The driver uses this CA, so the server is pinned.
    env.set("PGSSLROOTCERT", "/ca.pem");
    start(&plain, None).expect("the driver holds a CA");
    let verify_ca = store_url("postgres", "sslmode=verify-ca");
    start(&verify_ca, None).expect("the driver holds a CA");
}

#[test]
fn a_blank_ca_setting_does_not_satisfy_verify_ca() {
    let env = clean_env();
    for db_type in ["postgres", "mysql"] {
        set_store(&env, db_type, &store_url(db_type, ""), Some("verify-ca"));
        for ca in ["", " "] {
            env.set("FERRUM_DB_TLS_CA_CERT_PATH", ca);
            let err = refusal();
            assert!(
                err.contains("FERRUM_DB_TLS_MODE=verify-ca requires FERRUM_DB_TLS_CA_CERT_PATH"),
                "{db_type} {ca:?}: {err}"
            );
        }

        // Consumers that skip the startup validation get no URL either.
        let config = EnvConfig {
            db_type: Some(db_type.to_string()),
            db_url: Some(store_url(db_type, "")),
            db_tls_mode: Some(DbTlsMode::VerifyCa),
            ..EnvConfig::default()
        };
        let err = config.effective_db_url().unwrap_err();
        assert!(err.contains("without a CA certificate"), "{err}");
    }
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
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    tracing::subscriber::with_default(subscriber, action);
    let bytes = logs.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn skipped_parameters_are_those_the_postgres_driver_skips() {
    let env = clean_env();
    // An explicit password keeps the driver away from any password file.
    env.set("PGPASSWORD", "unused");
    const SKIPPED: &str = "ignoring unrecognized connect parameter";

    for read in [
        "sslmode=require",
        "ssl-mode=require",
        "sslrootcert=/a",
        "ssl-root-cert=/a",
        "ssl-ca=/a",
        "sslcert=/a",
        "ssl-cert=/a",
        "sslkey=/a",
        "ssl-key=/a",
        "statement-cache-capacity=1",
        "host=a",
        "hostaddr=127.0.0.1",
        "port=1",
        "dbname=a",
        "user=a",
        "password=a",
        "application_name=a",
        "options=-c%20a%3Db",
        "options[a]=b",
    ] {
        let url = store_url("postgres", read);
        let logs = captured(|| {
            url.parse::<PgConnectOptions>().expect(read);
        });
        assert!(!logs.contains(SKIPPED), "{read}: {logs}");
        assert_eq!(skipped_parameters(&url), Vec::<String>::new(), "{read}");
    }

    let url = store_url(
        "postgres",
        &format!("connect_timeout=10&user=a&Port=1&{CANARY}&channel_binding={CANARY}"),
    );
    let logs = captured(|| {
        url.parse::<PgConnectOptions>()
            .expect("unknown parameters are only a warning");
    });
    assert_eq!(logs.matches(SKIPPED).count(), 4, "{logs}");
    assert_eq!(
        skipped_parameters(&url),
        [
            "`connect_timeout`",
            "number 3",
            "number 4",
            "`channel_binding`"
        ]
    );

    assert!(skipped_parameters(&store_url("mysql", "connect_timeout=10")).is_empty());
    assert!(skipped_parameters("not a url").is_empty());
}

#[test]
fn startup_names_parameters_without_effect_and_never_a_value() {
    let env = clean_env();
    set_store(
        &env,
        "postgres",
        &store_url(
            "postgres",
            &format!("password=a&{CANARY}&connect_timeout={CANARY}&sslmode=require"),
        ),
        Some("verify-full"),
    );
    let logs = captured(|| {
        EnvConfig::from_env().expect("parameters without effect are only a warning");
    });
    assert!(!logs.contains(CANARY), "{logs}");
    let line = |text: &str| {
        logs.lines()
            .find(|line| line.contains(text))
            .unwrap_or_else(|| panic!("{text}: {logs}"))
            .to_string()
    };
    let skipped = line("does not read these query parameters");
    assert!(skipped.contains("WARN"), "{skipped}");
    assert!(skipped.contains("setting=FERRUM_DB_URL"), "{skipped}");
    assert!(
        skipped.contains("parameters=number 2, `connect_timeout`"),
        "{skipped}"
    );
    let both = line("FERRUM_DB_TLS_* wins");
    assert!(both.contains("parameters=sslmode"), "{both}");
}
