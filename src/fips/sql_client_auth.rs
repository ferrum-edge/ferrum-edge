//! How the gateway logs in to a SQL config store while FIPS mode is enforced
//! (issue #8110).
//!
//! `sqlx-postgres` and `sqlx-mysql` answer a password challenge themselves:
//! SCRAM-SHA-256 with the `hmac` and `sha2` crates and MD5 with `md-5` for
//! PostgreSQL, `mysql_native_password` with `sha1` and `caching_sha2_password`
//! with `sha2` for MySQL. None of that reaches the selected module, and the
//! driver offers no hook that would let it. A TLS client certificate does: the
//! handshake signature comes from the process-default rustls provider. So an
//! enforcing gateway logs in with a client certificate and holds no password.
//!
//! # What an absent password does in the pinned drivers (0.9.1)
//!
//! - MySQL: nothing is hashed. The driver sends an empty authentication
//!   response, before and after an authentication switch, and the RSA exchange
//!   is only used without TLS. The login succeeds if the account has an empty
//!   password, and then the account's `REQUIRE` clause is what authenticates
//!   the gateway.
//! - PostgreSQL: the server picks the method. With the `cert` method it asks
//!   for nothing. If it asks for SCRAM or MD5 anyway, the driver runs that
//!   exchange over an empty password, outside the module. PostgreSQL clears an
//!   empty password instead of storing it, so the login then fails, but the
//!   digest has been computed. Only the server's `pg_hba.conf` can prevent
//!   that; `docs/fips.md` says so.

use sqlx::ConnectOptions;
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;

/// The SQLx driver that opens a network SQL config store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDriver {
    Postgres,
    MySql,
}

impl SqlDriver {
    /// The driver SQLx's `Any` pool picks for `url`. It goes by the URL scheme
    /// alone and never sees `FERRUM_DB_TYPE`.
    pub fn for_url(url: &str) -> Option<Self> {
        match url::Url::parse(url).ok()?.scheme() {
            "postgres" | "postgresql" => Some(Self::Postgres),
            "mysql" | "mariadb" => Some(Self::MySql),
            _ => None,
        }
    }

    /// The driver a `FERRUM_DB_TYPE` value stands for. Exact, like every other
    /// reader of that setting.
    fn for_db_type(db_type: &str) -> Option<Self> {
        match db_type {
            "postgres" => Some(Self::Postgres),
            "mysql" => Some(Self::MySql),
            _ => None,
        }
    }

    fn db_type(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::MySql => "MySQL",
        }
    }

    /// The URL parameters that carry the client certificate and key.
    fn client_identity_params(self) -> &'static str {
        match self {
            Self::Postgres => "`sslcert` and `sslkey`",
            Self::MySql => "`ssl-cert` and `ssl-key`",
        }
    }
}

/// Where a driver takes its password from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    UserInfo,
    QueryParameter,
    PgPasswordEnv,
    PgPassFile,
}

impl PasswordSource {
    /// Completes "it takes a password from ...".
    fn describe(self) -> &'static str {
        match self {
            Self::UserInfo => "the user information of the URL (`user:password@`)",
            Self::QueryParameter => "the `password` query parameter of the URL",
            Self::PgPasswordEnv => "the PGPASSWORD environment variable",
            Self::PgPassFile => {
                "the PostgreSQL password file (PGPASSFILE, or `.pgpass` in the home directory)"
            }
        }
    }
}

/// The driver could not read the URL. Carries no detail on purpose: the parse
/// error can quote a value from the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadableUrl;

/// Which source, if any, gives `driver` a non-empty password for `url`.
///
/// The driver itself answers: the URL is parsed into its own connect options,
/// which also applies `PGPASSWORD` and the password file with the driver's
/// precedence and matching rules, and the result is read back. A second
/// implementation of those rules here could disagree with the one that logs in.
///
/// Reads the environment and, for PostgreSQL, the password file. Connects to
/// nothing.
pub fn password_source(
    driver: SqlDriver,
    url: &str,
) -> Result<Option<PasswordSource>, UnreadableUrl> {
    // The export below formats a URL out of the user name and the host, and
    // the driver panics when the result does not parse. Neither one decides
    // the password any more at that point, so both are replaced.
    const USER: &str = "ferrum";
    const HOST: &str = "localhost";

    // While parsing, the PostgreSQL driver logs unknown URL parameters with
    // their values and malformed password-file lines in full. This is a check,
    // not a connection, so it stays silent.
    let resolved = tracing::dispatcher::with_default(
        &tracing::Dispatch::none(),
        || -> Result<url::Url, UnreadableUrl> {
            Ok(match driver {
                SqlDriver::Postgres => url
                    .parse::<PgConnectOptions>()
                    .map_err(|_| UnreadableUrl)?
                    .username(USER)
                    .host(HOST)
                    .to_url_lossy(),
                SqlDriver::MySql => url
                    .parse::<MySqlConnectOptions>()
                    .map_err(|_| UnreadableUrl)?
                    .username(USER)
                    .host(HOST)
                    .to_url_lossy(),
            })
        },
    )?;
    if resolved.password().unwrap_or_default().is_empty() {
        return Ok(None);
    }

    // Name the source, in the driver's order of precedence. The MySQL driver
    // reads the user information only.
    let configured = url::Url::parse(url).map_err(|_| UnreadableUrl)?;
    let source = match driver {
        SqlDriver::MySql => PasswordSource::UserInfo,
        SqlDriver::Postgres => {
            if configured.query_pairs().any(|(key, _)| key == "password") {
                PasswordSource::QueryParameter
            } else if configured.password().is_some() {
                PasswordSource::UserInfo
            } else if std::env::var("PGPASSWORD").is_ok() {
                PasswordSource::PgPasswordEnv
            } else {
                PasswordSource::PgPassFile
            }
        }
    };
    Ok(Some(source))
}

/// Refuse a SQL config-store URL that does not log in with a client
/// certificate and without a password.
///
/// `url` is the URL the store is opened with, `FERRUM_DB_TLS_*` parameters
/// included; `setting` is the environment variable it came from. Diagnostics
/// name the setting and the password source, never a value from either.
pub(super) fn check_store_url(setting: &str, url: &str, db_type: &str) -> Result<(), String> {
    let driver = match (SqlDriver::for_db_type(db_type), SqlDriver::for_url(url)) {
        // SQLite, or a URL no network driver opens.
        (None, None) => return Ok(()),
        (Some(expected), Some(driver)) if expected == driver => driver,
        (_, Some(driver)) => {
            return Err(format!(
                "{setting} is opened by the {} driver, which its URL scheme selects, so \
                 FERRUM_DB_TYPE must be `{}` while FIPS mode is enforced.",
                driver.name(),
                driver.db_type()
            ));
        }
        (Some(expected), None) => {
            return Err(format!(
                "{setting} is not a {} URL. FERRUM_DB_TYPE={} needs one while FIPS mode is \
                 enforced.",
                expected.name(),
                expected.db_type()
            ));
        }
    };

    let password = password_source(driver, url).map_err(|UnreadableUrl| {
        format!(
            "{setting} cannot be read by the {} driver, so how it logs in cannot be checked. It is \
             refused while FIPS mode is enforced.",
            driver.name()
        )
    })?;
    let mut problems = Vec::new();
    if let Some(source) = password {
        problems.push(format!("it takes a password from {}", source.describe()));
    }
    if !crate::config::db_tls_snapshot::has_client_identity(url, db_type) {
        problems.push(format!(
            "it has no client certificate and key (FERRUM_DB_TLS_CLIENT_CERT_PATH and \
             FERRUM_DB_TLS_CLIENT_KEY_PATH, or {} in the URL)",
            driver.client_identity_params()
        ));
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{setting} is refused while FIPS mode is enforced: {}. The {} driver computes password \
         authentication outside the validated module, so the gateway must log in with a client \
         certificate and no password. See docs/fips.md.",
        problems.join(", and "),
        driver.name()
    ))
}

/// Give a PostgreSQL URL an explicit empty password.
///
/// The driver parses the URL again for every new connection and, when the URL
/// carries no password, reads `PGPASSWORD` and the password file again. Without
/// this, a password file that appears after startup would be used by the next
/// connection even though admission found none. An empty password in the URL
/// stops that lookup and is otherwise the same as no password. The MySQL driver
/// has no such lookup.
pub fn without_ambient_password(url: String) -> String {
    if SqlDriver::for_url(&url) != Some(SqlDriver::Postgres) {
        return url;
    }
    let Ok(mut parsed) = url::Url::parse(&url) else {
        return url;
    };
    parsed.query_pairs_mut().append_pair("password", "");
    parsed.into()
}
