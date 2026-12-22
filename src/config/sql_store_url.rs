//! What the SQLx drivers make of a PostgreSQL or MySQL config-store URL.
//!
//! The pool hands the URL to a driver, and only the driver decides what it
//! means: it matches parameter names exactly, the last value of a parameter
//! wins, a name it does not know is skipped, and everything after a `#` is
//! never looked at. A check that reads the URL by any other rule approves one
//! connection while the pool opens another. So Ferrum's checks ask here. The
//! TLS mode comes from the driver's own parser; the parameter names below are
//! those of the pinned drivers (0.9.1), and `sql_store_url_tests` holds them
//! against the drivers.
//!
//! Diagnostics name the setting and the parameter, never a value.

use sqlx::ConnectOptions;
use sqlx::mysql::{MySqlConnectOptions, MySqlSslMode};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use url::Url;

use crate::config::env_config::DbTlsMode;

/// The SQLx driver that opens a network SQL config store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDriver {
    Postgres,
    MySql,
}

/// What a TLS query parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsParameter {
    Mode,
    CaCert,
    ClientCert,
    ClientKey,
}

impl TlsParameter {
    const ALL: [Self; 4] = [Self::Mode, Self::CaCert, Self::ClientCert, Self::ClientKey];

    /// The Ferrum setting that supplies the same thing for every URL.
    fn setting(self) -> &'static str {
        match self {
            Self::Mode => "FERRUM_DB_TLS_MODE",
            Self::CaCert => "FERRUM_DB_TLS_CA_CERT_PATH",
            Self::ClientCert => "FERRUM_DB_TLS_CLIENT_CERT_PATH",
            Self::ClientKey => "FERRUM_DB_TLS_CLIENT_KEY_PATH",
        }
    }
}

impl SqlDriver {
    /// The driver SQLx's `Any` pool picks for `url`. It goes by the URL scheme
    /// alone and never sees `FERRUM_DB_TYPE`.
    pub fn for_url(url: &str) -> Option<Self> {
        Self::for_scheme(Url::parse(url).ok()?.scheme())
    }

    fn for_scheme(scheme: &str) -> Option<Self> {
        match scheme {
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

    /// The driver that opens the store `setting` configures, or `None` when no
    /// network SQL driver does.
    ///
    /// Ferrum writes the TLS parameters for the driver `FERRUM_DB_TYPE` names,
    /// and the pool picks its driver from the URL. If the two disagree, those
    /// parameters are read by the wrong driver or never written, so that is an
    /// error.
    pub(crate) fn for_store(
        setting: &str,
        url: &str,
        db_type: &str,
    ) -> Result<Option<Self>, String> {
        match (Self::for_db_type(db_type), Self::for_url(url)) {
            // SQLite, or a URL no network driver opens.
            (None, None) => Ok(None),
            (Some(expected), Some(driver)) if expected == driver => Ok(Some(driver)),
            (_, Some(driver)) => Err(format!(
                "{setting} is opened by the {} driver, which its URL scheme selects, so \
                 FERRUM_DB_TYPE must be `{}`.",
                driver.name(),
                driver.db_type()
            )),
            (Some(expected), None) => Err(format!(
                "{setting} is not a {} URL. FERRUM_DB_TYPE={} needs one.",
                expected.name(),
                expected.db_type()
            )),
        }
    }

    fn db_type(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::MySql => "MySQL",
        }
    }

    /// The name Ferrum uses for a TLS parameter of this driver.
    pub(crate) fn tls_parameter_name(self, parameter: TlsParameter) -> &'static str {
        self.tls_parameter_names(parameter).0
    }

    /// The name Ferrum uses for a TLS parameter, and the other names under
    /// which the driver reads it.
    fn tls_parameter_names(
        self,
        parameter: TlsParameter,
    ) -> (&'static str, &'static [&'static str]) {
        match (self, parameter) {
            (Self::Postgres, TlsParameter::Mode) => ("sslmode", &["ssl-mode"]),
            (Self::Postgres, TlsParameter::CaCert) => ("sslrootcert", &["ssl-root-cert", "ssl-ca"]),
            (Self::Postgres, TlsParameter::ClientCert) => ("sslcert", &["ssl-cert"]),
            (Self::Postgres, TlsParameter::ClientKey) => ("sslkey", &["ssl-key"]),
            (Self::MySql, TlsParameter::Mode) => ("ssl-mode", &["sslmode"]),
            (Self::MySql, TlsParameter::CaCert) => ("ssl-ca", &["sslca"]),
            (Self::MySql, TlsParameter::ClientCert) => ("ssl-cert", &["sslcert"]),
            (Self::MySql, TlsParameter::ClientKey) => ("ssl-key", &["sslkey"]),
        }
    }

    /// `name`, if the driver reads `parameter` under exactly that name.
    fn spelling(self, parameter: TlsParameter, name: &str) -> Option<&'static str> {
        let (canonical, aliases) = self.tls_parameter_names(parameter);
        std::iter::once(canonical)
            .chain(aliases.iter().copied())
            .find(|spelling| *spelling == name)
    }

    /// `name`, if the driver reads it as one of the TLS parameters that
    /// `FERRUM_DB_TLS_*` also sets.
    fn tls_spelling(self, name: &str) -> Option<&'static str> {
        TlsParameter::ALL
            .into_iter()
            .find_map(|parameter| self.spelling(parameter, name))
    }
}

/// The driver could not read the URL. Carries no detail on purpose: the parse
/// error can quote a value from the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadableUrl;

/// The TLS mode a connection to a URL uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveTlsMode {
    pub mode: DbTlsMode,
    /// The query parameter that set it, as spelled in the URL. `None` means the
    /// URL sets no mode, so the driver used its default or, for PostgreSQL,
    /// `PGSSLMODE`.
    pub parameter: Option<&'static str>,
}

/// Where a driver takes the CA certificate of a connection from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaSource {
    /// A query parameter of the URL.
    Url,
    /// `PGSSLROOTCERT`. The PostgreSQL driver uses it for a URL that has no CA
    /// parameter.
    Environment,
}

/// Run `parse` without the driver's log events.
///
/// While it parses, the PostgreSQL driver logs unknown URL parameters with
/// their values and malformed password-file lines in full. A check is not a
/// connection, so it stays silent.
fn without_driver_logs<T>(parse: impl FnOnce() -> T) -> T {
    tracing::dispatcher::with_default(&tracing::Dispatch::none(), parse)
}

/// `url` for a driver that is not to look for a password anywhere else: without
/// one in the URL, the PostgreSQL driver would go and read the password file.
fn parse_without_password_file(driver: SqlDriver, url: &str) -> Result<Url, UnreadableUrl> {
    let mut parsed = Url::parse(url).map_err(|_| UnreadableUrl)?;
    if driver == SqlDriver::Postgres {
        parsed.query_pairs_mut().append_pair("password", "unused");
    }
    Ok(parsed)
}

/// What `driver` holds after it parsed `url` and applied its own environment
/// variables and defaults, in the URL form the driver exports.
///
/// For PostgreSQL this reads the password file if neither the URL nor the
/// environment has a password. Connects to nothing.
pub(crate) fn resolved_options(driver: SqlDriver, url: &str) -> Result<Url, UnreadableUrl> {
    // The driver formats a URL out of the user name and the host, and panics
    // when the result does not parse. The password has been looked up at that
    // point and nothing else depends on either, so both are replaced.
    const USER: &str = "ferrum";
    const HOST: &str = "localhost";

    without_driver_logs(|| -> Result<Url, UnreadableUrl> {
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
    })
}

/// The TLS mode `driver` uses when it opens `url`, read by the driver itself.
///
/// Connects to nothing and reads no file.
pub fn effective_tls_mode(driver: SqlDriver, url: &str) -> Result<EffectiveTlsMode, UnreadableUrl> {
    let parsed = parse_without_password_file(driver, url)?;
    let parameter = parsed
        .query_pairs()
        .filter_map(|(name, _)| driver.spelling(TlsParameter::Mode, &name))
        .last();
    let mode = match driver {
        SqlDriver::Postgres => {
            let options = without_driver_logs(|| PgConnectOptions::from_url(&parsed))
                .map_err(|_| UnreadableUrl)?;
            match options.get_ssl_mode() {
                PgSslMode::Disable => DbTlsMode::Disable,
                PgSslMode::Allow => DbTlsMode::Allow,
                PgSslMode::Prefer => DbTlsMode::Prefer,
                PgSslMode::Require => DbTlsMode::Require,
                PgSslMode::VerifyCa => DbTlsMode::VerifyCa,
                PgSslMode::VerifyFull => DbTlsMode::VerifyFull,
            }
        }
        SqlDriver::MySql => {
            let options = without_driver_logs(|| MySqlConnectOptions::from_url(&parsed))
                .map_err(|_| UnreadableUrl)?;
            match options.get_ssl_mode() {
                MySqlSslMode::Disabled => DbTlsMode::Disable,
                MySqlSslMode::Preferred => DbTlsMode::Prefer,
                MySqlSslMode::Required => DbTlsMode::Require,
                MySqlSslMode::VerifyCa => DbTlsMode::VerifyCa,
                MySqlSslMode::VerifyIdentity => DbTlsMode::VerifyFull,
            }
        }
    };
    Ok(EffectiveTlsMode { mode, parameter })
}

/// Where `driver` takes the CA certificate from when it opens `url`, read back
/// from the driver's own options. `None` means it has no CA and uses its bundled
/// public roots, or that the value is empty and it cannot connect at all.
///
/// Connects to nothing and reads no file.
pub fn ca_source(driver: SqlDriver, url: &str) -> Result<Option<CaSource>, UnreadableUrl> {
    let parsed = parse_without_password_file(driver, url)?;
    let parameter = driver.tls_parameter_name(TlsParameter::CaCert);
    let has_ca = resolved_options(driver, parsed.as_str())?
        .query_pairs()
        // The driver exports a path as `file: <path>`.
        .any(|(name, value)| {
            let ca = value.strip_prefix("file:").unwrap_or(&value);
            name == parameter && !ca.trim().is_empty()
        });
    if !has_ca {
        return Ok(None);
    }
    let in_url = parsed
        .query_pairs()
        .any(|(name, _)| driver.spelling(TlsParameter::CaCert, &name).is_some());
    Ok(Some(if in_url {
        CaSource::Url
    } else {
        CaSource::Environment
    }))
}

/// Refuse `url`, the URL a store is opened with, unless `driver` opens it with
/// exactly the mode `FERRUM_DB_TLS_MODE` asks for.
pub(crate) fn require_tls_mode(
    setting: &str,
    url: &str,
    driver: SqlDriver,
    mode: DbTlsMode,
) -> Result<(), String> {
    let parameter = driver.tls_parameter_name(TlsParameter::Mode);
    let effective = effective_tls_mode(driver, url).map_err(|UnreadableUrl| {
        format!(
            "{setting} cannot be read by the {} driver, so its `{parameter}` cannot be checked \
             against FERRUM_DB_TLS_MODE. Look for a query parameter with a value the driver does \
             not accept.",
            driver.name()
        )
    })?;
    if effective.mode == mode {
        return Ok(());
    }
    Err(format!(
        "{setting} would be opened with another `{parameter}` than FERRUM_DB_TLS_MODE asks for."
    ))
}

/// Refuse `url`, the URL a store is opened with, if its driver opens it with
/// `verify-ca` and without a CA certificate.
///
/// `verify-ca` does not check the hostname, so the CA is the only thing that
/// identifies the server, and the bundled public roots identify none. This is
/// the rule `FERRUM_DB_TLS_MODE=verify-ca` follows, for a mode that comes from
/// the URL or from `PGSSLMODE`. A CA from `PGSSLROOTCERT` counts, because the
/// driver uses it.
///
/// Says nothing about a URL the driver cannot read: no connection comes of it.
pub(crate) fn refuse_verify_ca_without_ca(setting: &str, url: &str) -> Result<(), String> {
    let Some(driver) = SqlDriver::for_url(url) else {
        return Ok(());
    };
    let Ok(effective) = effective_tls_mode(driver, url) else {
        return Ok(());
    };
    if effective.mode != DbTlsMode::VerifyCa || matches!(ca_source(driver, url), Ok(Some(_))) {
        return Ok(());
    }
    let (mode, alternative) = match driver {
        SqlDriver::Postgres => ("verify-ca", "`verify-full`"),
        SqlDriver::MySql => ("VERIFY_CA", "`VERIFY_IDENTITY` (`verify-full`)"),
    };
    Err(format!(
        "{setting} is opened with `{mode}`, set by `{}`, but without a CA certificate. `{mode}` \
         does not check the database hostname, so without a CA nothing identifies the server. Set \
         `{}`, or use {alternative}, which checks the hostname.",
        effective.parameter.unwrap_or("PGSSLMODE"),
        driver.tls_parameter_name(TlsParameter::CaCert)
    ))
}

/// Refuse a URL with a part that would silently have no effect on TLS: a
/// fragment, or a TLS parameter under a name the driver does not read.
///
/// Says nothing about a URL that no network SQL driver opens.
pub(crate) fn refuse_ignored_parts(setting: &str, url: &str) -> Result<(), String> {
    let Some((driver, parsed)) = parse(url) else {
        return Ok(());
    };
    if parsed.fragment().is_some() {
        return Err(format!(
            "{setting} contains a `#`. The {} driver ignores it and everything after it, query \
             parameters included. Write a `#` that belongs to a value as `%23`.",
            driver.name()
        ));
    }
    for (index, (name, _)) in parsed.query_pairs().enumerate() {
        if driver.tls_spelling(&name).is_some()
            || (driver == SqlDriver::MySql && name == "tls-sni-servername")
            || !looks_like_tls(&name)
        {
            continue;
        }
        let remedy = match intended_tls_parameter(&name) {
            Some(parameter) => format!(
                "Use `{}`, spelled exactly like that, or {}.",
                driver.tls_parameter_name(parameter),
                parameter.setting()
            ),
            None => "Remove it.".to_string(),
        };
        return Err(format!(
            "{setting} has a TLS query parameter ({}) that the {} driver does not read, so it \
             would have no effect. {remedy}",
            describe_parameter(index, &name),
            driver.name()
        ));
    }
    Ok(())
}

/// The TLS parameters of `url` that `FERRUM_DB_TLS_*` also sets.
pub(crate) fn tls_parameters(url: &str) -> Vec<&'static str> {
    let Some((driver, parsed)) = parse(url) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (name, _) in parsed.query_pairs() {
        if let Some(name) = driver.tls_spelling(&name)
            && !found.contains(&name)
        {
            found.push(name);
        }
    }
    found
}

/// The query parameters of a PostgreSQL URL that the driver skips, described
/// without their values.
///
/// The driver reports each of them itself, with its value and on every new
/// connection. The gateway's log output drops that record
/// (`crate::logging::CREDENTIAL_DUMPING_LOG_EVENTS`), and startup reports these
/// instead.
pub fn skipped_parameters(url: &str) -> Vec<String> {
    // Everything but the TLS parameters. `options[name]` is read as well.
    const READ: &[&str] = &[
        "statement-cache-capacity",
        "host",
        "hostaddr",
        "port",
        "dbname",
        "user",
        "password",
        "application_name",
        "options",
    ];
    let Some((SqlDriver::Postgres, parsed)) = parse(url) else {
        return Vec::new();
    };
    parsed
        .query_pairs()
        .enumerate()
        .filter(|(_, (name, _))| {
            !READ.contains(&name.as_ref())
                && !name.starts_with("options[")
                && SqlDriver::Postgres.tls_spelling(name).is_none()
        })
        .map(|(index, (name, _))| describe_parameter(index, &name))
        .collect()
}

fn parse(url: &str) -> Option<(SqlDriver, Url)> {
    let parsed = Url::parse(url).ok()?;
    let driver = SqlDriver::for_scheme(parsed.scheme())?;
    Some((driver, parsed))
}

/// `name` in lower case and without separators: how another client, or a typo,
/// may write a parameter that the driver matches exactly.
fn plain(name: &str) -> String {
    name.chars()
        .filter(|character| !matches!(character, '-' | '_'))
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn looks_like_tls(name: &str) -> bool {
    let name = plain(name);
    ["ssl", "tls"]
        .iter()
        .any(|word| name.starts_with(word) || name.ends_with(word))
}

/// The parameter that a TLS name the driver does not read stands for.
fn intended_tls_parameter(name: &str) -> Option<TlsParameter> {
    match plain(name).as_str() {
        "sslmode" | "tlsmode" | "ssl" | "tls" | "usessl" | "usetls" | "requiressl"
        | "requiretls" => Some(TlsParameter::Mode),
        "sslrootcert" | "sslca" | "sslcafile" | "tlsca" | "tlscafile" => Some(TlsParameter::CaCert),
        "sslcert" | "tlscert" => Some(TlsParameter::ClientCert),
        "sslkey" | "tlskey" => Some(TlsParameter::ClientKey),
        _ => None,
    }
}

/// How a diagnostic refers to the query parameter at `index`.
///
/// An unescaped `&` in a value turns the rest of that value into a parameter
/// name. So only names that are known to be names are shown; any other is
/// identified by its position, counted from 1.
fn describe_parameter(index: usize, name: &str) -> String {
    /// libpq connection parameters the driver has no equivalent for.
    const LIBPQ_ONLY: &[&str] = &[
        "channel_binding",
        "client_encoding",
        "connect_timeout",
        "fallback_application_name",
        "gssdelegation",
        "gssencmode",
        "gsslib",
        "keepalives",
        "keepalives_count",
        "keepalives_idle",
        "keepalives_interval",
        "krbsrvname",
        "load_balance_hosts",
        "passfile",
        "replication",
        "require_auth",
        "requirepeer",
        "service",
        "ssl_max_protocol_version",
        "ssl_min_protocol_version",
        "sslcertmode",
        "sslcompression",
        "sslcrl",
        "sslcrldir",
        "sslnegotiation",
        "sslpassword",
        "sslsni",
        "target_session_attrs",
        "tcp_user_timeout",
    ];
    if LIBPQ_ONLY.contains(&name) || intended_tls_parameter(name).is_some() {
        format!("`{name}`")
    } else {
        format!("number {}", index + 1)
    }
}
