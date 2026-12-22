//! Environment variable and `ferrum.conf` parsing for gateway runtime settings.
//!
//! **Three-tier resolution** (highest precedence first):
//! 1. Environment variable (`std::env::var`)
//! 2. Conf file value (`ferrum.conf`, parsed by `ConfFile`)
//! 3. Hardcoded default in this file
//!
//! The `resolve_var()` helper implements this precedence chain and logs an
//! info message when a conf file value is overridden by an env var, helping
//! operators debug "why isn't my conf file change taking effect?" issues.

use super::conf_file::ConfFile;
use super::db_backend::redact_url;
use crate::ebpf::NodeAgentProxyMode;
use crate::k8s_controller::watcher::{
    K8S_WATCH_IDLE_RELIST_SECS_DEFAULT, K8S_WATCH_IDLE_RELIST_SECS_MAX,
    K8S_WATCH_IDLE_RELIST_SECS_MIN,
};
use crate::plugins::utils::fault_delay::DEFAULT_MAX_CONCURRENT_FAULT_DELAYS;
use crate::tls::inventory_cache::DEFAULT_SNAPSHOT_TTL_SECONDS;
use crate::util::cidr::CidrSet;
use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::Arc;

#[macro_use]
#[path = "env_config_macro.rs"]
mod env_config_macro;

pub(crate) use env_config_macro::EnvValue;

pub const DEFAULT_TLS_MANAGED_STORE_PATH: &str = "./ferrum-managed-tls";

/// Set by the gateway binary's entry point; see
/// [`use_working_directory_tls_managed_store_default`].
static TLS_STORE_CWD_DEFAULT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Private per-process store directory for every process that has not opted
/// into the working-directory default.
static TLS_STORE_PROCESS_DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Make an unconfigured `FERRUM_TLS_MANAGED_STORE_PATH` resolve to the
/// documented working-directory default, [`DEFAULT_TLS_MANAGED_STORE_PATH`].
///
/// Only the gateway binary calls this, first thing in `main`. Every other
/// process that links the library — above all the Rust test harnesses, which
/// Cargo runs from the repository root — instead gets a private directory
/// under the system temporary directory, unique to that process. A test that
/// reaches the process-global managed-TLS, ACME, lease, or TLS event stores
/// without configuring a path therefore cannot write into the checkout or
/// share persistent TLS state with another run (issue #5706). An explicit,
/// non-empty path from the environment or `ferrum.conf` wins in both cases.
pub fn use_working_directory_tls_managed_store_default() {
    TLS_STORE_CWD_DEFAULT.store(true, std::sync::atomic::Ordering::Release);
}

pub fn tls_managed_store_path_from_env() -> String {
    match crate::config::conf_file::resolve_ferrum_var("FERRUM_TLS_MANAGED_STORE_PATH") {
        Some(path) if !path.is_empty() => path,
        _ => unconfigured_tls_managed_store_path(),
    }
}

fn unconfigured_tls_managed_store_path() -> String {
    if TLS_STORE_CWD_DEFAULT.load(std::sync::atomic::Ordering::Acquire) {
        return DEFAULT_TLS_MANAGED_STORE_PATH.to_string();
    }
    TLS_STORE_PROCESS_DEFAULT
        .get_or_init(process_private_tls_managed_store_path)
        .clone()
}

/// The directory is only named here; the stores create it privately on first
/// use, so a process that never opens one leaves nothing behind.
fn process_private_tls_managed_store_path() -> String {
    let pid = std::process::id();
    let nonce = uuid::Uuid::new_v4().simple();
    let name = format!("ferrum-managed-tls-{pid}-{nonce}");
    let path = std::env::temp_dir().join(name);
    path.to_string_lossy().into_owned()
}

/// Default bound on waiting for the shared managed-TLS/ACME store lock.
pub const DEFAULT_TLS_STORE_LOCK_TIMEOUT_SECONDS: u64 = 10;

/// Upper bound for `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` (24 hours, the
/// same ceiling as `FERRUM_SHUTDOWN_DRAIN_SECONDS`). Larger values are refused
/// at the configuration boundary instead of silently never firing.
pub const MAX_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS: u64 = 86_400;
/// Settings key for that bound.
pub const TLS_STORE_LOCK_TIMEOUT_KEY: &str = "FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS";
const MIN_TLS_STORE_LOCK_TIMEOUT_SECONDS: u64 = 1;
const MAX_TLS_STORE_LOCK_TIMEOUT_SECONDS: u64 = 120;

/// How long a managed TLS / ACME store mutation waits for the cross-instance
/// advisory lock before failing closed (`FERRUM_TLS_STORE_LOCK_TIMEOUT_SECONDS`).
///
/// Read directly rather than through `EnvConfig` because the stores are opened
/// lazily by the admin API, the `managed://` / `acme://` source loaders, and the
/// renewal scheduler — all of which can run before or without a full
/// `EnvConfig`.
///
/// # Absent, clamped, and malformed are three different things
///
/// * **Absent** — the key appears in neither the environment nor `ferrum.conf` —
///   selects [`DEFAULT_TLS_STORE_LOCK_TIMEOUT_SECONDS`]. That is the documented
///   default, not a fallback from a failure.
/// * **A valid number outside the supported range** is clamped to
///   `[1, 120]` seconds, which is the documented contract for this setting: the
///   operator asked for a bound and gets the nearest supported one.
/// * **A malformed value** — anything present that is not a whole number of
///   seconds, blank included — is an **error**. Quietly substituting the
///   default here would make a documented availability/security control lie: an
///   operator who set `30s`, `sixty`, or nothing at all after the `=` would be
///   told nothing and would run on a 10-second bound they never chose. A
///   configured-but-unusable value is surfaced wherever the shared store is
///   opened and fails that open closed.
///
/// The error names the variable and the rule, never the configured value:
/// external-secret suffixes apply to every `FERRUM_*` key, so the value must
/// not be echoed into a diagnostic (`secrets::is_external_secret_key`).
pub fn tls_store_lock_timeout_from_env() -> Result<std::time::Duration, String> {
    parse_tls_store_lock_timeout(
        crate::config::conf_file::resolve_ferrum_var(TLS_STORE_LOCK_TIMEOUT_KEY).as_deref(),
    )
}

/// The parsing/validation half of [`tls_store_lock_timeout_from_env`], split out
/// from the environment read.
///
/// `None` is "the key is configured nowhere". Keeping the decision pure is what
/// lets the three-outcome contract above be tested exhaustively without any
/// test mutating a process-wide `FERRUM_*` variable that concurrently running
/// store-open tests in the same binary would read.
pub fn parse_tls_store_lock_timeout(raw: Option<&str>) -> Result<std::time::Duration, String> {
    let seconds = match raw {
        None => DEFAULT_TLS_STORE_LOCK_TIMEOUT_SECONDS,
        Some(value) => value.trim().parse::<u64>().map_err(|_| {
            format!(
                "{TLS_STORE_LOCK_TIMEOUT_KEY} must be a whole number of seconds; \
                 the configured value is not"
            )
        })?,
    };
    Ok(std::time::Duration::from_secs(seconds.clamp(
        MIN_TLS_STORE_LOCK_TIMEOUT_SECONDS,
        MAX_TLS_STORE_LOCK_TIMEOUT_SECONDS,
    )))
}

/// Settings key for the per-fetch external secret timeout.
pub const SECRET_FETCH_TIMEOUT_SECONDS_KEY: &str = "FERRUM_SECRET_FETCH_TIMEOUT_SECONDS";
/// Default per-fetch external secret timeout, used only when the key is
/// configured nowhere.
pub const DEFAULT_SECRET_FETCH_TIMEOUT_SECONDS: u64 = 30;
/// Smallest accepted per-fetch external secret timeout. `0` is refused rather
/// than treated as "no timeout": a zero deadline fails any fetch that yields
/// even once.
pub const MIN_SECRET_FETCH_TIMEOUT_SECONDS: u64 = 1;
/// Largest accepted per-fetch external secret timeout (ten minutes), the same
/// ceiling as `FERRUM_ACME_RENEW_POLL_TIMEOUT_SECONDS`, the other bound on a
/// single call to an external service.
pub const HARD_MAX_SECRET_FETCH_TIMEOUT_SECONDS: u64 = 600;

/// Pure parse/validation for `FERRUM_SECRET_FETCH_TIMEOUT_SECONDS`.
///
/// The secrets registry reads the raw value itself (from the process
/// environment for startup resolution, conf-file-aware for later runtime
/// fetches) and [`EnvConfig`] validates the conf-file-aware value, so all three
/// share this one rule. `None` means the key is configured nowhere and selects
/// [`DEFAULT_SECRET_FETCH_TIMEOUT_SECONDS`]. A configured value that is not a
/// whole number of seconds in
/// `[MIN_SECRET_FETCH_TIMEOUT_SECONDS, HARD_MAX_SECRET_FETCH_TIMEOUT_SECONDS]`,
/// blank included, is an error instead of a silent fallback to the default.
///
/// The error names the variable and the accepted range, never the configured
/// value: every `FERRUM_*` key may itself be sourced from an external secret.
pub fn parse_secret_fetch_timeout(raw: Option<&str>) -> Result<std::time::Duration, String> {
    let seconds = match raw {
        None => DEFAULT_SECRET_FETCH_TIMEOUT_SECONDS,
        Some(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| secret_fetch_timeout_contract_error())?,
    };
    let accepted = MIN_SECRET_FETCH_TIMEOUT_SECONDS..=HARD_MAX_SECRET_FETCH_TIMEOUT_SECONDS;
    if !accepted.contains(&seconds) {
        return Err(secret_fetch_timeout_contract_error());
    }
    Ok(std::time::Duration::from_secs(seconds))
}

fn secret_fetch_timeout_contract_error() -> String {
    format!(
        "{SECRET_FETCH_TIMEOUT_SECONDS_KEY} must be a whole number of seconds between \
         {MIN_SECRET_FETCH_TIMEOUT_SECONDS} and {HARD_MAX_SECRET_FETCH_TIMEOUT_SECONDS}"
    )
}

/// Operator-pinned identity for this instance's shared TLS store leases
/// (`FERRUM_TLS_STORE_INSTANCE_ID`).
///
/// Returned **verbatim**: `tls::lease` validates it and fails closed on an
/// empty, overlong, or otherwise unusable value. Trimming or filtering here
/// would be a silent normalization, and normalizing two distinct configured
/// identities onto one is precisely what lets two replicas collide on a single
/// renewal claim. A setting that is simply absent yields `None`, which selects
/// the always-distinct generated identity.
pub fn tls_store_instance_id_from_env() -> Option<String> {
    crate::config::conf_file::resolve_ferrum_var(TLS_STORE_INSTANCE_ID_KEY)
}

/// Settings key for the operator-pinned TLS store lease identity.
pub const TLS_STORE_INSTANCE_ID_KEY: &str = "FERRUM_TLS_STORE_INSTANCE_ID";

/// Refuse, at settings time, the lazily read TLS store settings that the
/// stores would otherwise reject only at first use (issue #7710).
///
/// The store limits and the lease identity are read again where they are
/// used; those checks stay as a backstop. Parsing them once here, with the
/// same parsers, makes `ferrum-edge validate` and startup fail with the same
/// messages instead of passing and then failing every ACME read or renewal
/// scan. `resolve` returns the configured value of a key (`None` = unset).
pub fn validate_tls_store_settings(resolve: impl Fn(&str) -> Option<String>) -> Result<(), String> {
    parse_tls_store_max_document_bytes(resolve(TLS_STORE_MAX_DOCUMENT_BYTES_KEY).as_deref())?;
    parse_tls_managed_max_records(resolve(TLS_MANAGED_MAX_RECORDS_KEY).as_deref())?;
    parse_tls_acme_max_certificates(resolve(TLS_ACME_MAX_CERTIFICATES_KEY).as_deref())?;
    parse_tls_acme_max_accounts(resolve(TLS_ACME_MAX_ACCOUNTS_KEY).as_deref())?;
    parse_tls_acme_terminal_order_history(resolve(TLS_ACME_TERMINAL_ORDER_HISTORY_KEY).as_deref())?;
    if let Some(instance_id) = resolve(TLS_STORE_INSTANCE_ID_KEY) {
        crate::tls::lease::validate_instance_id(&instance_id)
            .map_err(|reason| format!("{TLS_STORE_INSTANCE_ID_KEY} is invalid: {reason}"))?;
    }
    Ok(())
}

/// Settings key for the TLS material source byte ceiling.
pub const TLS_MAX_MATERIAL_SIZE_BYTES_KEY: &str = "FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES";
/// Default / recommended TLS material source byte ceiling (4 MiB).
pub const DEFAULT_TLS_MAX_MATERIAL_SIZE_BYTES: usize = 4 * 1024 * 1024;
/// Minimum accepted TLS material source byte ceiling.
pub const MIN_TLS_MAX_MATERIAL_SIZE_BYTES: usize = 1;
/// Hard maximum TLS material source byte ceiling (4 MiB).
///
/// This is intentionally finite and equal to the default: `0` is rejected (never
/// unlimited), and the ceiling cannot be raised past the shared PEM parse
/// admission bound.
pub const HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Settings key for the process-wide TLS source blocking-work concurrency cap.
pub const TLS_SOURCE_MAX_BLOCKING_CONCURRENCY_KEY: &str =
    "FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY";
/// Default TLS source blocking-work concurrency cap.
pub const DEFAULT_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY: usize = 8;
/// Hard maximum TLS source blocking-work concurrency cap.
pub const HARD_MAX_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY: usize = 256;
/// Settings key for the end-to-end TLS source load deadline.
pub const TLS_SOURCE_LOAD_TIMEOUT_SECONDS_KEY: &str = "FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS";
/// Default end-to-end TLS source load deadline. This matches the documented
/// post-drain cleanup budget, so refresh work is abandoned within that window.
pub const DEFAULT_TLS_SOURCE_LOAD_TIMEOUT_SECONDS: u64 = 5;
/// Hard maximum end-to-end TLS source load deadline.
/// A refresh may not outlive the documented five-second background cleanup
/// budget after graceful drain.
pub const HARD_MAX_TLS_SOURCE_LOAD_TIMEOUT_SECONDS: u64 = 5;

/// Pure parse/validation for the TLS source execution policy.
pub fn parse_tls_source_execution_policy(
    concurrency_raw: Option<&str>,
    timeout_raw: Option<&str>,
) -> Result<(usize, u64), String> {
    let concurrency = match concurrency_raw {
        None => DEFAULT_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY,
        Some(value) => value.trim().parse::<usize>().map_err(|_| {
            format!("{TLS_SOURCE_MAX_BLOCKING_CONCURRENCY_KEY} must be a whole number")
        })?,
    };
    if concurrency == 0 || concurrency > HARD_MAX_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY {
        return Err(format!(
            "{TLS_SOURCE_MAX_BLOCKING_CONCURRENCY_KEY} must be between 1 and \
             {HARD_MAX_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY}"
        ));
    }

    let timeout_seconds = match timeout_raw {
        None => DEFAULT_TLS_SOURCE_LOAD_TIMEOUT_SECONDS,
        Some(value) => value.trim().parse::<u64>().map_err(|_| {
            format!("{TLS_SOURCE_LOAD_TIMEOUT_SECONDS_KEY} must be a whole number of seconds")
        })?,
    };
    if timeout_seconds == 0 || timeout_seconds > HARD_MAX_TLS_SOURCE_LOAD_TIMEOUT_SECONDS {
        return Err(format!(
            "{TLS_SOURCE_LOAD_TIMEOUT_SECONDS_KEY} must be between 1 and \
             {HARD_MAX_TLS_SOURCE_LOAD_TIMEOUT_SECONDS} seconds"
        ));
    }
    Ok((concurrency, timeout_seconds))
}

/// Pure parse/validation for `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`.
///
/// Used by [`EnvConfig`] and [`crate::tls::source::effective_tls_max_material_size_bytes`]
/// when no runtime snapshot is installed. `None` means the key is configured
/// nowhere. External unit tests call this helper directly so they do not race
/// other suites on the process environment.
pub fn parse_tls_max_material_size_bytes(raw: Option<&str>) -> Result<usize, String> {
    let value = match raw {
        None => return Ok(DEFAULT_TLS_MAX_MATERIAL_SIZE_BYTES),
        Some(value) => value.trim().parse::<usize>().map_err(|_| {
            format!(
                "{TLS_MAX_MATERIAL_SIZE_BYTES_KEY} must be a whole number of bytes; \
                 the configured value is not"
            )
        })?,
    };
    if value < MIN_TLS_MAX_MATERIAL_SIZE_BYTES {
        return Err(format!(
            "{TLS_MAX_MATERIAL_SIZE_BYTES_KEY} must be at least \
             {MIN_TLS_MAX_MATERIAL_SIZE_BYTES} byte; 0 is not unlimited"
        ));
    }
    Ok(value.min(HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES))
}

/// Settings key for the directories tenant DestinationRules may name TLS
/// material files under.
pub const MESH_TENANT_TLS_FILE_ROOTS_KEY: &str = "FERRUM_MESH_TENANT_TLS_FILE_ROOTS";

/// Pure parse/validation for `FERRUM_MESH_TENANT_TLS_FILE_ROOTS`.
///
/// Comma-separated absolute directories; blank entries are ignored and an
/// unset or blank value yields no roots (tenant DestinationRules may name no
/// local file). Each entry must be absolute, contain no `..` component, and
/// not be the filesystem root. Diagnostics name the entry position only.
/// Used by [`EnvConfig`] and
/// [`crate::tls::source::effective_mesh_tenant_tls_file_roots`].
pub fn parse_mesh_tenant_tls_file_roots(
    raw: Option<&str>,
) -> Result<Vec<std::path::PathBuf>, String> {
    let mut roots = Vec::new();
    let Some(raw) = raw else {
        return Ok(roots);
    };
    for (index, entry) in raw.split(',').map(str::trim).enumerate() {
        if entry.is_empty() {
            continue;
        }
        let path = std::path::PathBuf::from(entry);
        let has_parent_component = path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
        if !path.is_absolute() || has_parent_component || path.parent().is_none() {
            return Err(format!(
                "{MESH_TENANT_TLS_FILE_ROOTS_KEY} entry {index} must be an absolute directory \
                 without `..` components and must not be the filesystem root"
            ));
        }
        if !roots.contains(&path) {
            roots.push(path);
        }
    }
    Ok(roots)
}

/// Settings key for the operator opt-in that re-allows `kafka_logging`
/// `producer_config` keys which load native code, run a host command, or read
/// a gateway file (issue #6539).
pub const KAFKA_ALLOW_NATIVE_CONFIG_KEY: &str = "FERRUM_KAFKA_ALLOW_NATIVE_CONFIG";

/// Pure parse/validation for `FERRUM_KAFKA_ALLOW_NATIVE_CONFIG`.
///
/// Unset or blank is `false`. Only `true`/`false` (and `1`/`0`, `yes`/`no`,
/// case-insensitive) are accepted; anything else is an error so a typo cannot
/// read as either answer.
pub fn parse_kafka_allow_native_config(raw: Option<&str>) -> Result<bool, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(false),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(format!(
                "{KAFKA_ALLOW_NATIVE_CONFIG_KEY} must be true or false"
            )),
        },
    }
}

/// Whether this process allows `kafka_logging` native `producer_config` keys.
///
/// Resolved with the same env-over-`ferrum.conf` precedence `EnvConfig` uses,
/// at each plugin admission, so every admission path in the process (admin
/// writes, file and database loads, data-plane updates) gives one answer.
/// `EnvConfig` refuses startup on a malformed value; if one is seen here
/// anyway, the answer is `false`.
pub fn kafka_native_config_allowed() -> bool {
    parse_kafka_allow_native_config(
        crate::config::conf_file::resolve_ferrum_var(KAFKA_ALLOW_NATIVE_CONFIG_KEY).as_deref(),
    )
    .unwrap_or(false)
}

/// Settings key for the operator attestation that lets `kafka_logging` run
/// under a backend egress policy that can deny addresses.
pub const KAFKA_ALLOWED_BROKERS_KEY: &str = "FERRUM_KAFKA_ALLOWED_BROKERS";

/// One `host:port` entry of [`KafkaBrokerAllowance`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct KafkaAllowedBrokerEndpoint {
    /// Lowercased host, IPv6 brackets removed.
    host: String,
    /// The host as an IP when it is an IP literal.
    ip: Option<std::net::IpAddr>,
    port: u16,
}

/// Node-operator attestation of the Kafka brokers `kafka_logging` may reach
/// under a restrictive backend egress policy (`FERRUM_KAFKA_ALLOWED_BROKERS`).
///
/// librdkafka resolves bootstrap hostnames itself and dials every broker the
/// cluster advertises in metadata, outside Ferrum's resolver, and the pinned
/// client has no connect/resolve hook. Ferrum therefore cannot screen those
/// dials. This allowance is the operator's statement that the listed brokers
/// — and the cluster they advertise — are trusted destinations. Admission
/// checks that every `broker_list` entry is listed; literal broker IPs still
/// go through the dangerous-range baseline. It never relaxes the policy for
/// any other client.
#[derive(Debug, Clone, Default)]
pub struct KafkaBrokerAllowance {
    endpoints: Vec<KafkaAllowedBrokerEndpoint>,
    cidrs: CidrSet,
}

impl KafkaBrokerAllowance {
    /// True when the operator listed nothing (the default).
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.cidrs.is_empty()
    }

    /// Whether the bootstrap destination `host:port` is attested.
    ///
    /// `host` is the unbracketed host librdkafka will dial and `literal_ip`
    /// is its address when the host is an IP literal. A hostname is covered
    /// only by an exact (ASCII case-insensitive) `host:port` entry; an IP
    /// literal is covered by an equal `ip:port` entry or by a listed CIDR/IP.
    pub fn covers(&self, host: &str, literal_ip: Option<std::net::IpAddr>, port: u16) -> bool {
        match literal_ip {
            Some(ip) => {
                self.cidrs.contains(&ip)
                    || self
                        .endpoints
                        .iter()
                        .any(|endpoint| endpoint.port == port && endpoint.ip == Some(ip))
            }
            None => self.endpoints.iter().any(|endpoint| {
                endpoint.port == port
                    && endpoint.ip.is_none()
                    && endpoint.host.eq_ignore_ascii_case(host)
            }),
        }
    }
}

/// Parse `FERRUM_KAFKA_ALLOWED_BROKERS`.
///
/// Unset or blank is an empty allowance. Entries are comma-separated and each
/// is `host:port`, `ip:port`, `[ipv6]:port`, a bare IP, or a CIDR. A malformed
/// entry, an empty entry, or a CIDR list that covers a whole address family is
/// an error, so a typo cannot widen or silently drop the attestation.
pub fn parse_kafka_allowed_brokers(raw: Option<&str>) -> Result<KafkaBrokerAllowance, String> {
    let Some(raw) = raw else {
        return Ok(KafkaBrokerAllowance::default());
    };
    if raw.trim().is_empty() {
        return Ok(KafkaBrokerAllowance::default());
    }
    let mut endpoints = Vec::new();
    let mut cidr_entries: Vec<&str> = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(format!(
                "{KAFKA_ALLOWED_BROKERS_KEY} contains an empty entry (check for a doubled or \
                 trailing comma)"
            ));
        }
        if entry.contains('/') || entry.parse::<std::net::IpAddr>().is_ok() {
            cidr_entries.push(entry);
            continue;
        }
        endpoints.push(parse_kafka_allowed_broker_endpoint(entry)?);
    }
    let cidrs = CidrSet::parse_strict(&cidr_entries.join(","))
        .map_err(|error| format!("{KAFKA_ALLOWED_BROKERS_KEY}: {error}"))?;
    if cidrs.permits_all_family() {
        return Err(format!(
            "{KAFKA_ALLOWED_BROKERS_KEY} must not cover an entire address family; list the \
             brokers (or their subnets) the Kafka cluster actually advertises"
        ));
    }
    Ok(KafkaBrokerAllowance { endpoints, cidrs })
}

fn parse_kafka_allowed_broker_endpoint(entry: &str) -> Result<KafkaAllowedBrokerEndpoint, String> {
    let shape_error = || {
        format!(
            "{KAFKA_ALLOWED_BROKERS_KEY} entry {entry:?} must be host:port, ip:port, \
             [ipv6]:port, an IP, or a CIDR"
        )
    };
    let (host, port, bracketed) = if let Some(rest) = entry.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(shape_error)?;
        let port = after.strip_prefix(':').ok_or_else(shape_error)?;
        (host, port, true)
    } else {
        let (host, port) = entry.rsplit_once(':').ok_or_else(shape_error)?;
        if host.contains(':') {
            return Err(format!(
                "{KAFKA_ALLOWED_BROKERS_KEY} entry {entry:?}: write an IPv6 broker as [ipv6]:port"
            ));
        }
        (host, port, false)
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(shape_error)?;
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(shape_error());
    }
    let ip = host.parse::<std::net::IpAddr>().ok();
    if bracketed != matches!(ip, Some(std::net::IpAddr::V6(_))) {
        return Err(shape_error());
    }
    Ok(KafkaAllowedBrokerEndpoint {
        host: host.to_ascii_lowercase(),
        ip,
        port,
    })
}

/// This process's `FERRUM_KAFKA_ALLOWED_BROKERS` attestation.
///
/// Resolved with the same env-over-`ferrum.conf` precedence `EnvConfig` uses,
/// at each plugin admission, so every admission path in the process gives one
/// answer. `EnvConfig` refuses startup on a malformed value; if one is seen
/// here anyway, the allowance is empty (fail closed).
pub fn kafka_allowed_brokers() -> KafkaBrokerAllowance {
    parse_kafka_allowed_brokers(
        crate::config::conf_file::resolve_ferrum_var(KAFKA_ALLOWED_BROKERS_KEY).as_deref(),
    )
    .unwrap_or_default()
}

/// Settings key for the shared TLS state document byte ceiling.
pub const TLS_STORE_MAX_DOCUMENT_BYTES_KEY: &str = "FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES";
/// Default shared TLS state document byte ceiling (16 MiB).
pub const DEFAULT_TLS_STORE_MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// Minimum accepted shared TLS state document byte ceiling.
pub const MIN_TLS_STORE_MAX_DOCUMENT_BYTES: usize = 1024;
/// Hard maximum shared TLS state document byte ceiling (64 MiB).
pub const HARD_MAX_TLS_STORE_MAX_DOCUMENT_BYTES: usize = 64 * 1024 * 1024;

/// Settings key for the managed-TLS logical record cap.
pub const TLS_MANAGED_MAX_RECORDS_KEY: &str = "FERRUM_TLS_MANAGED_MAX_RECORDS";
/// Default managed-TLS logical record cap.
pub const DEFAULT_TLS_MANAGED_MAX_RECORDS: usize = 1024;
/// Minimum managed-TLS logical record cap.
pub const MIN_TLS_MANAGED_MAX_RECORDS: usize = 1;
/// Hard maximum managed-TLS logical record cap.
pub const HARD_MAX_TLS_MANAGED_MAX_RECORDS: usize = 100_000;

/// Settings key for the ACME certificate logical record cap.
pub const TLS_ACME_MAX_CERTIFICATES_KEY: &str = "FERRUM_TLS_ACME_MAX_CERTIFICATES";
/// Default ACME certificate logical record cap.
pub const DEFAULT_TLS_ACME_MAX_CERTIFICATES: usize = 1024;
/// Minimum ACME certificate logical record cap.
pub const MIN_TLS_ACME_MAX_CERTIFICATES: usize = 1;
/// Hard maximum ACME certificate logical record cap.
pub const HARD_MAX_TLS_ACME_MAX_CERTIFICATES: usize = 100_000;

/// Settings key for the ACME account logical record cap.
pub const TLS_ACME_MAX_ACCOUNTS_KEY: &str = "FERRUM_TLS_ACME_MAX_ACCOUNTS";
/// Default ACME account logical record cap.
pub const DEFAULT_TLS_ACME_MAX_ACCOUNTS: usize = 256;
/// Minimum ACME account logical record cap.
pub const MIN_TLS_ACME_MAX_ACCOUNTS: usize = 1;
/// Hard maximum ACME account logical record cap.
pub const HARD_MAX_TLS_ACME_MAX_ACCOUNTS: usize = 10_000;

/// Settings key for retained terminal ACME order history per certificate.
pub const TLS_ACME_TERMINAL_ORDER_HISTORY_KEY: &str = "FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY";
/// Default retained terminal ACME order history per certificate.
pub const DEFAULT_TLS_ACME_TERMINAL_ORDER_HISTORY: usize = 16;
/// Minimum retained terminal ACME order history (`0` retains none).
pub const MIN_TLS_ACME_TERMINAL_ORDER_HISTORY: usize = 0;
/// Hard maximum retained terminal ACME order history per certificate.
pub const HARD_MAX_TLS_ACME_TERMINAL_ORDER_HISTORY: usize = 1024;

fn parse_bounded_usize_setting(
    key: &str,
    raw: Option<&str>,
    default: usize,
    min: usize,
    hard_max: usize,
    zero_means: Option<&'static str>,
) -> Result<usize, String> {
    let value = match raw {
        None => return Ok(default),
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("{key} must be a whole number; the configured value is not"))?,
    };
    if value < min {
        return Err(match zero_means {
            Some(reason) if value == 0 => {
                format!("{key} must be at least {min}; 0 is {reason}")
            }
            _ => format!("{key} must be at least {min}"),
        });
    }
    Ok(value.min(hard_max))
}

/// Settings key for the per-response discovery success-body ceiling.
pub const SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY: &str =
    "FERRUM_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES";
/// Settings key for the discovery error-body ceiling.
pub const SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES_KEY: &str =
    "FERRUM_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES";
/// Settings key for the process-wide concurrent discovery-body budget.
pub const SERVICE_DISCOVERY_BODY_BUDGET_BYTES_KEY: &str =
    "FERRUM_SERVICE_DISCOVERY_BODY_BUDGET_BYTES";

/// Default per-response Kubernetes/Consul discovery success-body ceiling (4 MiB).
pub const DEFAULT_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard maximum per-response discovery success-body ceiling (16 MiB).
pub const HARD_MAX_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default discovery error-body ceiling (4 KiB).
pub const DEFAULT_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
/// Hard maximum discovery error-body ceiling (64 KiB).
pub const HARD_MAX_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Default concurrent discovery-body budget across pollers (32 MiB).
pub const DEFAULT_SERVICE_DISCOVERY_BODY_BUDGET_BYTES: usize = 32 * 1024 * 1024;
/// Hard maximum concurrent discovery-body budget (256 MiB).
pub const HARD_MAX_SERVICE_DISCOVERY_BODY_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Settings key for the provider-neutral discovery staleness bound.
pub const SERVICE_DISCOVERY_MAX_STALE_SECONDS_KEY: &str =
    "FERRUM_SERVICE_DISCOVERY_MAX_STALE_SECONDS";
/// Settings key for the discovery staleness expiry policy.
pub const SERVICE_DISCOVERY_STALE_POLICY_KEY: &str = "FERRUM_SERVICE_DISCOVERY_STALE_POLICY";
/// Settings key for the unsafe unbounded-retention opt-in.
pub const SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE_KEY: &str =
    "FERRUM_SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE";

/// Default maximum age of the last successfully admitted and published
/// discovery snapshot before the expiry policy applies (5 minutes).
pub const DEFAULT_SERVICE_DISCOVERY_MAX_STALE_SECONDS: u64 = 300;
/// Hard maximum discovery staleness bound (24 hours). Larger values clamp down;
/// unbounded retention is `0` plus the explicit unsafe opt-in.
pub const HARD_MAX_SERVICE_DISCOVERY_MAX_STALE_SECONDS: u64 =
    crate::config::types::MAX_SD_MAX_STALE_SECONDS;
/// Minimum discovery staleness bound. A window shorter than one poll interval
/// would expire between healthy polls, so short values clamp up here and are
/// additionally floored at three poll intervals per task at runtime.
pub const MIN_SERVICE_DISCOVERY_MAX_STALE_SECONDS: u64 =
    crate::config::types::MIN_SD_MAX_STALE_SECONDS;

/// Validated provider-neutral discovery staleness policy (issue #3717).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryStalenessPolicy {
    /// Process default maximum staleness in seconds. `0` means unbounded and is
    /// only reachable with `allow_unbounded`.
    pub max_stale_seconds: u64,
    /// Action taken when a task's last admitted snapshot expires.
    pub policy: crate::config::types::SdStalePolicy,
    /// Whether unbounded (`0`) retention is admitted — process default and
    /// per-upstream overrides alike.
    pub allow_unbounded: bool,
}

impl DiscoveryStalenessPolicy {
    pub const fn defaults() -> Self {
        Self {
            max_stale_seconds: DEFAULT_SERVICE_DISCOVERY_MAX_STALE_SECONDS,
            policy: crate::config::types::SdStalePolicy::Withdraw,
            allow_unbounded: false,
        }
    }
}

impl Default for DiscoveryStalenessPolicy {
    fn default() -> Self {
        Self::defaults()
    }
}

/// Pure parse/validation for the three discovery staleness env keys.
///
/// - `None` selects each key's documented default.
/// - A malformed number, an unknown policy token, or a malformed boolean fails
///   closed rather than silently reverting to unbounded retention.
/// - `0` (unbounded last-known retention) is admitted only when the unsafe
///   opt-in is explicitly `true`.
/// - Values above the hard maximum clamp down; values below the floor clamp up.
pub fn parse_discovery_staleness_policy(
    max_stale: Option<&str>,
    policy: Option<&str>,
    allow_unbounded: Option<&str>,
) -> Result<DiscoveryStalenessPolicy, String> {
    let allow_unbounded = match allow_unbounded.map(str::trim) {
        None | Some("") => false,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => {
                return Err(format!(
                    "{SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE_KEY} must be true or false"
                ));
            }
        },
    };

    let max_stale_seconds = match max_stale.map(str::trim) {
        None | Some("") => DEFAULT_SERVICE_DISCOVERY_MAX_STALE_SECONDS,
        Some(raw) => {
            let value = raw.parse::<u64>().map_err(|_| {
                format!(
                    "{SERVICE_DISCOVERY_MAX_STALE_SECONDS_KEY} must be a whole number of seconds; \
                     the configured value is not"
                )
            })?;
            if value == 0 {
                if !allow_unbounded {
                    return Err(format!(
                        "{SERVICE_DISCOVERY_MAX_STALE_SECONDS_KEY}=0 keeps discovered targets \
                         routable forever after the registry stops answering. Set a bounded \
                         window, or opt in explicitly with \
                         {SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE_KEY}=true"
                    ));
                }
                0
            } else {
                value.clamp(
                    MIN_SERVICE_DISCOVERY_MAX_STALE_SECONDS,
                    HARD_MAX_SERVICE_DISCOVERY_MAX_STALE_SECONDS,
                )
            }
        }
    };

    let policy = match policy.map(str::trim) {
        None | Some("") => crate::config::types::SdStalePolicy::default(),
        Some(raw) => crate::config::types::SdStalePolicy::parse_token(raw).ok_or_else(|| {
            format!(
                "{SERVICE_DISCOVERY_STALE_POLICY_KEY} must be one of retain, withdraw, \
                 fail_readiness"
            )
        })?,
    };

    Ok(DiscoveryStalenessPolicy {
        max_stale_seconds,
        policy,
        allow_unbounded,
    })
}

/// Validated discovery body ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryBodyLimits {
    pub max_response_bytes: usize,
    pub max_error_bytes: usize,
    pub body_budget_bytes: usize,
}

impl DiscoveryBodyLimits {
    pub const fn defaults() -> Self {
        Self {
            max_response_bytes: DEFAULT_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES,
            max_error_bytes: DEFAULT_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES,
            body_budget_bytes: DEFAULT_SERVICE_DISCOVERY_BODY_BUDGET_BYTES,
        }
    }
}

/// Pure parse/validation for the three discovery body env keys.
///
/// `None` for a key selects that key's documented default. Values above the
/// hard maximum clamp down. `0` and malformed values fail closed. The error
/// ceiling must not exceed the success ceiling, and the shared budget must be
/// at least the success ceiling.
pub fn parse_discovery_body_limits(
    max_response: Option<&str>,
    max_error: Option<&str>,
    body_budget: Option<&str>,
) -> Result<DiscoveryBodyLimits, String> {
    let max_response_bytes = parse_discovery_body_positive_clamped(
        max_response,
        SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY,
        DEFAULT_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES,
        HARD_MAX_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES,
    )?;
    let max_error_bytes = parse_discovery_body_positive_clamped(
        max_error,
        SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES_KEY,
        DEFAULT_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES,
        HARD_MAX_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES,
    )?;
    let body_budget_bytes = parse_discovery_body_positive_clamped(
        body_budget,
        SERVICE_DISCOVERY_BODY_BUDGET_BYTES_KEY,
        DEFAULT_SERVICE_DISCOVERY_BODY_BUDGET_BYTES,
        HARD_MAX_SERVICE_DISCOVERY_BODY_BUDGET_BYTES,
    )?;
    let limits = DiscoveryBodyLimits {
        max_response_bytes,
        max_error_bytes,
        body_budget_bytes,
    };
    validate_discovery_body_limits(limits)?;
    Ok(limits)
}

fn parse_discovery_body_positive_clamped(
    raw: Option<&str>,
    key: &str,
    default: usize,
    hard_max: usize,
) -> Result<usize, String> {
    let value = match raw {
        None => return Ok(default),
        Some(value) => value.trim().parse::<usize>().map_err(|_| {
            format!("{key} must be a whole number of bytes; the configured value is not")
        })?,
    };
    if value == 0 {
        return Err(format!("{key} must be at least 1 byte; 0 is not unlimited"));
    }
    Ok(value.min(hard_max))
}

/// Pure parse for `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`.
pub fn parse_tls_store_max_document_bytes(raw: Option<&str>) -> Result<usize, String> {
    parse_bounded_usize_setting(
        TLS_STORE_MAX_DOCUMENT_BYTES_KEY,
        raw,
        DEFAULT_TLS_STORE_MAX_DOCUMENT_BYTES,
        MIN_TLS_STORE_MAX_DOCUMENT_BYTES,
        HARD_MAX_TLS_STORE_MAX_DOCUMENT_BYTES,
        Some("not unlimited"),
    )
}

/// Read `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` with conf-file precedence.
pub fn tls_store_max_document_bytes_from_env() -> Result<usize, String> {
    parse_tls_store_max_document_bytes(
        crate::config::conf_file::resolve_ferrum_var(TLS_STORE_MAX_DOCUMENT_BYTES_KEY).as_deref(),
    )
}

/// Pure parse for `FERRUM_TLS_MANAGED_MAX_RECORDS`.
pub fn parse_tls_managed_max_records(raw: Option<&str>) -> Result<usize, String> {
    parse_bounded_usize_setting(
        TLS_MANAGED_MAX_RECORDS_KEY,
        raw,
        DEFAULT_TLS_MANAGED_MAX_RECORDS,
        MIN_TLS_MANAGED_MAX_RECORDS,
        HARD_MAX_TLS_MANAGED_MAX_RECORDS,
        Some("not unlimited"),
    )
}

/// Read `FERRUM_TLS_MANAGED_MAX_RECORDS` with conf-file precedence.
pub fn tls_managed_max_records_from_env() -> Result<usize, String> {
    parse_tls_managed_max_records(
        crate::config::conf_file::resolve_ferrum_var(TLS_MANAGED_MAX_RECORDS_KEY).as_deref(),
    )
}

/// Pure parse for `FERRUM_TLS_ACME_MAX_CERTIFICATES`.
pub fn parse_tls_acme_max_certificates(raw: Option<&str>) -> Result<usize, String> {
    parse_bounded_usize_setting(
        TLS_ACME_MAX_CERTIFICATES_KEY,
        raw,
        DEFAULT_TLS_ACME_MAX_CERTIFICATES,
        MIN_TLS_ACME_MAX_CERTIFICATES,
        HARD_MAX_TLS_ACME_MAX_CERTIFICATES,
        Some("not unlimited"),
    )
}

/// Read `FERRUM_TLS_ACME_MAX_CERTIFICATES` with conf-file precedence.
pub fn tls_acme_max_certificates_from_env() -> Result<usize, String> {
    parse_tls_acme_max_certificates(
        crate::config::conf_file::resolve_ferrum_var(TLS_ACME_MAX_CERTIFICATES_KEY).as_deref(),
    )
}

/// Pure parse for `FERRUM_TLS_ACME_MAX_ACCOUNTS`.
pub fn parse_tls_acme_max_accounts(raw: Option<&str>) -> Result<usize, String> {
    parse_bounded_usize_setting(
        TLS_ACME_MAX_ACCOUNTS_KEY,
        raw,
        DEFAULT_TLS_ACME_MAX_ACCOUNTS,
        MIN_TLS_ACME_MAX_ACCOUNTS,
        HARD_MAX_TLS_ACME_MAX_ACCOUNTS,
        Some("not unlimited"),
    )
}

/// Read `FERRUM_TLS_ACME_MAX_ACCOUNTS` with conf-file precedence.
pub fn tls_acme_max_accounts_from_env() -> Result<usize, String> {
    parse_tls_acme_max_accounts(
        crate::config::conf_file::resolve_ferrum_var(TLS_ACME_MAX_ACCOUNTS_KEY).as_deref(),
    )
}

/// Pure parse for `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY`.
///
/// `0` is valid and means retain no terminal order history (active orders are
/// never pruned by this setting).
pub fn parse_tls_acme_terminal_order_history(raw: Option<&str>) -> Result<usize, String> {
    parse_bounded_usize_setting(
        TLS_ACME_TERMINAL_ORDER_HISTORY_KEY,
        raw,
        DEFAULT_TLS_ACME_TERMINAL_ORDER_HISTORY,
        MIN_TLS_ACME_TERMINAL_ORDER_HISTORY,
        HARD_MAX_TLS_ACME_TERMINAL_ORDER_HISTORY,
        None,
    )
}

/// Read `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` with conf-file precedence.
pub fn tls_acme_terminal_order_history_from_env() -> Result<usize, String> {
    parse_tls_acme_terminal_order_history(
        crate::config::conf_file::resolve_ferrum_var(TLS_ACME_TERMINAL_ORDER_HISTORY_KEY)
            .as_deref(),
    )
}

/// Normalize and validate the dedicated observability credential. Blank values
/// disable token auth; diagnostics never include the credential or its length.
pub(crate) fn normalized_metrics_bearer_token(token: Option<&str>) -> Result<Option<&str>, String> {
    let token = token.map(str::trim).filter(|token| !token.is_empty());
    if token.is_some_and(|token| token.chars().count() < 32) {
        return Err(
            "FERRUM_METRICS_BEARER_TOKEN must be at least 32 characters after trimming".to_string(),
        );
    }
    Ok(token)
}

/// Reject a `FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET` that is too short to be an
/// HMAC-SHA-256 key (issue #3289).
///
/// This key is what makes a datagram client-address envelope trustworthy on a
/// path where the source address can be spoofed, so a weak value is a startup
/// error rather than a warning. The value is judged exactly as configured —
/// never trimmed, because the listener keys itself with those same bytes and a
/// validator that disagreed with the gate would admit a shorter effective key.
/// Only an absent or empty value is "not configured".
///
/// The diagnostic reports the requirement only — never the configured value,
/// and never its length, which is a property of the secret itself.
pub fn validate_datagram_proxy_protocol_secret_value(secret: Option<&str>) -> Result<(), String> {
    let Some(secret) = secret.filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    if secret.len() < crate::proxy::datagram_client_address::MIN_DATAGRAM_SECRET_BYTES {
        return Err(format!(
            "FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET must be at least {} bytes — it is the \
             HMAC-SHA-256 key authenticating datagram client-address metadata on udp/dtls \
             listeners.",
            crate::proxy::datagram_client_address::MIN_DATAGRAM_SECRET_BYTES
        ));
    }
    Ok(())
}

fn validate_discovery_body_limits(limits: DiscoveryBodyLimits) -> Result<(), String> {
    if limits.max_response_bytes == 0
        || limits.max_error_bytes == 0
        || limits.body_budget_bytes == 0
    {
        return Err("service discovery body ceilings must be >= 1; 0 is not unlimited".to_string());
    }
    if limits.max_response_bytes > HARD_MAX_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES {
        return Err(format!(
            "{SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY} must be <= \
             {HARD_MAX_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES}"
        ));
    }
    if limits.max_error_bytes > HARD_MAX_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES {
        return Err(format!(
            "{SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES_KEY} must be <= \
             {HARD_MAX_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES}"
        ));
    }
    if limits.body_budget_bytes > HARD_MAX_SERVICE_DISCOVERY_BODY_BUDGET_BYTES {
        return Err(format!(
            "{SERVICE_DISCOVERY_BODY_BUDGET_BYTES_KEY} must be <= \
             {HARD_MAX_SERVICE_DISCOVERY_BODY_BUDGET_BYTES}"
        ));
    }
    if limits.max_error_bytes > limits.max_response_bytes {
        return Err(format!(
            "{SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES_KEY} must be <= \
             {SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY}"
        ));
    }
    if limits.body_budget_bytes < limits.max_response_bytes {
        return Err(format!(
            "{SERVICE_DISCOVERY_BODY_BUDGET_BYTES_KEY} must be >= \
             {SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY}"
        ));
    }
    Ok(())
}

/// SQL connection target for secondary consumers that must track the gateway
/// configuration database (`FERRUM_DB_TYPE` + effective `FERRUM_DB_URL`).
///
/// `effective_url` includes canonical `FERRUM_DB_TLS_*` query parameters for
/// PostgreSQL and MySQL. Callers must never log or echo it — the value may
/// embed credentials or inline PEM. `Debug` redacts the URL for the same reason.
/// TLS values are unresolved source references; use [`Self::connect_lazy`]
/// rather than passing this URL directly to SQLx.
#[derive(Clone, PartialEq, Eq)]
pub struct EffectiveSqlBackend {
    pub db_type: String,
    pub effective_url: String,
}

impl EffectiveSqlBackend {
    /// Build a lazy SQL pool with pool-owned TLS material, without dialing.
    /// Source reads use the shared detached-reader fence and the supplied
    /// timeout (seconds; zero disables the bound). Errors fail closed.
    pub async fn connect_lazy(
        &self,
        options: sqlx::any::AnyPoolOptions,
        timeout_seconds: u64,
    ) -> Result<sqlx::AnyPool, sqlx::Error> {
        crate::config::db_loader::ensure_sql_tls_crypto_provider(&self.db_type)?;
        sqlx::any::install_default_drivers();
        let snapshot = crate::config::db_loader::await_pool_connect_with_timeout(
            timeout_seconds,
            crate::config::db_tls_snapshot::SqlTlsSnapshot::load_detached(
                &self.effective_url,
                &self.db_type,
            ),
        )
        .await?;
        let (options, url) = snapshot.pin(options);
        options.connect_lazy(&url)
    }
}

impl std::fmt::Debug for EffectiveSqlBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectiveSqlBackend")
            .field("db_type", &self.db_type)
            .field("effective_url", &redact_url(&self.effective_url))
            .finish()
    }
}

/// The operating mode of the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatingMode {
    Database,
    File,
    ControlPlane,
    DataPlane,
    Mesh,
    Injector,
    NodeAgent,
    Migrate,
}

impl OperatingMode {
    pub fn from_env() -> Result<Self, String> {
        Self::resolve(&ConfFile::default())
    }

    fn resolve(conf: &ConfFile) -> Result<Self, String> {
        // A blank value at either level configures nothing: `FERRUM_MODE=`
        // must not hide the settings file's mode.
        let env_value = env::var("FERRUM_MODE").ok();
        let conf_value = conf.get("FERRUM_MODE");
        let raw = super::conf_file::configured_mode_from(env_value.as_deref(), conf_value)
            .unwrap_or_default();
        if env_value.as_deref() == Some(raw.as_str())
            && conf_value.is_some_and(|conf_val| !conf_val.trim().is_empty() && conf_val != raw)
        {
            tracing::info!("FERRUM_MODE: environment variable overrides ferrum.conf default");
        }
        match raw.to_lowercase().as_str() {
            "database" => Ok(Self::Database),
            "file" => Ok(Self::File),
            "cp" => Ok(Self::ControlPlane),
            "dp" => Ok(Self::DataPlane),
            "mesh" => Ok(Self::Mesh),
            "injector" => Ok(Self::Injector),
            "node_agent" => Ok(Self::NodeAgent),
            "migrate" => Ok(Self::Migrate),
            other => {
                const MODES: &str = "database, file, cp, dp, mesh, injector, node_agent, migrate";
                // Withheld by key, not by shape, and this is the *only*
                // defense here rather than a belt-and-braces one. The site
                // lowercases before echoing, so what an operator sees is a
                // rendering of the resolved value rather than the value
                // itself, and for a short value (`DB` -> `db`) the textual
                // backstop cannot cover that rendering at all: a two-byte
                // derived candidate is below `MIN_DERIVED_CANDIDATE_LEN` and
                // is dropped, because arming `db` process-wide would shred
                // every unrelated diagnostic containing it.
                // `is_external_secret_key` is exact: the
                // variable is known by name to have been externally resolved,
                // so no rendering of it escapes here. The expected-value list
                // is the actionable part and is kept. Same boundary and same
                // shape as `env_config_macro::invalid_env_value`, which this
                // hand-written `format!` does not go through.
                if crate::secrets::is_external_secret_key("FERRUM_MODE") {
                    return Err(format!(
                        "Invalid FERRUM_MODE {}. Expected: {MODES}",
                        crate::secrets::EXTERNAL_SECRET_PLACEHOLDER
                    ));
                }
                // An unset mode is not a value to withhold, and the quoted
                // empty string was redacted like one, so the bare-run
                // diagnostic read `Invalid FERRUM_MODE <redacted scalar>`
                // (issue #7575).
                if other.is_empty() {
                    return Err(format!(
                        "FERRUM_MODE is not set; set FERRUM_MODE or pass --mode. Expected: {MODES}"
                    ));
                }
                Err(format!("Invalid FERRUM_MODE {other:?}. Expected: {MODES}"))
            }
        }
    }
}

/// Backend IP allowlist policy for SSRF protection.
///
/// Controls which resolved backend IPs are permitted as proxy/upstream targets:
/// - `Private`: only private/reserved IPs (RFC 1918, loopback, link-local, CGNAT)
/// - `Public`: only public IPs (blocks internal/metadata endpoints)
/// - `Both`: all IPs allowed (default, no restriction)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendAllowIps {
    /// Only private/reserved IPs allowed as backends.
    Private,
    /// Only public (non-private) IPs allowed as backends.
    Public,
    /// All IPs allowed — no restriction (default).
    Both,
}

impl std::fmt::Display for BackendAllowIps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Private => write!(f, "private"),
            Self::Public => write!(f, "public"),
            Self::Both => write!(f, "both"),
        }
    }
}

/// Inbound PROXY protocol posture of one process-global HTTP-family proxy
/// listener (`FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP` /
/// `FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS`, issue #5768).
///
/// Every enabled value makes the header **required**: a connection that does
/// not begin with an accepted PROXY header, or whose socket peer is outside
/// `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS`, is closed before TLS or HTTP
/// parsing. There is no optional mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FrontendProxyProtocolMode {
    /// No PROXY header is read (default). The listener behaves exactly as it
    /// did before the setting existed.
    #[default]
    Off,
    /// Require a PROXY v1 (text) header.
    V1,
    /// Require a PROXY v2 (binary) header.
    V2,
    /// Require a PROXY v1 or v2 header, auto-detected from its signature.
    Auto,
}

impl FrontendProxyProtocolMode {
    /// Whether this listener reads (and requires) a PROXY header.
    pub fn is_enabled(self) -> bool {
        self != Self::Off
    }
}

impl std::fmt::Display for FrontendProxyProtocolMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => write!(f, "off"),
            Self::V1 => write!(f, "v1"),
            Self::V2 => write!(f, "v2"),
            Self::Auto => write!(f, "auto"),
        }
    }
}

/// Database TLS policy shared by SQL backends and MongoDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbTlsMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl DbTlsMode {
    fn postgres_value(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Allow => "allow",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }

    fn mysql_value(self) -> Result<&'static str, String> {
        match self {
            Self::Disable => Ok("DISABLED"),
            Self::Prefer => Ok("PREFERRED"),
            Self::Require => Ok("REQUIRED"),
            Self::VerifyCa => Ok("VERIFY_CA"),
            Self::VerifyFull => Ok("VERIFY_IDENTITY"),
            Self::Allow => Err(
                "FERRUM_DB_TLS_MODE=allow is PostgreSQL-only; cannot build MySQL TLS URL parameters"
                    .into(),
            ),
        }
    }

    pub fn enables_tls(self) -> bool {
        !matches!(self, Self::Disable)
    }

    pub fn allows_invalid_certificates(self) -> bool {
        matches!(self, Self::Require)
    }
}

impl std::fmt::Display for DbTlsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Disable => "disable",
            Self::Allow => "allow",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        })
    }
}

/// Result of inspecting a PostgreSQL/MySQL URL for a peer-authenticating TLS
/// mode parameter (`sslmode` / `ssl-mode`).
///
/// Used by the FIPS admission gate when `FERRUM_DB_TLS_MODE` is unset so
/// URL-owned verifying modes remain valid while absent or weaker parameters
/// are refused. Diagnostics name the parameter only; the URL and credentials
/// are never carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SqlUrlTlsPeerAuth {
    /// At least one mode parameter is present and every one authenticates the
    /// peer (`verify-ca` / `verify-full`, or MySQL `VERIFY_CA` /
    /// `VERIFY_IDENTITY`).
    Verified,
    /// A mode-selecting parameter is present but does not authenticate the peer.
    Unverified {
        /// Canonical parameter name from [`EnvConfig::db_tls_mode_url_param_names`].
        param: &'static str,
    },
    /// No mode-selecting TLS parameter is present, or the URL is unparseable
    /// so verification cannot be demonstrated.
    Absent {
        /// Canonical parameter an operator should set.
        expected_param: &'static str,
    },
}

fn validate_k8s_namespace(ns: &str) -> Result<(), String> {
    if ns.is_empty() {
        return Err("namespace must not be empty".to_string());
    }
    if ns.len() > 63 {
        return Err(format!(
            "namespace must be at most 63 characters, got {}",
            ns.len()
        ));
    }
    let bytes = ns.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!(
            "namespace {:?} is invalid: must start with lowercase alphanumeric",
            ns
        ));
    }
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(format!(
            "namespace {:?} is invalid: must end with lowercase alphanumeric",
            ns
        ));
    }
    if !ns
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "namespace {:?} is invalid: use lowercase alphanumeric characters or '-'",
            ns
        ));
    }
    Ok(())
}

/// Classify a DP CP gRPC URL for the secure-by-default plaintext gate.
///
/// Returns `Ok(true)` when the URL is plaintext (`http://`/`grpc://`) AND its
/// host is non-loopback — the only case the gate blocks without an explicit
/// opt-in. Returns `Ok(false)` for TLS URLs (`https://`/`grpcs://`) and for
/// loopback plaintext (`127.0.0.1`, `::1`, `localhost`, `*.localhost`). A URL
/// that does not parse, or that carries an unsupported scheme, is an `Err` so
/// the misconfiguration surfaces at startup rather than at first dial.
fn cp_dp_grpc_url_is_nonloopback_plaintext(url: &str) -> Result<bool, String> {
    // `url` is a trimmed list segment and `scheme()` is a lowercased fragment of
    // it, so both are transformed renderings; withhold by key.
    let shown = crate::startup::quoted_config_value("FERRUM_DP_CP_GRPC_URLS", url);
    let parsed = url::Url::parse(url)
        .map_err(|_| format!("FERRUM_DP_CP_GRPC_URLS entry {shown} is not a valid URL"))?;
    let plaintext = match parsed.scheme() {
        "https" | "grpcs" => return Ok(false),
        "http" | "grpc" => true,
        other => {
            return Err(format!(
                "FERRUM_DP_CP_GRPC_URLS entry {shown} has unsupported scheme {} \
                 (expected http:// or https://)",
                crate::startup::quoted_config_value(
                    "FERRUM_DP_CP_GRPC_URLS",
                    &format!("{other}://"),
                )
            ));
        }
    };
    let host = parsed
        .host()
        .ok_or_else(|| format!("FERRUM_DP_CP_GRPC_URLS entry {shown} is missing a host"))?;
    let is_loopback = match host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => {
            let d = d.to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
    };
    Ok(plaintext && !is_loopback)
}

/// Azure's WireServer: instance configuration and health, reachable only from
/// inside Azure although the address is in a public block.
const AZURE_WIRESERVER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(168, 63, 129, 16);

/// IPv4 metadata and instance-service hosts outside link-local. Every other
/// documented IPv4 one (AWS, Google Cloud, Azure, Oracle Cloud, Scaleway,
/// Akamai, the ECS and EKS credential agents) is in `169.254.0.0/16`.
const METADATA_HOSTS_V4: [std::net::Ipv4Addr; 2] = [
    // Alibaba Cloud / ENS instance metadata, inside CGNAT (100.64.0.0/10).
    std::net::Ipv4Addr::new(100, 100, 100, 200),
    AZURE_WIRESERVER,
];

/// IPv6 metadata and credential hosts. Each cloud picked its own address in the
/// unique-local range, which ordinary internal backends also use.
const METADATA_HOSTS_V6: [std::net::Ipv6Addr; 6] = [
    // AWS EC2 instance metadata, fd00:ec2::254.
    std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    // AWS EKS Pod Identity Agent, fd00:ec2::23.
    std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    // Google Cloud instance metadata, fd20:ce::254.
    std::net::Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    // Oracle Cloud instance metadata, fd00:c1::a9fe:a9fe.
    std::net::Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
    // Scaleway instance metadata, fd00:42::42.
    std::net::Ipv6Addr::new(0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042),
    // Akamai (Linode) instance metadata, fd00:a9fe:a9fe::1.
    std::net::Ipv6Addr::new(0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 0x0001),
];

/// Whether `addr` is a cloud metadata or instance-service host that no
/// link-local rule covers. The one list of them: exact hosts, because their
/// neighbours can be ordinary backends. Embedded IPv4 forms are the caller's.
pub fn is_cloud_metadata_host(addr: &std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(ip) => METADATA_HOSTS_V4.contains(ip),
        std::net::IpAddr::V6(ip) => METADATA_HOSTS_V6.contains(ip),
    }
}

/// Check whether an IP address falls within private/reserved ranges.
///
/// Private/reserved ranges (denied in `Public` mode, allowed in `Private` mode):
/// - IPv4: loopback, RFC1918, link-local / cloud metadata, 0.0.0.0/8,
///   CGNAT, documentation, benchmarking, multicast, and reserved ranges, plus
///   Azure's in-platform WireServer host.
/// - IPv6: loopback, unspecified, IPv4-mapped/compatible private/reserved
///   addresses, NAT64 private/reserved embeddings, discard-only,
///   documentation, IETF special-purpose, deprecated 6to4, ULA, link-local,
///   and multicast ranges.
pub fn is_private_ip(addr: &std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            ip.is_loopback()                // 127.0.0.0/8
            || ip.is_private()              // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            || ip.is_link_local()           // 169.254.0.0/16
            || ip.is_unspecified()          // 0.0.0.0
            || a == 0                       // 0.0.0.0/8 (full range)
            || (a == 100 && (b & 0xC0) == 64) // 100.64.0.0/10 (CGNAT)
            || is_non_global_ietf_protocol_assignment_v4(a, b, c, d)
            || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 (TEST-NET-1)
            || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 (deprecated 6to4 relay)
            || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 (benchmarking)
            || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 (TEST-NET-2)
            || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 (TEST-NET-3)
            || (224..=239).contains(&a)     // 224.0.0.0/4 (multicast)
            || a >= 240                     // 240.0.0.0/4 + 255.255.255.255
            || *ip == AZURE_WIRESERVER // public block, answered inside Azure only
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_private_ip(&std::net::IpAddr::V4(mapped));
            }
            if let Some(compatible) = ip.to_ipv4() {
                return is_private_ip(&std::net::IpAddr::V4(compatible));
            }

            let segments = ip.segments();
            ip.is_loopback()                            // ::1
            || ip.is_unspecified()                      // ::
            || is_well_known_nat64_private_ip(segments) // 64:ff9b::/96 with private/reserved embedded IPv4
            || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001) // 64:ff9b:1::/48
            || (segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0) // 100::/64 (discard-only)
            || (segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 1) // 100:0:0:1::/64 (dummy prefix)
            || is_non_global_ietf_protocol_assignment_v6(segments)
            || (segments[0] == 0x2001 && segments[1] == 0x0db8) // 2001:db8::/32 (documentation)
            || segments[0] == 0x2002                  // 2002::/16 (deprecated 6to4)
            || (segments[0] & 0xfe00) == 0xfc00        // fc00::/7 (unique local)
            || (segments[0] & 0xffc0) == 0xfe80        // fe80::/10 (link-local)
            || (segments[0] & 0xff00) == 0xff00 // ff00::/8 (multicast)
        }
    }
}

fn is_non_global_ietf_protocol_assignment_v4(a: u8, b: u8, c: u8, d: u8) -> bool {
    if !(a == 192 && b == 0 && c == 0) {
        return false;
    }

    // 192.0.0.9/32 and 192.0.0.10/32 are globally reachable anycast
    // assignments inside the otherwise non-global 192.0.0.0/24 parent.
    d != 9 && d != 10
}

fn is_non_global_ietf_protocol_assignment_v6(segments: [u16; 8]) -> bool {
    if !(segments[0] == 0x2001 && segments[1] < 0x0200) {
        return false;
    }

    // Allow the globally reachable more-specific assignments in 2001::/23.
    if segments[1] == 0x0001
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
        && segments[6] == 0
        && matches!(segments[7], 1..=3)
    {
        return false;
    }

    if segments[1] == 0x0003 {
        return false;
    }

    if segments[1] == 0x0004 && segments[2] == 0x0112 {
        return false;
    }

    if (segments[1] & 0xfff0) == 0x0020 || (segments[1] & 0xfff0) == 0x0030 {
        return false;
    }

    true
}

fn is_well_known_nat64_private_ip(segments: [u16; 8]) -> bool {
    if segments[0] != 0x0064
        || segments[1] != 0xff9b
        || segments[2] != 0
        || segments[3] != 0
        || segments[4] != 0
        || segments[5] != 0
    {
        return false;
    }

    let [a, b] = segments[6].to_be_bytes();
    let [c, d] = segments[7].to_be_bytes();
    is_private_ip(&std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)))
}

/// Check whether an IP is allowed under the given backend IP *mode* alone.
///
/// This is the legacy `FERRUM_BACKEND_ALLOW_IPS` primitive. It is the mode
/// component of [`BackendEgressPolicy`] and is still used directly where a
/// fixed mode is wanted regardless of CIDR overlays or the dangerous-range
/// baseline (e.g. ACME, which always demands a public IP). New egress
/// decisions should go through [`BackendEgressPolicy::is_allowed`].
pub fn check_backend_ip_allowed(addr: &std::net::IpAddr, policy: &BackendAllowIps) -> bool {
    match policy {
        BackendAllowIps::Both => true,
        BackendAllowIps::Private => is_private_ip(addr),
        BackendAllowIps::Public => !is_private_ip(addr),
    }
}

/// The "never a legitimate backend" ranges that the egress baseline denies by
/// default — even under `FERRUM_BACKEND_ALLOW_IPS=both`.
///
/// This is deliberately a STRICT SUBSET of [`is_private_ip`]: loopback
/// (`127.0.0.0/8`, `::1`) and RFC1918 (`10/8`, `172.16/12`, `192.168/16`) and
/// their IPv6 ULA equivalent (`fc00::/7`) are intentionally NOT here. The
/// gateway's whole job is to reach private backends — mesh inbound dials
/// `127.0.0.1:<appPort>`, sidecars and same-host services use loopback, and
/// internal upstreams use RFC1918 — so blocking those by default would break
/// normal deployments. What this blocks instead is the set of ranges that are
/// essentially never a real backend yet are the classic SSRF pivots:
///
/// - **Cloud metadata / link-local**: `169.254.0.0/16` (incl. `169.254.169.254`,
///   the AWS/GCP/Azure IMDS) and IPv6 `fe80::/10`, plus the exact hosts outside
///   link-local that [`is_cloud_metadata_host`] lists.
/// - **Multicast**: `224.0.0.0/4` and `ff00::/8`.
/// - **Unspecified / "this host"**: `0.0.0.0`, `0.0.0.0/8`, and IPv6 `::`.
/// - **Limited broadcast**: `255.255.255.255`.
///
/// Operators who genuinely need one of these (e.g. an IMDS proxy) re-allow it
/// explicitly with `FERRUM_BACKEND_ALLOW_CIDRS`.
pub fn is_always_blocked_range(addr: &std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(ip) => {
            ip.is_link_local()      // 169.254.0.0/16 (cloud metadata)
            || ip.is_unspecified()  // 0.0.0.0
            || ip.octets()[0] == 0  // 0.0.0.0/8 ("this host on this network")
            || ip.is_multicast()    // 224.0.0.0/4
            || ip.is_broadcast()    // 255.255.255.255
            || is_cloud_metadata_host(addr)
        }
        std::net::IpAddr::V6(ip) => {
            // Loopback (`::1`) is explicitly allowed and must NOT be caught by
            // the IPv4-compat mapping below — `::1`.to_ipv4() is `0.0.0.1`,
            // which is inside the blocked `0.0.0.0/8`. Guard it first.
            if ip.is_loopback() {
                return false;
            }
            // Canonicalise an IPv4-mapped (`::ffff:a.b.c.d`) or deprecated
            // IPv4-compatible (`::a.b.c.d`) address to its v4 form so a
            // mapped/compat metadata/multicast/unspecified/this-host address is
            // caught too (parity with `is_private_ip`).
            if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
                return is_always_blocked_range(&std::net::IpAddr::V4(v4));
            }
            // NAT64 well-known prefix (64:ff9b::/96): decode the embedded IPv4
            // and apply the same baseline, so a NAT64-encoded metadata/multicast
            // address (e.g. 64:ff9b::a9fe:a9fe for 169.254.169.254) cannot bypass
            // the default block via an IPv6-only / NAT64 DNS answer (rebinding).
            let segments = ip.segments();
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                let [a, b] = segments[6].to_be_bytes();
                let [c, d] = segments[7].to_be_bytes();
                return is_always_blocked_range(&std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    a, b, c, d,
                )));
            }
            // NAT64 local-use prefix (RFC 8215, `64:ff9b:1::/48`): a DNS64
            // resolver configured with this prefix embeds the IPv4 in the bits
            // after the /48. The exact octet positions depend on the embedding —
            // RFC 6052 reserves the u-byte at bits 64-71 — so decode BOTH the
            // contiguous form (IPv4 in `segments[3..=4]`, e.g. `64:ff9b:1:a9fe:a9fe::`
            // for 169.254.169.254) and the RFC 6052 /48 form (IPv4 split across the
            // u-byte) and block if EITHER lands in a dangerous range, so an
            // IPv6-only / DNS64 answer cannot rebind to IMDS through this prefix.
            // `is_private_ip` already treats the whole `64:ff9b:1::/48` as private,
            // so this stays a strict subset of it.
            if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
                let [s3hi, s3lo] = segments[3].to_be_bytes();
                let [s4hi, s4lo] = segments[4].to_be_bytes();
                let [s5hi, _] = segments[5].to_be_bytes();
                let contiguous = std::net::Ipv4Addr::new(s3hi, s3lo, s4hi, s4lo);
                let rfc6052_48 = std::net::Ipv4Addr::new(s3hi, s3lo, s4lo, s5hi);
                if is_always_blocked_range(&std::net::IpAddr::V4(contiguous))
                    || is_always_blocked_range(&std::net::IpAddr::V4(rfc6052_48))
                {
                    return true;
                }
            }
            ip.is_unspecified()                     // ::
            || is_cloud_metadata_host(addr)
            || (segments[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
            || ip.is_multicast() // ff00::/8
        }
    }
}

/// Extract the IPv4 address embedded in an IPv4-mapped (`::ffff:a.b.c.d`),
/// deprecated IPv4-compatible (`::a.b.c.d`), or NAT64 (`64:ff9b::a.b.c.d`) IPv6
/// address. Used so operator allow/deny CIDR rules written in IPv4 form also
/// apply to a backend that resolves to the IPv6 encoding of that address.
/// Loopback (`::1`) is excluded — its compat form `0.0.0.1` would be a false
/// embedded match.
fn embedded_ipv4(addr: &std::net::IpAddr) -> Option<std::net::Ipv4Addr> {
    let std::net::IpAddr::V6(ip) = addr else {
        return None;
    };
    if ip.is_loopback() {
        return None;
    }
    let segments = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96.
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let [a, b] = segments[6].to_be_bytes();
        let [c, d] = segments[7].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(a, b, c, d));
    }
    // NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215): the embedded IPv4
    // follows the /48 contiguously in `segments[3..=4]` (e.g. `64:ff9b:1:a00:1::`
    // = 10.0.0.1), so a deny CIDR written in IPv4 form (e.g. `10.0.0.0/8`) is
    // matched by the decoded address instead of being bypassed by the IPv6
    // encoding. `is_always_blocked_range` additionally decodes the RFC 6052 /48
    // u-byte-split form for the dangerous baseline; the contiguous form is the
    // realistic DNS64 encoding for CIDR-list matching.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        let [a, b] = segments[3].to_be_bytes();
        let [c, d] = segments[4].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(a, b, c, d));
    }
    // IPv4-mapped (`::ffff:a.b.c.d`) and deprecated IPv4-compatible (`::a.b.c.d`).
    ip.to_ipv4_mapped().or_else(|| ip.to_ipv4())
}

/// The IPv4 embedded in a NAT64 *local-use* prefix (`64:ff9b:1::/48`, RFC 8215)
/// under the RFC 6052 /48 layout, where the low two octets are split around the
/// reserved `u` byte (bits 64-71): IPv4 = `[s3.hi, s3.lo, s4.lo, s5.hi]`.
/// [`embedded_ipv4`] returns the contiguous-layout candidate (`[s3.hi, s3.lo,
/// s4.hi, s4.lo]`); CIDR-list matching checks BOTH so neither DNS64 octet layout
/// can evade a narrow deny CIDR (e.g. `64:ff9b:1:a01:2:500::` is `10.1.2.5` here
/// but `10.1.0.2` contiguously). `None` for any address outside the local-use
/// prefix. (The dangerous-range baseline decodes both inline in
/// [`is_always_blocked_range`].)
fn embedded_ipv4_local_use_rfc6052(addr: &std::net::IpAddr) -> Option<std::net::Ipv4Addr> {
    let std::net::IpAddr::V6(ip) = addr else {
        return None;
    };
    let segments = ip.segments();
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        let [a, b] = segments[3].to_be_bytes();
        let [_u, c] = segments[4].to_be_bytes();
        let [d, _] = segments[5].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(a, b, c, d));
    }
    None
}

/// Resolved backend egress policy: the `FERRUM_BACKEND_ALLOW_IPS` mode plus an
/// explicit allow/deny CIDR overlay and the dangerous-range baseline.
///
/// Evaluation precedence for a resolved IP (first match wins):
/// 1. `FERRUM_BACKEND_ALLOW_CIDRS` — explicit ALLOW, overrides everything below
///    (the escape hatch for an operator who truly needs e.g. `169.254.169.254`
///    or a private host under a `public` mode).
/// 2. `FERRUM_BACKEND_DENY_CIDRS` — explicit DENY.
/// 3. Dangerous-range baseline ([`is_always_blocked_range`]) when
///    `FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES` is enabled (the default).
/// 4. `FERRUM_BACKEND_ALLOW_IPS` mode (`both` allows; `private`/`public` filter
///    on [`is_private_ip`]).
///
/// The whole point of this type is that a *default* gateway (no env vars set)
/// is `both` + baseline-on: it still reaches loopback/RFC1918 backends, but it
/// is no longer an unrestricted bridge to cloud-metadata / multicast /
/// unspecified addresses.
#[derive(Debug, Clone)]
pub struct BackendEgressPolicy {
    allow_ips: BackendAllowIps,
    allow_cidrs: CidrSet,
    deny_cidrs: CidrSet,
    block_dangerous: bool,
}

/// Bounded metadata from a loaded policy, without addresses, CIDRs, or raw settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendEgressPolicyMetadata {
    pub allow_ips: BackendAllowIps,
    pub allow_cidr_overrides_present: bool,
    pub deny_cidr_overrides_present: bool,
    pub dangerous_ranges_blocked: bool,
}

impl BackendEgressPolicy {
    /// A truly unrestricted policy: `both` mode, no CIDR overlays, no baseline.
    ///
    /// Used by back-compat helpers and tests that intentionally want *no*
    /// egress screening (the historical behaviour of `BackendAllowIps::Both`).
    /// This is NOT the production default — see [`Self::from_env`].
    pub fn unrestricted() -> Self {
        Self {
            allow_ips: BackendAllowIps::Both,
            allow_cidrs: CidrSet::default(),
            deny_cidrs: CidrSet::default(),
            block_dangerous: false,
        }
    }

    /// Build a policy from a bare mode with the production dangerous-range
    /// baseline enabled and no CIDR overlays. Useful for tests and for callers
    /// that only have a mode in hand.
    pub fn from_allow_ips(allow_ips: BackendAllowIps) -> Self {
        Self {
            allow_ips,
            allow_cidrs: CidrSet::default(),
            deny_cidrs: CidrSet::default(),
            block_dangerous: true,
        }
    }

    /// Build the resolved policy from parsed env inputs.
    pub fn from_env(
        allow_ips: BackendAllowIps,
        allow_cidrs_raw: &str,
        deny_cidrs_raw: &str,
        block_dangerous: bool,
    ) -> Result<Self, String> {
        let allow_cidrs = CidrSet::parse_strict(allow_cidrs_raw)
            .map_err(|e| format!("FERRUM_BACKEND_ALLOW_CIDRS: {e}"))?;
        let deny_cidrs = CidrSet::parse_strict(deny_cidrs_raw)
            .map_err(|e| format!("FERRUM_BACKEND_DENY_CIDRS: {e}"))?;
        let policy = Self {
            allow_ips,
            allow_cidrs,
            deny_cidrs,
            block_dangerous,
        };
        if policy.is_fully_open() {
            tracing::warn!(
                "FERRUM_BACKEND_ALLOW_IPS=both with the dangerous-range baseline disabled \
                 (FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES=false) and no FERRUM_BACKEND_DENY_CIDRS: \
                 backend egress is UNRESTRICTED. The gateway will proxy/forward to ANY resolved \
                 address including cloud-metadata (169.254.169.254), loopback, and link-local. \
                 Leave the baseline enabled and/or set FERRUM_BACKEND_ALLOW_IPS=public for \
                 internet-only backends."
            );
        }
        Ok(policy)
    }

    /// The underlying allow-ips mode.
    pub fn allow_ips(&self) -> &BackendAllowIps {
        &self.allow_ips
    }

    /// Describe the actual immutable policy used by address enforcement.
    /// Does not reread environment variables or disclose operator address lists.
    pub fn metadata(&self) -> BackendEgressPolicyMetadata {
        BackendEgressPolicyMetadata {
            allow_ips: self.allow_ips.clone(),
            allow_cidr_overrides_present: !self.allow_cidrs.is_empty(),
            deny_cidr_overrides_present: !self.deny_cidrs.is_empty(),
            dangerous_ranges_blocked: self.block_dangerous,
        }
    }

    /// Whether a resolved backend IP is permitted to be dialed.
    pub fn is_allowed(&self, addr: &std::net::IpAddr) -> bool {
        self.deny_reason(addr).is_none()
    }

    /// Returns a short human-readable reason if `addr` is denied, else `None`.
    /// Used to build actionable errors at config-load and resolution time.
    pub fn deny_reason(&self, addr: &std::net::IpAddr) -> Option<&'static str> {
        // Match allow/deny CIDR rules against both the address and the IPv4
        // embedded in a NAT64 / IPv4-mapped / IPv4-compatible IPv6 address, so a
        // rule written in IPv4 form (e.g. `FERRUM_BACKEND_DENY_CIDRS=10.0.0.0/8`)
        // can't be bypassed by a backend that resolves to the IPv6 encoding of
        // that address (`64:ff9b::0a00:1`, `::ffff:10.0.0.1`, …).
        let embedded = embedded_ipv4(addr).map(std::net::IpAddr::V4);
        let embedded_rfc6052 = embedded_ipv4_local_use_rfc6052(addr).map(std::net::IpAddr::V4);
        // Deny-wins for an ambiguous NAT64 *local-use* address (`64:ff9b:1::/48`,
        // RFC 8215): it decodes to TWO IPv4s depending on the DNS64 octet layout —
        // the contiguous layout (`embedded`) and the RFC 6052 /48 u-byte-split
        // layout (`embedded_rfc6052`) — and the gateway can't know which the
        // backend resolves to. Evaluate EACH decode through the full precedence
        // FIRST; if either is denied (and not itself allow-listed) the address is
        // denied, so an allow match on one decode can't short-circuit a
        // deny/baseline match on the other. Recursion terminates: a decode is an
        // IPv4, for which `embedded_ipv4_local_use_rfc6052` is `None`.
        if let Some(rfc6052_decode) = embedded_rfc6052 {
            let contiguous_decode = embedded.unwrap_or(rfc6052_decode);
            if let Some(reason) = self.deny_reason(&contiguous_decode) {
                return Some(reason);
            }
            if let Some(reason) = self.deny_reason(&rfc6052_decode) {
                return Some(reason);
            }
        }
        // Shared precedence. `cidr_match` covers the address AND every embedded
        // IPv4 decode (both NAT64 layouts for local-use, the single well-known /96
        // / IPv4-mapped / IPv4-compatible decode otherwise), so neither an
        // IPv4-form rule (matched via a decode) nor an IPv6-form rule (matched via
        // the literal — e.g. `FERRUM_BACKEND_DENY_CIDRS=64:ff9b:1::/48`) is
        // bypassed. `mode_reason` then runs on the original literal, so the
        // private/reserved local-use NAT64 prefix is still rejected under
        // `public`/`private` mode even when both decoded IPv4s would pass.
        let cidr_match = |set: &CidrSet| {
            set.contains(addr)
                || embedded.as_ref().is_some_and(|e| set.contains(e))
                || embedded_rfc6052.as_ref().is_some_and(|e| set.contains(e))
        };
        // 1. Explicit allow overrides every deny below.
        if cidr_match(&self.allow_cidrs) {
            return None;
        }
        // 2. Explicit deny.
        if cidr_match(&self.deny_cidrs) {
            return Some("listed in FERRUM_BACKEND_DENY_CIDRS");
        }
        // 3. Dangerous-range baseline.
        if self.block_dangerous && is_always_blocked_range(addr) {
            return Some(
                "cloud-metadata/link-local/multicast/unspecified range blocked by default \
                 (set FERRUM_BACKEND_ALLOW_CIDRS to permit, or \
                 FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES=false to disable the baseline)",
            );
        }
        // 4. Legacy mode.
        self.mode_reason(addr)
    }

    /// The `FERRUM_BACKEND_ALLOW_IPS` mode verdict for `addr` (step 4 of
    /// [`deny_reason`]): `None` if the mode permits it, else a reason. Factored
    /// out so the ambiguous local-use NAT64 branch can apply the mode check on the
    /// original IPv6 literal (which `is_private_ip` classifies as private/reserved)
    /// after its decode checks, instead of bypassing the mode entirely.
    fn mode_reason(&self, addr: &std::net::IpAddr) -> Option<&'static str> {
        if check_backend_ip_allowed(addr, &self.allow_ips) {
            None
        } else {
            match self.allow_ips {
                BackendAllowIps::Public => {
                    Some("private/reserved IP rejected by FERRUM_BACKEND_ALLOW_IPS=public")
                }
                BackendAllowIps::Private => {
                    Some("public IP rejected by FERRUM_BACKEND_ALLOW_IPS=private")
                }
                // `Both` can never reach this arm.
                BackendAllowIps::Both => None,
            }
        }
    }

    /// True only when the policy can never deny any address — lets callers
    /// skip literal-IP validation work entirely. Note explicit ALLOW CIDRs do
    /// not affect this (they only ever permit), so a fully-open policy is
    /// `both` mode + no deny CIDRs + baseline disabled.
    pub fn is_fully_open(&self) -> bool {
        matches!(self.allow_ips, BackendAllowIps::Both)
            && self.deny_cidrs.is_empty()
            && !self.block_dangerous
    }

    /// The dangerous-range baseline verdict for `addr` alone, after the
    /// explicit `FERRUM_BACKEND_ALLOW_CIDRS` escape hatch: `deny_reason`
    /// precedence with `FERRUM_BACKEND_DENY_CIDRS` and the
    /// `FERRUM_BACKEND_ALLOW_IPS` mode taken out.
    ///
    /// For operator attestations that may waive the deny list and the mode
    /// filter for a specific destination (`FERRUM_KAFKA_ALLOWED_BROKERS`) but
    /// must never waive the metadata/link-local/multicast/unspecified baseline.
    /// Admission-time only: it clones the allow list.
    pub fn dangerous_range_reason(&self, addr: &std::net::IpAddr) -> Option<&'static str> {
        if !self.block_dangerous {
            return None;
        }
        Self {
            allow_ips: BackendAllowIps::Both,
            allow_cidrs: self.allow_cidrs.clone(),
            deny_cidrs: CidrSet::default(),
            block_dangerous: true,
        }
        .deny_reason(addr)
    }
}

impl std::fmt::Display for BackendEgressPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "allow_ips={}", self.allow_ips)?;
        if self.block_dangerous {
            write!(f, "+block-dangerous-ranges")?;
        }
        if !self.deny_cidrs.is_empty() {
            write!(f, "+deny_cidrs({})", self.deny_cidrs.len())?;
        }
        if !self.allow_cidrs.is_empty() {
            write!(f, "+allow_cidrs({})", self.allow_cidrs.len())?;
        }
        Ok(())
    }
}

/// Resolve a configuration value: env var takes precedence over conf file.
pub(crate) fn resolve_var(conf: &ConfFile, key: &str) -> Option<String> {
    if let Ok(env_val) = env::var(key) {
        if conf.get(key).is_some_and(|conf_val| conf_val != env_val) {
            tracing::info!("{key}: environment variable overrides ferrum.conf default");
        }
        return Some(env_val);
    }
    conf.get(key).map(|v| v.to_string())
}

fn resolve_tls_source_override(
    conf: &ConfFile,
    source_key: &str,
    path_key: &str,
    path_value: Option<String>,
) -> Option<String> {
    match resolve_var(conf, source_key) {
        Some(source_value) => {
            if path_value.as_ref().is_some_and(|value| !value.is_empty()) {
                tracing::warn!(
                    source_key,
                    path_key,
                    "{source_key} is set; it overrides {path_key}"
                );
            }
            Some(source_value)
        }
        None => path_value,
    }
}

/// Resolve the same source-over-path contract through the process-wide
/// conf-aware resolver for consumers that do not hold the `ConfFile` used by
/// `EnvConfig::from_env_with_conf`.
// Used by the public SQL-backend resolver when an opt-in plugin is compiled.
fn resolve_cached_tls_source_override(source_key: &str, path_key: &str) -> Option<String> {
    let path_value = crate::config::conf_file::resolve_ferrum_var(path_key);
    match crate::config::conf_file::resolve_ferrum_var(source_key) {
        Some(source_value) => {
            if path_value.as_ref().is_some_and(|value| !value.is_empty()) {
                tracing::warn!(
                    source_key,
                    path_key,
                    "{source_key} is set; it overrides {path_key}"
                );
            }
            Some(source_value)
        }
        None => path_value,
    }
}

/// Detect whether this process is running inside a Kubernetes pod.
///
/// The Kubernetes API server injects `KUBERNETES_SERVICE_HOST` and
/// `KUBERNETES_SERVICE_PORT` into every pod's environment unless the pod
/// opts out via `enableServiceLinks: false` *and* the operator also removes
/// the projected ServiceAccount volume — which is unusual. Checking for
/// `KUBERNETES_SERVICE_HOST` matches the same heuristic used by
/// `kube::Config::incluster()` and the standard `kubectl`/client-go
/// libraries, so a pod that loses this var also can't talk to the API
/// server (and would fail loudly elsewhere anyway).
///
/// Used by [`resolve_in_cluster_default_bool`] to flip Kubernetes-related
/// defaults to `true` for pod deployments without forcing operators to
/// set the env var explicitly.
fn is_in_cluster() -> bool {
    env::var("KUBERNETES_SERVICE_HOST").is_ok_and(|host| !host.trim().is_empty())
}

/// Resolve a boolean configuration value with a conditional in-cluster
/// default. An explicit operator value (env var or conf file) always wins;
/// only when neither is set does the fallback consider in-cluster context.
///
/// Returns:
/// - `Some(v)` (env var or conf file) → use `v` exactly as the operator set it.
/// - `None` (unset) + in a K8s pod → `true` (default-on for in-cluster).
/// - `None` (unset) + not in a K8s pod → `false` (default-off for local/dev).
///
/// Used by the two `FERRUM_K8S_*_ENABLED` switches that the T2-B follow-on
/// flipped to default-on inside a Kubernetes pod. CLI / Docker runs without
/// `KUBERNETES_SERVICE_HOST` see the historic `false` default; explicit
/// `=false` from the operator still wins over the in-cluster heuristic, so
/// pod-side opt-out remains one env var away.
fn resolve_in_cluster_default_bool(conf: &ConfFile, key: &str) -> Result<bool, String> {
    use env_config_macro::EnvValue;
    match resolve_var(conf, key) {
        Some(raw) => <bool as EnvValue>::parse_env(&raw, key),
        None => Ok(is_in_cluster()),
    }
}

/// Tri-state toggle: `auto` (detect at runtime), `true` (force on), `false` (force off).
///
/// Used for Linux-specific optimizations that can probe the kernel at startup.
/// When `auto`, the feature is enabled if the kernel supports it and disabled otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoBool {
    /// Detect support at runtime and enable if available.
    Auto,
    /// Force enabled (fail or warn if unsupported).
    True,
    /// Force disabled.
    False,
}

impl AutoBool {
    /// Resolve to a concrete bool using a runtime probe function.
    ///
    /// - `Auto` → call `probe()` and use its result
    /// - `True` → `true` (caller is responsible for handling unsupported case)
    /// - `False` → `false`
    pub fn resolve(self, probe: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Auto => probe(),
            Self::True => true,
            Self::False => false,
        }
    }

    /// Returns `true` if the resolved value could POSSIBLY be `true` — i.e.
    /// every variant except `False`. Used by callers that must commit to a
    /// side-effect (e.g. setting `ServerConfig::enable_secret_extraction`)
    /// before the actual probe runs, and would rather over-enable than
    /// under-enable.
    pub fn could_be_enabled(self) -> bool {
        !matches!(self, Self::False)
    }
}

impl std::fmt::Display for AutoBool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::True => write!(f, "true"),
            Self::False => write!(f, "false"),
        }
    }
}

/// Process-wide compression admission policy: the gzip/Brotli codec gates
/// and the gateway request-body ceiling that compression plugin
/// construction is cross-checked against.
///
/// Single typed source for these three values (issue #6651 item 3): serving
/// paths take them from the parsed [`EnvConfig`]; validation/library paths
/// that never built an `EnvConfig` use [`Self::from_process_env`], which
/// parses through the same `EnvValue` implementations and refuses a typo'd
/// value instead of silently falling back to a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionAdmissionPolicy {
    pub gzip_enabled: bool,
    pub brotli_enabled: bool,
    pub max_request_body_size_bytes: usize,
}

impl Default for CompressionAdmissionPolicy {
    fn default() -> Self {
        // Mirror the `EnvConfig` field defaults for the same variables.
        Self {
            gzip_enabled: true,
            brotli_enabled: true,
            max_request_body_size_bytes: 10_485_760,
        }
    }
}

impl CompressionAdmissionPolicy {
    pub fn from_env_config(env_config: &EnvConfig) -> Self {
        Self {
            gzip_enabled: env_config.compression_gzip_enabled,
            brotli_enabled: env_config.compression_brotli_enabled,
            max_request_body_size_bytes: env_config.max_request_body_size_bytes,
        }
    }

    /// Resolve the policy from the process environment/conf file without a
    /// full `EnvConfig` parse (library and validation entry points). An
    /// unparseable value is an error naming the variable, exactly as
    /// `EnvConfig::from_env` would refuse it at startup.
    pub fn from_process_env() -> Result<Self, String> {
        // Load the conf file fallibly first: `resolve_ferrum_var` resolves a
        // sticky conf-load failure to `None`, which would silently become
        // defaults here while `EnvConfig::from_env` refuses the same file.
        let conf = crate::config::conf_file::ConfFile::load()?;
        let resolve = |key: &str| -> Option<String> {
            match std::env::var(key) {
                Ok(val) => Some(val),
                Err(_) => conf.get(key).map(str::to_string),
            }
        };
        Self::from_resolved(
            resolve("FERRUM_COMPRESSION_GZIP_ENABLED").as_deref(),
            resolve("FERRUM_COMPRESSION_BROTLI_ENABLED").as_deref(),
            resolve("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES").as_deref(),
        )
    }

    /// Build the policy from already-resolved variable values (`None` =
    /// unset), through the same `EnvValue` parsers `EnvConfig` uses.
    pub fn from_resolved(
        gzip_enabled: Option<&str>,
        brotli_enabled: Option<&str>,
        max_request_body_size_bytes: Option<&str>,
    ) -> Result<Self, String> {
        use env_config_macro::EnvValue;
        fn parse_or_default<T: EnvValue>(
            key: &str,
            raw: Option<&str>,
            default: T,
        ) -> Result<T, String> {
            match raw {
                Some(raw) => T::parse_env(raw, key),
                None => Ok(default),
            }
        }
        let defaults = Self::default();
        Ok(Self {
            gzip_enabled: parse_or_default(
                "FERRUM_COMPRESSION_GZIP_ENABLED",
                gzip_enabled,
                defaults.gzip_enabled,
            )?,
            brotli_enabled: parse_or_default(
                "FERRUM_COMPRESSION_BROTLI_ENABLED",
                brotli_enabled,
                defaults.brotli_enabled,
            )?,
            max_request_body_size_bytes: parse_or_default(
                "FERRUM_MAX_REQUEST_BODY_SIZE_BYTES",
                max_request_body_size_bytes,
                defaults.max_request_body_size_bytes,
            )?,
        })
    }
}

/// All environment-driven configuration.
#[derive(Debug, Clone)]
pub struct EnvConfig {
    pub mode: OperatingMode,
    /// Namespace this gateway instance loads and manages. Resources from other
    /// namespaces are ignored. Default: "ferrum".
    pub namespace: String,
    /// `FERRUM_LOG_LEVEL` as admitted by configuration parsing. Default:
    /// "warn". Runtime tracing is initialised from the same variable before
    /// `EnvConfig` is parsed (`gateway_entry.rs`), so this copy only records
    /// the setting.
    pub log_level: String,
    /// Per-sink admitted record limit for process logging. Stdout/access logs
    /// share one sink and stderr owns another. Default: 4096.
    /// Note: consumed in main() before EnvConfig is constructed (tracing must init
    /// first), but stored here for completeness alongside other FERRUM_* vars.
    pub log_buffer_capacity: usize,
    /// Per-sink aggregate reserved-byte budget. Default: 32 MiB.
    pub log_buffer_bytes: usize,
    /// Maximum serialized bytes in one process log record. Default: 64 KiB.
    pub log_max_record_bytes: usize,
    /// Shared observability lifecycle and per-process-sink drain timeout.
    /// Default: 2000 ms.
    pub log_shutdown_drain_timeout_ms: u64,
    /// Aggregate admitted terminal/mirror/deadline-cleanup task budget.
    /// Default: 4096.
    pub log_delivery_max_tasks: usize,
    /// Process-wide retained-byte ceiling shared by every observability sink
    /// instance (stdout excepted: it is a single process-global sink with its
    /// own budget). Bounds the *sum* of per-instance `buffer_max_bytes`
    /// budgets so N configured instances cannot multiply past a safe process
    /// total. Default: 256 MiB.
    pub log_delivery_max_retained_bytes: usize,
    /// Default poll interval in seconds for external TLS material sources
    /// (`vault://`, `aws://`, `azure://`, `gcp://`, `k8s://`, `managed://`) when a source URI does not
    /// include its own `?poll=` option. Clamped to 1 second minimum and 24 hours
    /// maximum.
    pub secret_refresh_interval_seconds: u64,
    /// Enable the ACME renewal scheduler. Requires the `acme` Cargo feature
    /// to perform renewals; builds without that feature log a warning and do
    /// not spawn the scheduler.
    pub acme_auto_renew_enabled: bool,
    /// Renew ACME-issued certificates when `not_after` is within this many
    /// days. Default: 30.
    pub acme_renew_when_remaining_days: u64,
    /// ACME renewal scheduler scan interval in seconds. Default: 3600.
    pub acme_renew_check_interval_seconds: u64,
    /// Challenge type the scheduler prepares for automatic renewal.
    /// Supported values: `http01`, `tls_alpn01`, `dns01`.
    pub acme_renew_challenge_type: String,
    /// Maximum time the scheduler waits for ACME authorization/order readiness
    /// and certificate issuance.
    pub acme_renew_poll_timeout_seconds: u64,
    /// Optional DNS-01 provider hook command. The scheduler invokes it with
    /// challenge details in environment variables before finalizing DNS-01
    /// renewal orders.
    pub acme_dns01_hook_command: Option<String>,
    /// Seconds to wait after DNS-01 hook publication before marking the ACME
    /// challenge ready.
    pub acme_dns01_propagation_seconds: u64,
    /// Lifetime of the shared per-certificate ACME renewal lease that makes one
    /// instance the single renewer for a given certificate. The holder
    /// heartbeats the claim every third of this value for as long as the
    /// renewal runs, so it does **not** have to cover a whole order/finalize
    /// cycle — only one heartbeat interval plus scheduling slack. What it does
    /// set is how long a *crashed* holder's certificate stays unrenewable
    /// before another instance takes over. Default: 900.
    pub acme_renewal_lease_ttl_seconds: u64,
    /// When true, streaming responses are wrapped with a lightweight tracker
    /// that records the final transfer time via a deferred task. Adds one
    /// `Arc<StreamingMetrics>` + one `tokio::spawn` per streaming request.
    /// Default: false (maximum throughput).
    pub enable_streaming_latency_tracking: bool,

    // Proxy traffic
    pub proxy_http_port: u16,
    pub proxy_https_port: u16,
    /// Global gzip content-coding gate for the built-in compression plugin.
    /// Intersects with each plugin instance's `algorithms` list and also
    /// disables opt-in gzip request decompression when false.
    pub compression_gzip_enabled: bool,
    /// Global Brotli content-coding gate for the built-in compression plugin.
    /// Intersects with each plugin instance's `algorithms` list and also
    /// disables opt-in Brotli request decompression when false.
    pub compression_brotli_enabled: bool,
    pub frontend_tls_cert_path: Option<String>,
    pub frontend_tls_key_path: Option<String>,
    /// DER OCSP response bytes, or a source URI resolving to DER bytes, to
    /// staple on frontend proxy TLS handshakes.
    pub frontend_tls_ocsp_response_source: Option<String>,
    /// Opt in to live reload of frontend TLS/DTLS cert, key, client-CA, OCSP,
    /// and CRL sources for the proxy HTTPS / H2 / H3 listeners, the admin
    /// HTTPS listener, frontend DTLS listeners, and (in mesh mode) the mesh
    /// inbound TLS listener. When `false` (the default), those sources are read
    /// once at startup and require a restart to rotate. When `true`, a
    /// background watcher polls the configured sources
    /// every [`frontend_tls_watch_interval_seconds`] seconds for file-backed
    /// sources or [`secret_refresh_interval_seconds`] seconds for provider-
    /// backed sources, then atomically
    /// swaps a rebuilt `rustls::ServerConfig` into the listener's
    /// `ArcSwap`-backed slot on a validated change. A rebuild that fails
    /// validation (parse / expired / not-yet-valid / key mismatch) keeps
    /// the previous config and emits a `warn!` — the gateway never serves a
    /// known-bad config. In-flight TLS sessions keep their original
    /// `ServerConfig`, but an accepted client-CA or CRL narrowing retires
    /// client-certificate-authenticated sessions through the live trust fence;
    /// only new handshakes pick up the new config. Operator-supplied per-proxy
    /// backend TLS paths stay outside this knob and follow the backend TLS
    /// reload policy instead.
    pub frontend_tls_live_reload_enabled: bool,
    /// Poll interval in seconds for the frontend/admin TLS and DTLS file-backed
    /// source watcher when [`frontend_tls_live_reload_enabled`] is `true`.
    /// Defaults to `30`.
    /// Ignored when live reload is disabled. Clamped to a 1-second minimum
    /// so an accidental `0` does not busy-loop the filesystem.
    pub frontend_tls_watch_interval_seconds: u64,
    /// Enable live reload for backend TLS identity and trust sources. When
    /// enabled, Ferrum watches global and per-proxy backend TLS cert/key/CA
    /// sources, validates the active backend TLS configs on change, then
    /// clears backend client pools so new backend connections rebuild with
    /// the rotated material. Existing in-flight requests keep their current
    /// connections.
    pub backend_tls_live_reload_enabled: bool,
    /// Poll interval in seconds for file-backed backend TLS source refresh.
    /// Provider-backed sources use [`secret_refresh_interval_seconds`] unless
    /// the URI includes its own `?poll=` override.
    pub backend_tls_watch_interval_seconds: u64,
    /// Bind address for proxy listeners (HTTP, HTTPS, HTTP/3).
    /// Default: "0.0.0.0" (IPv4 only). Set to "::" for dual-stack IPv4+IPv6.
    /// On most operating systems, binding to "::" accepts both IPv4 and IPv6
    /// connections via IPv4-mapped IPv6 addresses (dual-stack). This requires
    /// the OS to have dual-stack support enabled (the default on Linux, macOS,
    /// and Windows). If `net.ipv6.bindv6only=1` is set (Linux sysctl), binding
    /// to "::" will only accept IPv6 connections.
    pub proxy_bind_address: String,

    // Admin API
    pub admin_http_port: u16,
    pub admin_https_port: u16,
    /// Whether `FERRUM_ADMIN_HTTPS_PORT` was present in the environment or
    /// `ferrum.conf` (any value, including `0` or `9443`).
    ///
    /// The hardcoded/default value `9443` alone is **not** operator intent: raw
    /// binary HTTP-only startups inherit that default without requesting HTTPS.
    /// Node-agent / shared admin HTTPS planning uses
    /// [`Self::admin_https_explicitly_requested`] so an inherited default stays
    /// compatible while an explicitly configured nonzero HTTPS listener fails
    /// closed on missing/partial TLS (issue #3704).
    pub admin_https_port_configured: bool,
    pub admin_tls_cert_path: Option<String>,
    pub admin_tls_key_path: Option<String>,
    /// Bind address for Admin API listeners (HTTP, HTTPS).
    ///
    /// Default: `127.0.0.1` (loopback) — the admin API is a management plane and
    /// is safe-by-default, NOT exposed on the network. Set to `0.0.0.0` (or a
    /// specific address, or `::` for dual-stack) to expose it, but in the
    /// writable `database`/`cp` modes a public plaintext bind also requires an
    /// allowlist, TLS, or the `FERRUM_ALLOW_INSECURE_ADMIN_HTTP` opt-in — see
    /// [`EnvConfig::admin_insecure_plaintext_startup_error`]. The proxy data
    /// plane (`FERRUM_PROXY_BIND_ADDRESS`) still defaults to `0.0.0.0`.
    pub admin_bind_address: String,

    /// Dev-only escape hatch: allow the plaintext admin HTTP listener to bind a
    /// publicly reachable address (e.g. `0.0.0.0`) with no
    /// `FERRUM_ADMIN_ALLOWED_CIDRS` allowlist in the writable `database`/`cp`
    /// modes. Without this, such a posture is a hard startup error (see
    /// [`EnvConfig::admin_insecure_plaintext_startup_error`]) because the
    /// writable admin API and operator bearer tokens would be exposed in
    /// cleartext on all matching interfaces. Default: `false`. Never enable in
    /// production — bind to loopback, set an allowlist, or serve admin over TLS
    /// instead.
    pub allow_insecure_admin_http: bool,

    // Admin JWT
    pub admin_jwt_secret: Option<String>,
    /// Optional second HS256 verification secret for Admin API JWTs
    /// (`FERRUM_ADMIN_JWT_VIEWER_SECRET`). A token it verifies is capped at the
    /// `viewer` role whatever its `role` claim says. At least 32 characters,
    /// and distinct from `FERRUM_ADMIN_JWT_SECRET` and
    /// `FERRUM_CP_DP_GRPC_JWT_SECRET`. The admin plane reads it through
    /// `create_jwt_manager_from_env()`; this field is the startup validation.
    pub admin_jwt_viewer_secret: Option<String>,
    /// Optional namespace ceiling for tokens verified by
    /// `FERRUM_ADMIN_JWT_VIEWER_SECRET` (`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`),
    /// kept as the raw comma-separated value. When set, a viewer-key token may
    /// read only these namespaces whatever its `ns` claim or
    /// `X-Ferrum-Namespace` says. Every entry must be a valid namespace name;
    /// an empty value or empty entry fails startup. The admin plane reads it
    /// through `create_jwt_manager_from_env()`; this field is the startup
    /// validation.
    pub admin_jwt_viewer_namespaces: Option<String>,
    /// Optional `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`: the key root
    /// for `GET /config/export` credential fingerprints
    /// (GHSA-crqx-mp2f-v8c8). At least 32 characters, and distinct from
    /// `FERRUM_ADMIN_JWT_SECRET`, `FERRUM_ADMIN_JWT_VIEWER_SECRET`, and
    /// `FERRUM_CP_DP_GRPC_JWT_SECRET`. Unset uses a random per-process key.
    /// The admin plane reads it through `create_jwt_manager_from_env()`; this
    /// field is the startup validation.
    pub admin_config_export_fingerprint_secret: Option<String>,
    /// JWT issuer claim (iss) for Admin API tokens. Tokens with a different issuer
    /// are rejected during verification. Default: "ferrum-edge".
    /// Note: Also resolved via `resolve_ferrum_var()` in `jwt_auth.rs` for use sites
    /// that don't have `EnvConfig` in scope (e.g., `create_jwt_manager_from_env()`).
    pub admin_jwt_issuer: String,
    /// Maximum accepted TTL in seconds for externally minted Admin API JWT tokens.
    ///
    /// Enforced against verifier time, with the 60s clock-skew leeway counted
    /// exactly once: the nominal lifetime (`exp - iat`) must be positive and
    /// within this value, `iat` must not be later than `now + leeway`, the
    /// remaining lifetime (`exp - now`) must be within this value plus that
    /// leeway, and `exp` must still be in the future at verifier time (no
    /// additional expiry grace). Effective maximum real validity is therefore
    /// `max_ttl + 60s`. `0` is an intentional disable sentinel that skips the
    /// lifetime cap entirely; a value above `i64::MAX` is rejected as invalid
    /// rather than treated as unlimited. Default: 3600.
    /// Note: Also resolved via `resolve_ferrum_var()` in `jwt_auth.rs`.
    pub admin_jwt_max_ttl: u64,
    /// Optional required `aud` (audience) claim for externally minted Admin API
    /// JWT tokens. When set, verification requires the token to carry an `aud`
    /// claim matching this value; when unset (default), tokens that carry an
    /// `aud` claim are rejected.
    /// Note: Also resolved via `resolve_ferrum_var()` in `jwt_auth.rs`.
    pub admin_jwt_audience: Option<String>,

    // Database
    pub db_type: Option<String>,
    pub db_url: Option<String>,
    pub db_poll_interval: u64,
    /// Database-mode initial backoff, in seconds, after a database incremental
    /// delta is rejected by validation. CP mode uses the normal DB poll interval.
    pub db_rejected_delta_backoff_initial_seconds: u64,
    /// Database-mode maximum rejected-delta retry backoff, in seconds.
    pub db_rejected_delta_backoff_max_seconds: u64,
    /// Database-mode number of identical rejected deltas before the poller
    /// attempts an authoritative primary-backed full reload.
    pub db_rejected_delta_full_reload_threshold: u64,
    pub db_tls_mode: Option<DbTlsMode>,
    pub db_tls_ca_cert_path: Option<String>,
    pub db_tls_client_cert_path: Option<String>,
    pub db_tls_client_key_path: Option<String>,
    /// Enable live reload for database TLS sources in database and CP modes.
    /// When enabled, file/provider-backed DB CA/client cert/client key sources
    /// are fingerprinted and the active database pool/client is reconnected
    /// after validated byte changes. Defaults to `false`.
    pub db_tls_live_reload_enabled: bool,
    /// Poll interval in seconds for file-backed database TLS source refresh.
    /// Provider-backed sources use [`secret_refresh_interval_seconds`] unless
    /// the URI includes its own `?poll=` override.
    pub db_tls_watch_interval_seconds: u64,

    // File mode
    pub file_config_path: Option<String>,

    /// Path to an externally provided backup config file (JSON). When set in
    /// database mode and the database is unreachable at startup, the gateway
    /// loads config from this file so pods can restart with stale config while
    /// the database recovers. The file is expected to be provisioned externally
    /// (e.g. via ConfigMap, PersistentVolume, or sidecar export).
    pub db_config_backup_path: Option<String>,

    /// Comma-separated list of failover database URLs. When the primary
    /// `FERRUM_DB_URL` is unreachable, the gateway tries each failover URL in
    /// order. All URLs must use the same `FERRUM_DB_TYPE` and share TLS settings.
    pub db_failover_urls: Vec<String>,

    /// When `false` (default), admin writes are rejected with 503 while the
    /// active pool points at a `FERRUM_DB_FAILOVER_URLS` entry. Set `true` only
    /// for synchronously replicated multi-primary topologies where failover
    /// writes are durable on the configured primary; otherwise failback can
    /// republish a stale primary snapshot. See issue #3001.
    pub db_failover_allow_writes: bool,

    /// Connection URL for a SQL read replica database. When set, eligible
    /// admin-only reads can use this replica and fall back to primary if the
    /// replica is unreachable. Runtime config polling and Admin API writes
    /// always use the primary. MongoDB read preferences are ignored by the
    /// authoritative config store.
    pub db_read_replica_url: Option<String>,

    /// Threshold in milliseconds for logging slow database queries.
    /// When a database query exceeds this duration, a warning is logged with
    /// the operation name and elapsed time. Default: disabled (None).
    pub db_slow_query_threshold_ms: Option<u64>,

    // SQL database connection pool tuning. MongoDB manages its own driver pool;
    // tune it with URI options such as maxPoolSize and minPoolSize.
    /// Maximum rows fetched per query during full config loading from SQL
    /// databases. Prevents unbounded `SELECT *` from hitting statement
    /// timeouts or causing memory spikes at scale (100k+ rows). Raw `AnyRow`
    /// buffers are freed between chunks, so peak memory is proportional to
    /// this value, not table size. Default: 10000. Range: 100..=100000.
    pub db_full_load_page_size: u64,

    /// Maximum number of connections in the SQL database pool. Default: 32.
    /// Increase for CP mode with many DPs or high admin API concurrency.
    pub db_pool_max_connections: u32,
    /// Minimum number of idle connections maintained in the SQL pool. Default: 1.
    /// Higher values reduce cold-start latency at the cost of holding open
    /// connections. Set to 0 to allow the pool to shrink to zero idle.
    pub db_pool_min_connections: u32,
    /// Maximum time (seconds) to wait for a connection from the SQL pool before
    /// returning an error. Default: 30. Prevents unbounded waits when the
    /// pool is exhausted under load.
    pub db_pool_acquire_timeout_seconds: u64,
    /// Maximum time (seconds) a SQL connection can sit idle before being closed.
    /// Default: 600 (10 minutes). Keeps the pool from holding stale connections.
    pub db_pool_idle_timeout_seconds: u64,
    /// Maximum lifetime (seconds) of a SQL connection before it is closed and
    /// replaced. Default: 300 (5 minutes). Forces DNS re-resolution and
    /// prevents stale server-side state. Defence-in-depth alongside the
    /// explicit DnsCache-based reconnect.
    pub db_pool_max_lifetime_seconds: u64,
    /// Maximum time (seconds) to wait for a new SQL TCP connection to the database.
    /// Default: 10. Separate from `acquire_timeout_seconds` (which covers
    /// waiting for a pool slot + connecting). 0 = disabled (falls back to OS
    /// TCP timeout, which can be 60–120s).
    pub db_pool_connect_timeout_seconds: u64,
    /// Maximum execution time (seconds) for any single SQL statement. Default:
    /// 30, max 3600 (1 hour). Values above 3600 are clamped at parse time with
    /// a warning. Set via `SET statement_timeout` (PostgreSQL) or `SET SESSION
    /// max_execution_time` (MySQL) on every new connection. On MySQL the same
    /// budget is additionally applied as `SET SESSION
    /// innodb_lock_wait_timeout`, because `max_execution_time` only bounds
    /// read-only `SELECT`s (issue #4146). 0 = disabled. Ignored for SQLite
    /// (not supported).
    pub db_pool_statement_timeout_seconds: u64,

    // MongoDB-specific settings (when FERRUM_DB_TYPE=mongodb).
    // These fields are read by `mongo_store::MongoStore::connect()` when the
    // active database backend is `FERRUM_DB_TYPE=mongodb`.
    /// MongoDB database name to use. Default: "ferrum".
    pub mongo_database: String,
    /// MongoDB application name for server-side connection tracking.
    pub mongo_app_name: Option<String>,
    /// MongoDB replica set name. Required for change streams and transactions.
    pub mongo_replica_set: Option<String>,
    /// MongoDB auth mechanism override (e.g. "SCRAM-SHA-256", "MONGODB-X509").
    pub mongo_auth_mechanism: Option<String>,
    /// Enable the MongoDB change-stream watcher on the durable `config_changes`
    /// collection in database mode (issue #3330). Opt-in, and additionally
    /// gated on a replica-set-capable topology. The watcher is a coalesced
    /// wake-up signal only: the durable sequence cursor, incremental/full
    /// reload, validation, and the periodic poll interval stay authoritative.
    pub mongo_change_stream_enabled: bool,
    /// Burst-coalescing window, in milliseconds, applied before a change-
    /// stream-triggered reload. Also bounds the maximum wake rate to one
    /// authoritative poll per window.
    pub mongo_change_stream_debounce_ms: u64,
    /// Reconnect backoff ceiling, in seconds, for the MongoDB change-stream
    /// watcher. Backoff starts at 1s and doubles with +/-25% jitter.
    pub mongo_change_stream_max_backoff_seconds: u64,
    /// Explicit MongoDB server selection timeout in seconds.
    ///
    /// `None` (unset) preserves `serverSelectionTimeoutMS` from `FERRUM_DB_URL`
    /// or the driver default. When set, overrides the URI value.
    pub mongo_server_selection_timeout_seconds: Option<u64>,
    /// Explicit MongoDB connection timeout in seconds.
    ///
    /// `None` (unset) preserves `connectTimeoutMS` from `FERRUM_DB_URL` or the
    /// driver default. When set, overrides the URI value.
    pub mongo_connect_timeout_seconds: Option<u64>,

    // CP/DP
    pub cp_grpc_listen_addr: Option<String>,
    pub cp_dp_grpc_jwt_secret: Option<String>,
    /// Expected `iss` claim on CP/DP gRPC JWTs. The CP rejects any token whose
    /// `iss` claim does not exactly match this value, and the DP mints tokens
    /// with this value. Defaults to "ferrum-edge-cp-dp". Operators rotating
    /// the issuer must update CP and all DPs together.
    pub cp_dp_grpc_jwt_issuer: String,
    /// Path to the CP's namespace-bound verification credentials
    /// (`FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH`, advisory GHSA-3f2j-wwqw-grmg).
    ///
    /// A JSON document listing verification credentials, each selected by JWS
    /// `kid` and immutably bound — by *this* control-plane configuration — to a
    /// namespace allow-list. A token's `ns` claim may only narrow that list.
    /// Asymmetric credentials are preferred: the CP then holds only public
    /// material and no data plane is a signing authority at all.
    ///
    /// Required for multi-namespace control planes: `FERRUM_CP_NAMESPACES`
    /// naming a set (or `*`) with only `FERRUM_CP_DP_GRPC_JWT_SECRET`
    /// configured is refused at startup, because that secret is distributed to
    /// the very data planes it would authorize. Single-namespace CPs may keep
    /// using the shared secret, where it is security-equivalent.
    /// CP mode only.
    pub cp_dp_grpc_trust_bundle_path: Option<String>,
    /// Maximum time (seconds) the CP may keep authorizing under a trust
    /// generation it has not been able to revalidate
    /// (`FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS`, issue #3813).
    ///
    /// A reload that is unreadable, malformed, times out, or fails scope
    /// validation deliberately retains the whole previous verifier — but only
    /// for this long. At the bound the CP refuses to admit new ConfigSync,
    /// MeshSubscribe, and xDS streams, terminates established ones through the
    /// shared authorization lease, and reports `ready: false`. Measured on a
    /// monotonic clock from the last accepted generation; a valid candidate —
    /// including a semantically unchanged one — resets it. `0` means unbounded
    /// retention and requires `FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE=true`.
    /// Default: 900 (15 minutes). CP mode with a trust bundle only.
    pub cp_dp_trust_max_stale_seconds: u64,
    /// Explicit unsafe opt-in to unbounded stale-verifier retention
    /// (`FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE`). Only meaningful with
    /// `FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS=0`, which is otherwise refused at
    /// startup so "retain forever while ready" can never be an implicit
    /// default.
    pub cp_dp_trust_allow_unbounded_stale: bool,
    /// JWS `kid` header stamped on tokens this node mints
    /// (`FERRUM_CP_DP_GRPC_JWT_KEY_ID`). Selects which of the CP's trust-bundle
    /// credentials verifies them. DP / mesh / xDS client side; unset reproduces
    /// the pre-advisory token shape, which a trust-bundle CP refuses.
    pub cp_dp_grpc_jwt_key_id: Option<String>,
    /// Path to an externally issued CP/DP bearer token
    /// (`FERRUM_DP_CP_GRPC_TOKEN_FILE`). When set, this node presents the file's
    /// contents instead of minting its own token, so the signing key never
    /// exists on the data plane at all. The file is re-read on every connection
    /// attempt, so a rotating projected token is picked up without a restart.
    /// Mesh (native / xDS) client side only: `validate()` refuses it in `dp`
    /// mode, whose random per-process `node_id` can never match the token's
    /// `sub` (issue #7273).
    pub dp_cp_grpc_token_file: Option<String>,
    /// Comma-separated, priority-ordered list of CP gRPC URLs for DP failover.
    /// The DP connects to the first URL and fails over to subsequent URLs when
    /// unreachable.
    pub dp_cp_grpc_urls: Vec<String>,
    /// How often (in seconds) the DP retries the primary (first) CP URL while
    /// connected to a fallback CP. Default: 300 (5 minutes). 0 = disabled.
    pub dp_cp_failover_primary_retry_secs: u64,
    /// Maximum age (seconds) of the DP's last **validated and successfully
    /// applied** CP configuration snapshot, measured on a monotonic clock so a
    /// wall-clock step cannot extend the window (issue #3726). Once the bound is
    /// exceeded with no CP connected, readiness degrades and — under the default
    /// `fail_closed` action — new traffic is refused while already-accepted work
    /// drains. Heartbeats, reconnects, transport success, rejected snapshots,
    /// and failed applies never reset the age. Default: 3600 (1 hour).
    /// `0` = disabled (unbounded serving of last-known-good config).
    pub dp_config_max_stale_seconds: u64,
    /// What the DP does for NEW traffic once `dp_config_max_stale_seconds` is
    /// exceeded: `fail_closed` (default — degrade readiness and refuse new
    /// request/connection admissions) or `readiness_only` (explicitly named
    /// compatibility mode that degrades readiness only). Parsed into
    /// [`crate::dp_config_freshness::StaleAction`] by `validate()`.
    pub dp_config_stale_action: String,
    /// Allow plaintext (non-TLS) CP/DP gRPC config sync on a non-loopback
    /// address. Off by default (secure-by-default): the CP gRPC listener refuses
    /// to bind a non-loopback address without TLS, and the DP rejects a
    /// non-loopback `http://` CP URL, unless this is `true`. Loopback
    /// (`127.0.0.1`/`::1`/`localhost`) plaintext is always permitted for local
    /// development. Even when permitted, plaintext config sync emits a
    /// high-severity startup warning — the DP authentication JWT and the full
    /// gateway configuration travel unencrypted and unauthenticated against MITM.
    /// `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT`.
    pub cp_dp_grpc_allow_plaintext: bool,

    // CP gRPC TLS (server-side)
    /// Path to PEM certificate for the CP gRPC server. When set (with key),
    /// the gRPC listener uses TLS instead of plaintext.
    pub cp_grpc_tls_cert_path: Option<String>,
    /// Path to PEM private key for the CP gRPC server.
    pub cp_grpc_tls_key_path: Option<String>,
    /// Path to PEM CA bundle for verifying DP client certificates (mTLS).
    /// When set, the CP requires and verifies client certificates from DPs.
    pub cp_grpc_tls_client_ca_path: Option<String>,
    /// Maximum concurrent CP gRPC listener connections, counted from **before**
    /// the TLS/mTLS handshake starts through the end of the served HTTP/2
    /// session. A permit is acquired before any per-socket handshake task is
    /// allocated, so an unauthenticated client cannot grow descriptor, memory,
    /// or scheduler usage past this bound by opening sockets and withholding
    /// the TLS ClientHello (advisory GHSA-2xqr-7j7p-77qp). Shared across the
    /// plaintext listener and every TLS certificate-reload generation.
    /// `FERRUM_CP_GRPC_MAX_CONNECTIONS`. Default 1024; `0` = unlimited (not
    /// recommended on a reachable CP).
    pub cp_grpc_max_connections: usize,
    /// Maximum concurrent CP gRPC listener connections from one source IP, so a
    /// single host cannot consume the whole `cp_grpc_max_connections` budget.
    /// `FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP`. Default 64; `0` disables per-IP
    /// limiting. Must not exceed `cp_grpc_max_connections` when both are set —
    /// a larger per-IP cap can never fire and is refused at startup rather than
    /// silently ignored.
    pub cp_grpc_max_connections_per_ip: usize,
    /// Independent finite lifetime for every bearer-authenticated ConfigSync,
    /// MeshSubscribe, and ADS stream admitted by a control plane. This never
    /// extends token expiry; the earlier deadline wins. Default 3600 seconds;
    /// validated to 60..=86400 and cannot be disabled.
    pub cp_grpc_max_stream_lifetime_seconds: u64,
    /// Capacity of the tokio broadcast channel used to fan out config deltas
    /// to subscribed Data Planes. When a DP lags behind by more than this many
    /// updates, it receives a full config snapshot instead of the missed deltas.
    /// Higher values trade memory for fewer full-snapshot recoveries under
    /// high config churn. Default: 128.
    pub cp_broadcast_channel_capacity: usize,
    /// CP namespace scope. Accepts:
    /// - empty / unset — back-compat: CP serves only `FERRUM_NAMESPACE`.
    /// - `"*"` — CP serves every namespace present in the database (multi-tenant).
    /// - CSV (e.g. `"ns-a,ns-b"`) — CP serves only the listed namespaces.
    ///
    /// Per-namespace broadcast partitioning ensures a DP subscribing to one
    /// namespace never receives another namespace's config delta.
    /// Only meaningful in CP mode. Defaults to the empty list (back-compat).
    pub cp_namespaces: Vec<String>,
    /// When `true`, the CP requires every DP/mesh JWT to carry an `ns` claim
    /// (single string or list of strings). The CP rejects subscriptions whose
    /// requested namespace is not in the claim. When `false` (default), DPs
    /// with no claim fall back to the legacy CP-scope check, so existing
    /// deployments keep working unchanged. Multi-tenant CPs should set this
    /// to `true` so a compromised DP for tenant A cannot subscribe to tenant
    /// B by changing only its `FERRUM_NAMESPACE` value.
    pub cp_require_namespace_claim: bool,
    /// Mount Envoy ADS (`AggregatedDiscoveryService`) on the CP gRPC listener.
    /// Default false so existing CP/DP deployments expose only ConfigSync.
    pub xds_enabled: bool,
    /// Capacity of the per-ADS-stream response queue between the request
    /// reader task and tonic response stream. Default: 32.
    pub xds_stream_channel_capacity: usize,
    /// Maximum concurrent long-lived CP configuration streams per node state key
    /// (namespace + authenticated principal + `Node.id`). A DP keeps a single
    /// stream; the default headroom tolerates brief reconnect overlap. `0`
    /// disables the cap. Shared by native ConfigSync, MeshSubscribe, and ADS.
    /// Default: 4.
    pub xds_max_streams_per_node: usize,
    /// Maximum total concurrent long-lived configuration streams for this CP
    /// process, across ConfigSync, MeshSubscribe, SotW ADS, and Delta ADS.
    /// The outermost admission budget: it bounds relay tasks, response
    /// channels, filtered config snapshots, and broadcast subscribers
    /// regardless of how many unique `Node.id` values a client invents. `0`
    /// disables the cap (refused under production posture). Default: 1024.
    pub xds_max_total_streams: usize,
    /// Maximum concurrent configuration streams per namespace/tenant. `0` disables the
    /// cap (refused under production posture). Default: 512.
    pub xds_max_streams_per_namespace: usize,
    /// Maximum concurrent configuration streams per authenticated principal (JWT `sub`).
    /// Fleets that share one credential across every DP present a single
    /// principal, so the default is deliberately generous. `0` disables the cap
    /// (refused under production posture). Default: 256.
    pub xds_max_streams_per_principal: usize,
    /// Maximum distinct node state keys with at least one active configuration
    /// stream. ADS snapshots and nonces belong to streams, so the stream
    /// budgets bound them, not this one.
    /// A state key exists only while a stream holds it, so this only binds
    /// below `xds_max_total_streams` (or when that budget is unbounded); at the
    /// defaults the total-stream budget saturates first. `0` disables the cap
    /// (refused under production posture). Default: 2048.
    pub xds_max_active_nodes: usize,
    /// Maximum accepted `Node.id` length in UTF-8 bytes. Longer ids are refused
    /// with `INVALID_ARGUMENT` before the value is cloned, stored, or logged.
    /// `0` disables the ceiling (refused under production posture).
    /// Default: 253 (the DNS name ceiling).
    pub xds_max_node_id_bytes: usize,
    /// Deadline, in seconds, for an admitted ADS stream to send its first
    /// request and identify a node. A stream that misses it is closed with
    /// `DEADLINE_EXCEEDED` so a stalled peer cannot park a task, a channel, and
    /// an admission permit indefinitely. `0` disables the deadline (refused
    /// under production posture). Default: 30.
    pub xds_first_request_timeout_seconds: u64,
    /// Visibly unsafe override that permits `0` (unbounded) ADS admission
    /// budgets under `FERRUM_MESH_PRODUCTION_MODE=true`. Startup warns loudly
    /// whenever any scope is unbounded. Default: false.
    pub xds_allow_unbounded_stream_limits: bool,
    /// Mesh CA backend. `internal` uses Ferrum's own CA (root cert+key on
    /// disk); `spire` delegates to a SPIRE Agent over UDS; `none` (default)
    /// disables mesh identity features.
    pub mesh_ca_backend: String,
    /// Path to the SPIRE Agent's Workload API Unix domain socket. Only used
    /// when `mesh_ca_backend` is `spire`.
    pub mesh_spire_agent_socket: String,
    /// SVID lifetime hint (seconds) passed to the CA backend. The CA may
    /// clamp or ignore this value.
    pub mesh_cert_ttl_seconds: u64,
    /// Expose Ferrum's own in-process SPIFFE Workload API server on a Unix
    /// domain socket so local workloads can fetch X.509-SVIDs and JWT-SVIDs
    /// from it. Requires a CA backend that can mint for an attested workload
    /// identity. A bind or socket-contract failure is fatal to startup.
    pub mesh_workload_api_enabled: bool,
    /// Absolute path of the Unix socket the Workload API server binds. The
    /// parent directory must already exist and must not be world-writable
    /// without the sticky bit.
    pub mesh_workload_api_socket_path: String,
    /// Octal permission bits applied to the Workload API socket. World-writable
    /// values are refused.
    pub mesh_workload_api_socket_mode: String,
    /// Lifetime (seconds) of X.509-SVIDs the Workload API server mints for
    /// attested workloads. The CA clamps this to its own ceiling.
    pub mesh_workload_api_svid_ttl_seconds: u64,
    /// Lifetime (seconds) of JWT-SVIDs the Workload API server mints. Clamped
    /// down to the JWT-SVID ceiling; never raised.
    pub mesh_jwt_svid_ttl_seconds: u64,
    /// How long an **ephemeral** (dev/test) JWT signing key stays active before
    /// the background rotation task replaces it. `0` — the default — disables
    /// time-based JWT key rotation.
    ///
    /// Must be `0` whenever `FERRUM_MESH_JWT_SIGNING_KEY_PEM` is configured:
    /// operator-configured material rotates externally, by rolling a new
    /// primary with the outgoing key published for verification.
    pub mesh_jwt_key_lifetime_seconds: u64,
    /// Peer-credential attestation rules for the Workload API server, as
    /// `uid:<uid>=<spiffe-id>` entries. A workload
    /// that matches no rule is refused: the Workload API never assigns an
    /// identity it was not told to assign.
    pub mesh_workload_api_unix_identity_rules: Vec<String>,
    /// Simultaneously accepted Workload API connections across all peers
    /// (issue #3758). Enforced before the accepted socket reaches tonic, so a
    /// refused connection allocates no HTTP/2 or RPC state. Minimum
    /// [`crate::identity::workload_api::admission::MIN_MAX_CONNECTIONS`] (**2**),
    /// hard ceiling
    /// [`crate::identity::workload_api::admission::MAX_CONNECTIONS_CEILING`].
    /// Both `0` and `1` are refused: `0` is not an "unbounded" spelling, and `1`
    /// cannot satisfy the strictly-below per-UID quota rule, so a globally fair
    /// transport needs room for at least two connections.
    pub mesh_workload_api_max_connections: usize,
    /// Simultaneously accepted Workload API connections per kernel-attested
    /// peer UID. Keeps one compromised member of the socket group from
    /// consuming the whole global pool and denying identity issuance to every
    /// other workload on the node. Must be **strictly below**
    /// `mesh_workload_api_max_connections`: a quota equal to the global ceiling
    /// lets one UID hold every connection and is not a fair share.
    pub mesh_workload_api_max_connections_per_uid: usize,
    /// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` advertised on each Workload API
    /// connection, and the per-connection request-concurrency limit paired with
    /// load shedding (reject, never queue).
    pub mesh_workload_api_max_concurrent_streams: u32,
    /// Service-wide concurrently admitted Workload API RPCs. Bounds the product
    /// of the connection and stream ceilings; a call over the limit is shed with
    /// `RESOURCE_EXHAUSTED` before attestation, CA work, or any producer task.
    /// A **streaming** RPC holds its permit for the whole life of its response
    /// stream, so this bounds concurrently open Workload API streams rather than
    /// request rate.
    pub mesh_workload_api_max_concurrent_rpcs: usize,
    /// Concurrently admitted Workload API RPCs per kernel-attested peer UID.
    /// Keeps one socket-group member from occupying every RPC permit — which the
    /// per-connection quota alone does not prevent, since the bundle RPCs need
    /// only the mandatory metadata header — and so denying SVID renewal to every
    /// other workload on the node. Must be **strictly below**
    /// `mesh_workload_api_max_concurrent_rpcs`.
    pub mesh_workload_api_max_concurrent_rpcs_per_uid: usize,
    /// Seconds a newly admitted Workload API connection may go without sending
    /// its first byte. Bounds the connect-and-say-nothing flood a per-request
    /// timeout cannot see.
    pub mesh_workload_api_initial_connection_timeout_seconds: u64,
    /// Seconds a Workload API connection may go without a byte **read from the
    /// peer**. HTTP/2 keepalive is derived from this, so a live long-lived
    /// rotation stream is refreshed by PING ACKs while a peer that has stopped
    /// participating is closed.
    pub mesh_workload_api_idle_timeout_seconds: u64,
    /// Seconds the Workload API listener drains gracefully at shutdown before
    /// remaining connections are force-closed. Admission stops immediately;
    /// this bounds only the drain.
    pub mesh_workload_api_shutdown_grace_seconds: u64,
    /// Mesh runtime config source. `native` consumes Ferrum MeshSubscribe;
    /// `xds` consumes the Ferrum-private ADS profile; `file` loads a localized
    /// mesh config document from `FERRUM_MESH_FILE_CONFIG_PATH` (no control
    /// plane); `stock_xds` consumes standard v3 CDS/EDS/LDS/RDS from a stock
    /// Envoy / third-party Istio control plane for discovery only, with the
    /// enforcement posture supplied by `FERRUM_MESH_FILE_CONFIG_PATH`.
    pub mesh_config_protocol: String,
    /// Path to the localized mesh config document (YAML/JSON) consumed when
    /// `mesh_config_protocol` is `file` (the whole slice) or `stock_xds` (the
    /// mandatory policy half). The document carries only the `mesh` section of
    /// a gateway config; reloaded on SIGHUP (Unix).
    pub mesh_file_config_path: Option<String>,
    /// Additional SPIFFE trust domains accepted as equivalent to the peer
    /// cert's trust domain when validating HBONE baggage `source.principal`.
    /// Default empty: strict same-trust-domain match. Each entry must parse
    /// as a valid `TrustDomain` (lowercase host-form, no path).
    pub mesh_trust_domain_aliases: Vec<String>,
    /// Identity-asserting infrastructure SVIDs trusted to rewrite the authz
    /// principal via HBONE baggage `source.principal`. Each entry is either a
    /// bare Kubernetes service-account name (Istio convention,
    /// `ns/<ns>/sa/<sa>`) or a full SPIFFE id pinning a specific assertor
    /// identity. Default empty: mesh_authz uses its built-in defaults of
    /// `["ztunnel", "waypoint"]`. Operators with custom waypoint SA names
    /// (Gateway-managed waypoints often use `<gateway-name>` or
    /// `<gateway-name>-istio`) must set this to include their names.
    pub mesh_trusted_hbone_assertors: Vec<String>,
    /// Directories under which an Istio `Sidecar` ingress `defaultEndpoint:
    /// unix://…` socket may live (issue #3261). **No default: empty means the
    /// feature is OFF and every `unix://` endpoint is refused.** There is
    /// deliberately no built-in `/run` or `/var/run` allowance — a Sidecar is
    /// operator-authored config, and an unconstrained path would let it point
    /// the (often privileged) Ferrum process at any local socket, e.g.
    /// `/var/run/docker.sock`. A root must be absolute, normalized, and not
    /// bare `/`; the socket must be a STRICT descendant. Pure path syntax is
    /// checked at translation; the data-plane-only containment policy is
    /// enforced at materialization and again at dial (where symlink resolution
    /// must land inside a root too) — see `crate::util::unix_socket`.
    pub mesh_unix_socket_allowed_roots: Vec<String>,
    /// Owner uids admitted for a Sidecar ingress Unix-socket backend. Empty
    /// (the default) admits ONLY the Ferrum process's own effective uid, so a
    /// root-owned system socket that happens to sit inside an allowed root is
    /// still refused for a non-root Ferrum. Set this when the co-located
    /// application runs as a different uid than the sidecar.
    pub mesh_unix_socket_allowed_uids: Vec<u32>,
    /// Maximum concurrently-open PHYSICAL connections the sidecar-ingress Unix
    /// backend pool may hold per admitted target identity (issue #3731).
    ///
    /// The bound is INBOUND transport capacity toward the co-located
    /// application, not an Istio `DestinationRule` (which is outbound,
    /// client-side policy and deliberately does not govern this path). It is
    /// keyed by the pool's full structured identity — namespace, proxy id,
    /// effective upstream id, canonical socket path, the admitted
    /// `(dev, ino, owner_uid)`, and the wire protocol — so sibling ingress
    /// listeners and replaced socket objects can never share or steal a lane.
    ///
    /// Only a NEW physical connection is admitted against it: a pooled HTTP/1.1
    /// hit and every additional stream on a shared h2c carrier are free, so a
    /// target pinned at `1` still serves unbounded sequential requests and
    /// unbounded concurrent RPCs. `0` disables the bound.
    pub mesh_unix_ingress_max_connections: u32,
    /// Comma-separated W3C `baggage` key prefixes stripped from outbound
    /// requests at dispatch. Default empty: forward unchanged. Operators set
    /// this to keep mesh-internal identity claims (e.g. `source.`) from
    /// leaking to non-mesh upstream services.
    pub mesh_egress_strip_baggage_keys: Vec<String>,
    /// Istio-compatible mesh outbound traffic policy. Accepted values:
    /// `allow_any` (default — sidecar accepts traffic to any destination),
    /// `registry_only` (sidecar only accepts traffic to mesh-registered
    /// destinations; unknown destinations are rejected at the outbound
    /// capture listener via the auto-injected `mesh_outbound_registry`
    /// plugin).
    pub mesh_outbound_traffic_policy: String,
    /// HTTP status returned by the auto-injected mesh outbound registry plugin
    /// when `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY=registry_only` rejects an
    /// unknown destination. Must be 4xx/5xx. Default: 502.
    pub mesh_outbound_registry_reject_status: u16,
    /// Opt-in (issue #7635): when `true`, mesh preparation installs one
    /// process-global `prometheus_metrics` exporter (reserved id
    /// `__mesh_prometheus_metrics`) so the mesh RED/lifecycle families behind
    /// the bundled dashboards and alerts are recorded (an enabled
    /// operator-managed exporter keeps precedence). Default `false`: mesh
    /// mode does not inject the exporter. Sourced from
    /// `FERRUM_MESH_PROMETHEUS_METRICS_ENABLED`.
    pub mesh_prometheus_metrics_enabled: bool,
    /// When `true`, the slice builder applies Istio `Sidecar` egress scope
    /// narrowing: services / service-entries / destination-rules outside the
    /// applicable Sidecar's egress scope are filtered out before being sent
    /// to data planes. Default `false` for safe rollout — operators opt in
    /// after vetting their `Sidecar` resources. Parsing of `Sidecar` CRDs
    /// happens unconditionally; this flag only gates the slice-narrowing
    /// pass.
    pub mesh_sidecar_enforced: bool,
    /// When true, compute and expose the Sidecar egress scope but keep the
    /// unenforced slice so traffic remains admitted.
    pub mesh_sidecar_enforced_dry_run: bool,
    /// When `true`, and only when `FERRUM_MESH_SIDECAR_ENFORCED=true`, the
    /// slice builder also narrows `workloads` to SPIFFE identities referenced
    /// by admitted services. Default `true` (issue #7243); `false` is the
    /// explicit off switch.
    pub mesh_sidecar_identity_narrowing: bool,
    /// CP-side: ordering domain this control plane advertises for authoritative
    /// mesh config revisions (`FERRUM_MESH_CONFIG_AUTHORITY_ID`, issue #2473).
    ///
    /// Every CP replica reading the SAME config store must advertise the SAME
    /// value, because the sequence numbers they publish come from that store's
    /// shared `config_changes` change log. Bump it after a deliberate source
    /// reset (restore from backup, migration to a new store) so data planes see
    /// a new ordering domain rather than a silent sequence rewind. Empty
    /// disables revision publication entirely, on either ordering domain.
    ///
    /// `k8s` and any `k8s:...` value are RESERVED for the Kubernetes
    /// `resourceVersion` ordering domain and refused here (issue #3611). When
    /// the K8s CRD controller is enabled this setting is only the on/off
    /// switch: that CP advertises the Kubernetes domain instead, built from
    /// [`Self::mesh_config_k8s_authority_id`].
    pub mesh_config_authority_id: String,
    /// CP-side: qualifier for the Kubernetes mesh config ordering domain
    /// (`FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID`, issue #3611).
    ///
    /// Only meaningful when the K8s CRD controller is enabled. The effective
    /// authority is the reserved domain `k8s`, or `k8s:<this value>` when set.
    /// Every CP replica watching the SAME Kubernetes cluster must carry the same
    /// value, because their sequences come from that cluster's shared
    /// `resourceVersion` space. Set it to name a NEW domain after an etcd
    /// restore-from-backup (the one event that can rewind `resourceVersion`
    /// inside a cluster), or to distinguish two clusters whose control planes a
    /// single data plane lists in `FERRUM_DP_CP_GRPC_URLS`. Publication is
    /// disabled by an empty `FERRUM_MESH_CONFIG_AUTHORITY_ID`, not by this.
    pub mesh_config_k8s_authority_id: String,
    /// DP-side: seconds a foreign config authority must be observed
    /// continuously before the mesh data plane adopts it
    /// (`FERRUM_MESH_CONFIG_REVISION_ADOPT_SECS`, issue #2473).
    ///
    /// The no-permanent-lockout bound for control-plane state loss and
    /// deliberate source resets. `0` disables adoption, leaving
    /// `POST /mesh/config-revision/reset` as the only recovery. A sequence
    /// rewind INSIDE one authority is never auto-adopted.
    pub mesh_config_revision_adopt_secs: u64,
    /// Opt-in for stream-family (TCP/UDP) egress proxy materialization in
    /// `EgressGateway` topology. Default `false`. When enabled, the per-port
    /// stream egress listeners terminate SVID-mTLS (reusing the mesh-inbound
    /// `ServerConfig`) and run `mesh_authz` at accept — the same authn/z as
    /// HTTP egress — unless `mesh_egress_stream_allow_plaintext` is set.
    pub mesh_egress_stream_enabled: bool,
    /// Explicit opt-out that makes stream-family egress listeners plaintext +
    /// unauthenticated again (the legacy posture). Default `false`: with
    /// `mesh_egress_stream_enabled=true` the per-port stream listeners
    /// terminate SVID-mTLS and run `mesh_authz`. Set to `true` ONLY when
    /// operators genuinely need plaintext and have compensating network
    /// controls — any pod that can reach the gateway then reaches the external
    /// service through it with no SPIFFE authn/z. A loud warning is emitted at
    /// startup when enabled. Ignored unless `mesh_egress_stream_enabled=true`.
    pub mesh_egress_stream_allow_plaintext: bool,

    /// Opt-in live reload for PeerAuthentication-derived inbound mTLS mode
    /// and client CA verifier. Cert/key paths remain static operational
    /// inputs.
    pub mesh_peer_auth_live_reload_enabled: bool,
    /// Whether the auto-injected mesh `RequestAuthentication` (`jwks_auth`)
    /// plugin requires the JWT `exp` claim to be present. Defaults to `true`
    /// (secure): tokens that omit `exp` are rejected so they cannot live
    /// forever. Set `FERRUM_MESH_REQUEST_AUTH_REQUIRE_EXP=false` to accept
    /// `exp`-less tokens (some Istio issuers legitimately omit `exp`).
    /// Independent of expiry *validation*: a present-but-expired `exp` is
    /// always rejected regardless of this flag.
    pub mesh_request_auth_require_exp: bool,
    /// SPIFFE trust-bundle federation polling interval in seconds.
    /// `0` disables the federation poller entirely; cross-cluster trust
    /// bundles must then be provided via the slice's `TrustBundleSet.federated`
    /// from the control plane.
    pub mesh_federation_poll_interval_seconds: u64,
    /// Per-request HTTP timeout for SPIFFE federation bundle fetches, in seconds.
    pub mesh_federation_poll_timeout_seconds: u64,
    /// Maximum age for a last-good polled federation bundle after poll
    /// failures, in seconds. `0` keeps last-good bundles indefinitely in
    /// non-production only; production validation rejects that posture.
    pub mesh_federation_max_stale_seconds: u64,
    /// When `true`, a poll failure that leaves a remote-cluster trust domain
    /// with no cached bundle still allows the mesh to start / continue (the
    /// remote trust domain is effectively unverifiable until the next
    /// successful poll). When `false` (the default), missing bundles cause
    /// cross-cluster mTLS verifications to fail closed.
    pub mesh_federation_fail_open: bool,
    /// Cross-cluster endpoint discovery polling interval in seconds. Each
    /// `RemoteCluster.control_plane_url` is dialed on this cadence to fetch the
    /// remote cluster's service endpoints, which are aggregated into local
    /// upstream targets (tagged with remote locality) for local→remote
    /// failover. `0` disables remote-cluster endpoint discovery entirely
    /// (multi-cluster then remains east-west SNI passthrough + federated trust
    /// only). Discovery is additionally fail-closed on trust: a remote cluster
    /// is only dialed when a federated trust bundle for its trust domain exists.
    pub mesh_remote_discovery_poll_interval_seconds: u64,
    /// Per-poll timeout for the remote-cluster MeshSubscribe fetch, in seconds.
    pub mesh_remote_discovery_poll_timeout_seconds: u64,
    /// Maximum age for last-good remote-cluster endpoints after poll failures,
    /// in seconds. `0` keeps endpoints indefinitely in non-production only;
    /// production validation rejects that posture.
    pub mesh_remote_discovery_max_stale_seconds: u64,
    /// Per-RemoteCluster discovery credentials as a JSON object mapping a
    /// credential reference (matched against `RemoteCluster.discovery_credential_ref`)
    /// to the JWT secret the remote cluster's control plane accepts. Resolvable
    /// through the external-secret suffixes (`_VAULT/_AWS/_AZURE/_GCP/_FILE`).
    /// A token minted with one cluster's secret will not verify at another, so a
    /// per-remote credential cannot authenticate to the wrong cluster. Never
    /// logged. A `RemoteCluster` without a resolvable reference is not polled.
    pub mesh_remote_discovery_credentials: Option<String>,
    /// Stable, operator-visible identifier this cluster is known by to its
    /// multi-cluster peers — the value a peer puts in `RemoteCluster.name` when
    /// it declares this cluster. Deliberately independent of any endpoint URL,
    /// which is mutable and must never be what a credential is bound to.
    ///
    /// Control-plane side: `MeshConfigSync.MeshSubscribe` requests marked as
    /// cross-cluster remote discovery must present a JWT whose single `aud` is
    /// `ferrum-mesh-discovery:<this value>`. Unset means this control plane
    /// does not serve cross-cluster discovery and refuses every such
    /// subscription (fail closed); ordinary local mesh subscriptions are
    /// unaffected either way. Not a secret — it is an identifier, never a
    /// credential. Issue #2475.
    pub mesh_cluster_audience: Option<String>,
    /// Strict local-first locality load balancing. Default `false` (fail-open):
    /// when a mesh upstream's source locality is absent/unresolved the
    /// locality-aware LB returns local **and** remote endpoints together so
    /// traffic keeps flowing. When `true` (fail-closed-to-local): with an absent
    /// source locality the LB restricts selection to LOCAL-locality endpoints
    /// (targets not tagged with the synthetic `remote-<cluster>` locality) and
    /// will not widen to remote unless there are no local endpoints, in which
    /// case it falls back to the full healthy pool with a one-time warning
    /// rather than black-holing. Only affects mesh upstreams. Sourced from
    /// `FERRUM_MESH_LOCALITY_LB_STRICT`.
    pub mesh_locality_lb_strict: bool,
    /// Node-waypoint lazy identity GC interval (seconds). Lazily enrolled
    /// identities are evicted when no live cookie record and no open
    /// connection still references the pod. Set to `0` to disable.
    /// Defaults to `30`.
    pub mesh_node_waypoint_idle_gc_interval_secs: u64,
    /// Directory where the node-agent publishes the enrolled-pod registry (one
    /// file per pod, name=pod_uid, contents=cgroup path) for the mesh proxy's
    /// in-netns capture listeners to consume.
    pub mesh_node_waypoint_pod_registry_dir: String,
    /// Maximum concurrent connections the sidecar's kubelet application-probe
    /// listener (`FERRUM_MESH_APP_PROBE_PORT`, default `:15020`) admits.
    ///
    /// That listener is deliberately exempt from inbound mesh capture, so any
    /// peer that can reach the Pod IP reaches it without mTLS or `mesh_authz`
    /// (issue #4625). It is the sidecar's own status port, not a data-plane
    /// proxy listener, so it is sized separately from `FERRUM_MAX_CONNECTIONS`
    /// — kubelet probe concurrency is a handful of sockets, and a data-plane
    /// ceiling of 100000 would bound nothing here. Enforced in the accept loop
    /// before a task or any HTTP state is allocated. Default: 128. `0` =
    /// unlimited.
    pub mesh_app_probe_max_connections: usize,
    /// Maximum concurrent application-probe listener connections per source IP.
    ///
    /// Keyed on the socket peer — the connection is unauthenticated and
    /// pre-HTTP at the admission point, so there is no forwarded identity to
    /// trust. Kubelet dials from the node, so a flood from any other source
    /// cannot consume the share kubelet's own probes need. Default: 32. `0` =
    /// unlimited.
    pub mesh_app_probe_max_connections_per_ip: usize,
    /// Maximum concurrently executing loopback application probes.
    ///
    /// A second, independent budget acquired immediately before the probe runs,
    /// so keep-alive and pipelined request patterns cannot exceed
    /// application-facing loopback concurrency while connection capacity
    /// remains. Over-budget probe requests get a bounded `503` with
    /// `Connection: close` rather than queueing. Default: 16. `0` = unlimited.
    pub mesh_app_probe_max_active_probes: usize,
    /// This NodeWaypoint proxy's own Kubernetes pod UID (downward API
    /// `metadata.uid`), published on the reply-source channel so the node-agent
    /// can resolve the relay's cgroup-v2 subtree and write the non-forgeable
    /// sender proof the tc UDP guard requires (issues #3956, #3957).
    ///
    /// Unset means UDP/DTLS Service-path steering and direct-node UDP relay
    /// authorization fail closed: nothing is steered and nothing is authorized.
    /// It is a pod identity, not a credential, and is never logged as a value.
    pub mesh_node_waypoint_relay_pod_uid: Option<String>,
    /// Seconds to wait after a backend client SVID rotation before force-draining
    /// old-generation backend pool entries. 0 leaves existing connections to
    /// expire naturally.
    pub mesh_svid_rotation_drain_seconds: u64,
    /// Ring capacity of the in-memory `mesh_authz` deny recorder consumed by
    /// `GET /mesh/policy-denies/recent`. Each entry is ~200–400 bytes. The
    /// recorder is exception-path only (touched only on a deny) and bounded
    /// FIFO: oldest evicted first. `0` disables the recorder entirely (the
    /// admin endpoint still returns an empty grouped array with
    /// `total_denies: 0`). Default `10000`.
    pub mesh_policy_deny_log_capacity: usize,

    // Node agent
    /// Node-agent capture topology between the per-node capture manager and
    /// proxy. `local_pod` redirects to a co-located pod proxy;
    /// `node_waypoint` reserves the Phase 2 node-waypoint contract surface.
    pub node_agent_proxy_mode: NodeAgentProxyMode,
    /// Opt in to the node-agent read-only admin listener. Default false so
    /// node-agent upgrades do not expose the admin surface on the global bind
    /// address by accident. Endpoint authentication and observability-detail
    /// tiers still apply when enabled.
    pub node_agent_admin_enabled: bool,
    /// HBONE redirect/listener port included in the node-agent capture
    /// contract and BPF config map. Default: 15008.
    pub node_agent_hbone_redirect_port: u16,
    /// Opt in to the node-agent CNI plugin lifecycle hook. When `true`, the
    /// node-agent listens on `FERRUM_NODE_AGENT_CNI_SOCKET_PATH` for ADD /
    /// DEL / CHECK / GC calls forwarded by the `ferrum-cni` binary that the
    /// Helm install drops into `/opt/cni/bin/`. Default `false` so existing
    /// operators with a working install do not change behavior on upgrade;
    /// the kube-rs pod watcher remains the source of truth for enrollment
    /// regardless of this flag — CNI is an optimization, not a hard
    /// dependency.
    pub node_agent_cni_enabled: bool,
    /// Absolute path the node-agent listens on for the CNI plugin RPC. Default
    /// `/var/run/ferrum/node-agent-cni.sock` — a sibling of the existing
    /// `DEFAULT_NODE_AGENT_SOCKET_PATH` so the two surfaces don't collide.
    /// Only consulted when `node_agent_cni_enabled` is `true`.
    pub node_agent_cni_socket_path: String,

    // Kubernetes CRD controller (Layer 8)
    /// Enable the Kubernetes CRD controller in CP mode. When true, the CP
    /// watches Istio and Gateway API CRDs and reconciles them into Ferrum
    /// config via `translate_k8s_objects()`. Default: `true` when running
    /// inside a Kubernetes pod (`KUBERNETES_SERVICE_HOST` set), `false`
    /// otherwise; an explicit value always wins.
    pub k8s_controller_enabled: bool,
    /// Enable core Kubernetes Pod/Service/EndpointSlice discovery. Same
    /// in-cluster default as `k8s_controller_enabled`; when true, the CP also
    /// watches core resources and derives mesh services/workloads from ready
    /// pods.
    pub k8s_pod_discovery_enabled: bool,
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`. Let a Gateway API
    /// backendRef to a selector-less Service in the route's own namespace
    /// reach EndpointSlice IPs that no observed Pod, Service ClusterIP, Node
    /// address, or Node Pod CIDR claims (an external database or VM). Never
    /// admits another namespace's observed Pods, FQDN endpoints,
    /// loopback/link-local/unspecified/multicast/cloud-metadata addresses, or
    /// a Service it cannot check because pod discovery is off. Default: false.
    ///
    /// Active only while the controller watches Nodes: it also needs
    /// `FERRUM_K8S_CONTROLLER_ENABLED`, `FERRUM_K8S_POD_DISCOVERY_ENABLED`, and
    /// `FERRUM_K8S_NODE_LOCALITY_ENABLED` (with `nodes` list/watch RBAC), and a
    /// reconcile that has observed at least one Node. Without the Node watch
    /// a Node address or an unwatched Pod's IP looks external, so the CP logs a
    /// startup warning ([`Self::k8s_selectorless_external_endpoints_inactive_reason`])
    /// or a reconcile warning and keeps refusing unattributed IPs.
    pub k8s_allow_selectorless_external_endpoints: bool,
    /// Namespace where the Ferrum K8s controller and ambient NodeWaypoint
    /// DaemonSet are installed. Defaults to `FERRUM_NAMESPACE`; Helm sets it
    /// to `.Release.Namespace` so managed workload namespace overrides do not
    /// break trusted NodeWaypoint discovery.
    pub k8s_controller_namespace: String,
    /// Enable cluster-scoped Node watching to enrich auto-discovered pod
    /// workloads with topology.kubernetes.io/{region,zone}. Requires
    /// `FERRUM_K8S_POD_DISCOVERY_ENABLED=true` and Node RBAC. The Node watch
    /// is also what `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS` needs to
    /// take effect. Default: false.
    pub k8s_node_locality_enabled: bool,
    /// Comma-separated namespaces to watch for CRDs. Empty = all namespaces
    /// (requires ClusterRole). Default: "" (all).
    pub k8s_watch_namespaces: Vec<String>,
    /// Override kubeconfig path for out-of-cluster development. Empty = use
    /// in-cluster config or infer from `~/.kube/config`.
    pub k8s_kubeconfig_path: Option<String>,
    /// Debounce window in milliseconds for CRD event coalescing. Events
    /// arriving within this window are batched into a single reconciliation.
    /// Default: 500.
    pub k8s_reconcile_debounce_ms: u64,
    /// Periodic re-reconcile interval in seconds. Re-translates whatever the
    /// reflector stores currently hold; it does NOT re-list Kubernetes, so it
    /// cannot recover objects a stalled watch never delivered — see
    /// `k8s_watch_idle_relist_secs` for that. Default: 300 (5 minutes).
    pub k8s_full_sync_interval_secs: u64,
    /// Rebuild a watch scope's reflector from an authoritative Kubernetes list
    /// once it has delivered no event for this many seconds. Bounds how long a
    /// watch that stalls without failing (kube-rs surfaces an error only when
    /// the watch *fails*) can hide objects from every reconcile. `0` disables
    /// it. Clamped to `0..=86_400`, since the window is doubled and added to an
    /// `Instant` at runtime. Default: 300.
    pub k8s_watch_idle_relist_secs: u64,
    /// Enable watching Istio CRDs (security.istio.io, networking.istio.io,
    /// telemetry.istio.io). Default: true.
    pub k8s_watch_istio_crds: bool,
    /// Enable watching the root-namespace `istio` ConfigMap for
    /// `meshConfig.extensionProviders` / `defaultProviders.tracing` lookup.
    /// Requires `configmaps` `get/list/watch` RBAC in the istio root
    /// namespace. When `false`, Telemetry name-only provider references
    /// resolve as unknown and inline-provider Telemetry continues to work.
    /// Default: true (only effective when `FERRUM_K8S_WATCH_ISTIO_CRDS=true`).
    pub k8s_watch_mesh_config: bool,
    /// Enable watching Gateway API CRDs (gateway.networking.k8s.io).
    /// Default: true.
    pub k8s_watch_gateway_api_crds: bool,
    /// SPIFFE trust domain for K8s-sourced mesh policies. Used by
    /// `translate_k8s_objects()` when building SPIFFE IDs from K8s
    /// ServiceAccount references. Default: "cluster.local".
    pub k8s_trust_domain: String,
    /// Kubernetes cluster DNS domain for FQDN host matching in the K8s
    /// translator. Hosts like `<svc>.<ns>.svc.<cluster_domain>` are accepted.
    /// Default: "cluster.local".
    pub k8s_cluster_domain: String,
    /// Istio root namespace used by the K8s translator when resolving
    /// mesh-wide Istio resources such as root-namespace Sidecar defaults.
    /// Default: "istio-system".
    pub k8s_istio_root_namespace: String,
    /// Namespace of the routable Ferrum Gateway API data-plane Service used
    /// to gate Gateway `Programmed=True` on serving endpoint readiness.
    /// Unset preserves legacy controller-only readiness behavior.
    pub gateway_api_data_plane_service_namespace: Option<String>,
    /// Name of the routable Ferrum Gateway API data-plane Service used to
    /// gate Gateway `Programmed=True` on serving endpoint readiness.
    /// Unset preserves legacy controller-only readiness behavior.
    pub gateway_api_data_plane_service_name: Option<String>,
    /// Address published into `Gateway.status.addresses[]` for Gateway API
    /// request-path conformance clients. Unset leaves status addresses
    /// untouched.
    pub gateway_api_status_address: Option<String>,

    // DP gRPC TLS (client-side)
    /// Path to PEM CA certificate for verifying the CP server certificate.
    /// When set, the DP verifies the CP server's identity.
    pub dp_grpc_tls_ca_cert_path: Option<String>,
    /// Path to PEM client certificate for DP-to-CP mTLS authentication.
    pub dp_grpc_tls_client_cert_path: Option<String>,
    /// Path to PEM client private key for DP-to-CP mTLS authentication.
    pub dp_grpc_tls_client_key_path: Option<String>,
    /// Skip TLS certificate verification for the DP gRPC client (testing only).
    pub dp_grpc_tls_no_verify: bool,

    // Request/Response limits
    pub max_header_size_bytes: usize,
    pub max_single_header_size_bytes: usize,
    /// Maximum number of request headers allowed. 0 = unlimited.
    pub max_header_count: usize,
    /// Gateway hops (`X-Ferrum-Hops`) an HTTP-family request may already have
    /// crossed before this gateway refuses it with `508 Loop Detected`
    /// (issue #6109). `0` disables the limit; the `u8` type bounds it to 255.
    pub max_proxy_hops: u8,
    pub max_request_body_size_bytes: usize,
    pub max_response_body_size_bytes: usize,
    /// Fail-closed per-response ceiling applied when the effective response-body
    /// limit resolves to `0` ("unlimited") *and* the response is being retained
    /// in memory for a plugin rather than streamed. `0 = unlimited` remains a
    /// valid streaming policy; it is not a valid buffering policy, because one
    /// client-chosen response could then grow without bound
    /// (GHSA-pwcm-6rh8-f2gh). Runtime clamps this fallback to one 64 KiB
    /// reservation block at minimum and `usize::MAX / 2` at maximum. Default:
    /// 10485760 (10 MiB).
    pub response_buffer_fallback_max_bytes: usize,
    /// Aggregate ceiling (bytes) on everything concurrent buffered responses
    /// retain at once. A finite per-response ceiling still multiplies by
    /// concurrency, so this is the bound that actually caps gateway memory under
    /// a flood of buffered responses. The charge travels with the retained bytes
    /// and is returned only when they are dropped, so this bounds *resident*
    /// memory rather than collection time. A response that cannot reserve
    /// capacity is refused with `503` / gRPC `RESOURCE_EXHAUSTED` instead of
    /// being collected.
    ///
    /// Clamped up to at least the FALLBACK per-response ceiling
    /// ([`Self::response_buffer_fallback_max_bytes`]) and nothing else: one
    /// fallback-sized response is always admissible, but an arbitrarily larger
    /// configured or route-effective per-response ceiling is NOT — widening the
    /// aggregate cap to fit one huge response would hand the memory bound back
    /// to whoever picks the response. Default: 268435456 (256 MiB).
    pub response_buffer_max_total_bytes: usize,
    /// Fail-closed per-request ceiling applied when the effective request-body
    /// limit resolves to `0` ("unlimited") *and* the body is being RETAINED in
    /// memory for a plugin, a protocol translation, or retry replay rather than
    /// streamed. `0 = unlimited` remains a valid streaming policy; it is not a
    /// valid buffering policy, because one client-chosen upload could then grow
    /// without bound on a path `waf` request-body inspection reaches BEFORE
    /// authentication (issue #4153). Runtime clamps this fallback to one 64 KiB
    /// reservation block at minimum and `usize::MAX / 2` at maximum. Default:
    /// 10485760 (10 MiB).
    pub request_buffer_fallback_max_bytes: usize,
    /// Aggregate ceiling (bytes) on everything concurrent buffered REQUEST
    /// bodies are admitted to retain at once. A finite per-request ceiling
    /// still multiplies by concurrency, so this is the bound that actually caps
    /// gateway memory under a flood of buffered uploads. The claim is taken
    /// before the collect starts, sized to the per-request retained ceiling,
    /// and released by drop on every exit path. A request that cannot reserve
    /// capacity is refused with `503` / gRPC `RESOURCE_EXHAUSTED` instead of
    /// being collected.
    ///
    /// Clamped up to at least the FALLBACK per-request ceiling
    /// ([`Self::request_buffer_fallback_max_bytes`]) and nothing else, for the
    /// same reason as the response budget: one fallback-sized upload is always
    /// admissible, but an arbitrarily larger configured per-request ceiling is
    /// NOT. Default: 268435456 (256 MiB).
    pub request_buffer_max_total_bytes: usize,
    /// Aggregate ceiling (bytes) on the working set retained while governed
    /// compressed requests are decoded for final request-body policy
    /// inspection. This is deliberately separate from the response-buffer
    /// budget and is floored at the worst-case peak for one stacked request
    /// decode. A request that cannot reserve capacity fails closed before its
    /// encoded body can bypass inspection. Default: 268435456 (256 MiB).
    pub request_decode_max_total_bytes: usize,
    /// Cutoff (bytes) below which response bodies with a known Content-Length
    /// are eagerly buffered into a single allocation instead of streamed
    /// frame-by-frame. For small JSON API responses the single `bytes().await`
    /// allocation is cheaper than spinning up the async coalescing adapter.
    /// SSE (`text/event-stream`) responses always stream regardless of size.
    /// 0 = disabled (always stream). Default: 65536 (64 KiB).
    pub response_buffer_cutoff_bytes: usize,
    /// Target chunk size (bytes) for HTTP/2 response body coalescing.
    /// The `Coalescing<S>` adapter accumulates small HTTP/2 DATA frames into
    /// chunks of at least this size before forwarding to the client, reducing
    /// per-frame overhead on gRPC and HTTP/2 direct pool paths.
    /// Default: 131072 (128 KiB). Minimum: 16384 (16 KiB). Maximum: 1048576 (1 MiB).
    pub h2_coalesce_target_bytes: usize,
    /// Bounded aggregation window (milliseconds) for response body coalescing
    /// on the reqwest-backed streaming path. That path serves H1, H2 and H3
    /// frontends alike; only the direct HTTP/2 pool and the H3 client, which
    /// carry their own flush handling, are outside it.
    ///
    /// The `Coalescing` adapter aggregates backend body frames toward
    /// `COALESCE_TARGET`, but with no window configured it flushes whatever it
    /// holds the moment the backend stream returns `Pending`. On a TLS backend
    /// leg the source goes `Pending` after every record, so the target is
    /// unreachable. On an HTTP/1.1 frontend, where a streaming response is
    /// chunked, every emitted chunk is then charged its own chunked-framing TLS
    /// record (issue #5588).
    ///
    /// A non-zero value lets the adapter wait up to this long for the next
    /// frame before flushing, trading tail latency for larger writes. HTTP/3
    /// already runs this shape with its own flush interval.
    ///
    /// Clamped at use to half the proxy's `backend_read_timeout_ms`, the same
    /// bound HTTP/3 applies, because a window makes the coalescer report
    /// `Pending` while holding a sub-target frame and the idle read deadline
    /// wrapped around it must not read that as a stalled backend.
    ///
    /// 0 = disabled (flush on the first `Pending`) and is the default, so this
    /// is inert until an operator or a benchmark arm opts in.
    /// Maximum: 1000 (1 second).
    pub response_coalesce_flush_ms: u64,
    /// Maximum URL length in bytes (path + query string). 0 = unlimited.
    pub max_url_length_bytes: usize,
    /// Maximum number of query parameters allowed. 0 = unlimited.
    pub max_query_params: usize,
    /// Maximum total received gRPC payload size in bytes. For unary RPCs this is
    /// effectively a per-message limit (plus 5 bytes of gRPC framing). For streaming
    /// RPCs this caps the cumulative body size across all messages. 0 = unlimited.
    pub max_grpc_recv_size_bytes: usize,
    /// Maximum WebSocket frame size in bytes. Applied to both client and backend connections.
    pub max_websocket_frame_size_bytes: usize,
    /// WebSocket write buffer size in bytes. Controls how much data is buffered
    /// before flushing to the underlying transport. Larger values reduce syscalls
    /// for large WS frames but increase per-connection memory. The default (128 KB)
    /// is optimal for 10KB-100KB payloads. Increase to 4 MB+ for workloads with
    /// large WS frames (1 MB+). Only applies when frame-level plugins are active;
    /// tunnel mode uses raw copy_bidirectional which bypasses tungstenite entirely.
    pub websocket_write_buffer_size: usize,
    /// When true AND no frame-level plugins are configured on a proxy, bypass
    /// WebSocket frame parsing entirely and use raw TCP bidirectional copy after
    /// the upgrade handshake. This avoids per-frame header parsing, masking
    /// validation, and opcode dispatch — critical for large frames (9 MB+).
    ///
    /// Trade-offs when enabled:
    /// - `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES` is NOT enforced (data streams
    ///   through a fixed-size copy buffer, so no large allocation risk)
    /// - Server-push protocols that send frames piggybacked with the HTTP 101
    ///   response may lose the first frame (rare in practice)
    ///
    /// Default: false (safe, frame-parsed path for all connections)
    pub websocket_tunnel_mode: bool,
    /// Global default WebSocket relay idle timeout in seconds. When non-zero, an
    /// upgraded session is closed if neither side produces data (frames, including
    /// Ping/Pong, or transport bytes) for this duration. Activity from EITHER
    /// direction refreshes the shared watermark, so heartbeating clients stay
    /// open. The per-proxy `websocket_idle_timeout_seconds` overrides this.
    /// `0` disables only the idle bound; the absolute WebSocket lifetime still
    /// applies. Default: 300 (5 minutes).
    ///
    /// HTTP/3 caveat: on QUIC frontends the transport-level connection idle
    /// timeout (`FERRUM_HTTP3_IDLE_TIMEOUT`, default 30s) can close an
    /// otherwise-idle H3 connection before a longer WebSocket idle timer fires.
    /// Multiplexed H3 connections with other active streams may stay open. Raise
    /// `FERRUM_HTTP3_IDLE_TIMEOUT` when isolated H3 WebSockets need a longer
    /// idle window.
    pub websocket_idle_timeout_seconds: u64,
    /// Absolute lifetime for every accepted WebSocket session, independent of
    /// traffic and idle activity. Must be 1..=86400 seconds. Default: 3600.
    pub websocket_max_lifetime_seconds: u64,
    /// Finite fallback maximum authorization lifetime for an AUTHENTICATED
    /// non-WebSocket stream — generic HTTP/SSE bodies, native gRPC, gRPC-Web,
    /// and TCP/TLS or UDP/DTLS stream sessions — anchored when the request or
    /// connection was admitted and never refreshed by traffic.
    ///
    /// The effective bound is the EARLIEST of this value and the accepted
    /// credential's own authoritative expiry, so a credential with a short TTL
    /// always wins. A credential accepted WITHOUT an authoritative expiry
    /// (`key_auth`, `basic_auth`, `hmac_auth`, LDAP) is bounded by this value
    /// alone — there is no indefinite authenticated-stream bypass and no
    /// "unbounded" setting. An `mtls_auth` leaf whose validity interval is
    /// missing, inverted, or otherwise unusable is rejected outright rather
    /// than admitted without an authoritative expiry.
    ///
    /// Unauthenticated streams are not bounded by this value; they carry no
    /// authorization lifetime to enforce.
    ///
    /// Must be 1..=86400 seconds, validated in every mode. Default: 3600.
    pub authenticated_stream_max_lifetime_seconds: u64,
    /// Maximum physical WebSocket frames a single fragmented message may consume
    /// before the connection is closed with RFC 6455 code `1008`. Counts the
    /// initial non-final Text/Binary frame plus every continuation frame that
    /// does not finish the message, regardless of payload length. `0` disables
    /// the bound. Default: 1024.
    pub websocket_max_incomplete_message_frames: usize,
    /// Maximum wall-clock seconds a WebSocket message may stay incomplete,
    /// measured from its first fragment and checked on every subsequent
    /// non-Close frame while the message is still incomplete — including the
    /// completing continuation and interleaved Ping/Pong. Independent of the
    /// frame-count bound. `0` disables the bound. Default: 60.
    pub websocket_max_incomplete_message_seconds: u64,
    /// Maximum size, in bytes, a single WebSocket message may inflate to on a
    /// `websocket_permessage_deflate: terminate` session. Exceeding it closes
    /// the session with RFC 6455 code `1009`. Default: 1 MiB, because DEFLATE
    /// expands up to about 1032:1, so a small compressed message can force
    /// large inflate, inspection, and re-compression work. `0` is an explicit
    /// opt-in to the parser's reassembled-message ceiling (4x
    /// `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES`, or a lower
    /// `ws_message_size_limiting` limit); a positive value can only lower that
    /// ceiling, never raise it.
    pub websocket_permessage_deflate_max_message_bytes: usize,
    /// Maximum number of credential entries per type per consumer (for zero-downtime rotation).
    pub max_credentials_per_type: usize,
    /// HTTP header-read / pre-request admission timeout in seconds.
    ///
    /// HTTP/1.1 uses hyper's `header_read_timeout` (re-armed per request head).
    /// On data-plane auto-protocol listeners the same value also bounds the
    /// HTTP/1.1-vs-HTTP/2 version sniff and an HTTP/2 connection that never
    /// delivers a request to the service (issue #4152). Idle HTTP/2 keep-alive
    /// after that first request is not closed. `0` disables the bound.
    /// Default: 10 seconds.
    pub http_header_read_timeout_seconds: u64,
    /// Downstream write-stall bound for proxy client connections, in seconds
    /// (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`).
    ///
    /// The connection is closed when the gateway has bytes to write and the
    /// client transport accepts none of them for this long (nginx
    /// `send_timeout` semantics). A stall in one HTTP/2 or HTTP/3 stream's flow
    /// control resets that stream only. Any write the transport accepts re-arms
    /// it. `0` disables it. Default: 60.
    pub http_client_write_timeout_seconds: u64,
    /// Frontend TLS handshake timeout in seconds. Applies before HTTP header
    /// parsing, so slow TLS handshakes cannot hold connection slots forever.
    /// 0 = disabled (no timeout). Default: 10 seconds.
    pub frontend_tls_handshake_timeout_seconds: u64,

    // DNS
    pub dns_overrides: HashMap<String, String>,
    /// Comma-separated nameserver addresses (ip[:port], IPv4 or IPv6).
    /// Default: parsed from /etc/resolv.conf
    pub dns_resolver_address: Option<String>,
    /// Path to hosts file. Default: /etc/hosts (system default)
    pub dns_resolver_hosts_file: Option<String>,
    /// Order of record types to query (comma-separated, case-insensitive).
    /// Valid values: CACHE, SRV, A, AAAA, CNAME. Default: "CACHE,SRV,A,CNAME"
    pub dns_order: Option<String>,
    /// Global TTL override (seconds) for positive DNS records. When set, ALL
    /// records use this TTL regardless of their native DNS TTL. Default: None
    /// (disabled — the cache respects each record's native TTL).
    pub dns_ttl_override: Option<u64>,
    /// Minimum TTL floor (seconds) for cached DNS records. Prevents 0-TTL or
    /// very short TTLs from causing excessive DNS queries. Default: 5
    pub dns_min_ttl: u64,
    /// Stale data usage time (seconds) during refresh. Default: 3600
    pub dns_stale_ttl: u64,
    /// TTL (seconds) for errors/empty responses. Default: 5
    pub dns_error_ttl: u64,
    /// Maximum number of entries in the DNS cache. Default: 10000
    pub dns_cache_max_size: usize,
    /// Maximum number of concurrent DNS warmup resolutions. Default: 500.
    pub dns_warmup_concurrency: usize,
    /// Threshold in milliseconds above which DNS resolutions are logged as slow. Default: disabled
    pub dns_slow_threshold_ms: Option<u64>,
    /// Percentage of TTL elapsed before background refresh triggers (1-99). Default: 90
    pub dns_refresh_threshold_percent: u8,
    /// Interval (seconds) for the background task that retries failed DNS lookups.
    /// Default: 10. Set to 0 to disable.
    pub dns_failed_retry_interval: u64,
    /// Retry DNS queries over TCP when UDP responses are truncated or fail. Default: true.
    pub dns_try_tcp_on_error: bool,
    /// Number of nameservers to query concurrently per lookup. Default: 3.
    pub dns_num_concurrent_reqs: usize,
    /// Maximum in-flight queries per multiplexed connection. Default: 512.
    pub dns_max_active_requests: usize,
    /// Maximum number of concurrent stale-while-revalidate background refresh
    /// tasks system-wide. Prevents unbounded task spawning under DNS storms.
    /// Default: 64.
    pub dns_max_concurrent_refreshes: usize,

    /// Path to a PEM file containing trusted CA certificates for outbound TLS verification.
    /// Used by backend proxy connections, service discovery, and plugin HTTP calls.
    pub tls_ca_bundle_path: Option<String>,
    /// Path to a PEM file containing the client certificate for backend TLS verification
    pub backend_tls_client_cert_path: Option<String>,
    /// Path to a PEM file containing the client key for backend TLS verification
    pub backend_tls_client_key_path: Option<String>,
    /// Leaf-first PEM X.509-SVID certificate chain for gateway-to-mesh identity.
    pub gateway_svid_cert_path: Option<String>,
    /// PKCS#8 private key for `gateway_svid_cert_path`.
    pub gateway_svid_key_path: Option<String>,
    /// PEM trust bundle for gateway-to-mesh SPIFFE peer verification.
    pub gateway_svid_trust_bundle_path: Option<String>,
    /// Explicit SPIFFE ID fallback when the SVID certificate lacks a URI SAN.
    pub gateway_spiffe_id: Option<String>,
    /// Path to a PEM file containing trusted CA certificates for client certificate verification
    pub frontend_tls_client_ca_bundle_path: Option<String>,
    /// DER OCSP response bytes, or a source URI resolving to DER bytes, to
    /// staple on admin API TLS handshakes.
    pub admin_tls_ocsp_response_source: Option<String>,

    /// Admin API TLS client CA bundle for mTLS verification
    pub admin_tls_client_ca_bundle_path: Option<String>,
    /// Disable outbound TLS certificate verification for all outbound connections
    /// (backend proxy, service discovery, plugin HTTP calls). For testing only.
    pub tls_no_verify: bool,
    /// Admin API read-only mode (default: false, always true in DP mode)
    pub admin_read_only: bool,
    /// Enable database-backed Admin API mutation audit events. Default: false.
    /// Does not gate `GET /backup` security-record admission (always on).
    pub admin_audit_enabled: bool,
    /// Optional age-based audit retention in days (`FERRUM_AUDIT_RETENTION_DAYS`).
    /// Unset disables age prune. When set, must be in `1..=36_500`. Distinct from
    /// audit delivery-loss hardening (#2421): this only bounds retained rows.
    pub audit_retention_days: Option<u64>,
    /// Per-namespace audit row cap (`FERRUM_AUDIT_RETENTION_MAX_ROWS`).
    /// Defaults to 100,000. Set to `0` to disable the row cap (retain audit rows
    /// indefinitely by count). Non-zero values must be in `1..=10_000_000`.
    /// Newest events win under deterministic `(ts, id)` ordering.
    pub audit_retention_max_rows: Option<u64>,
    /// Durable audit delivery pipeline settings (issue #2421): spool root,
    /// unavailability policy, and the bounded queue / spool / retry budgets.
    /// Installed process-wide by `crate::admin::audit::initialize` before mode
    /// dispatch, so a `fail_closed` deployment refuses to start with an
    /// unusable spool rather than discovering it on the first mutation.
    pub admin_audit_pipeline: crate::admin::audit::AuditPipelineConfig,
    /// Require admin JWTs to carry an `ns` claim authorizing the
    /// `X-Ferrum-Namespace` value on namespace-scoped admin routes.
    /// Mirrors `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM` on the gRPC plane.
    /// Default: false (namespace header is a routing selector only).
    pub admin_require_namespace_claim: bool,
    /// Whether an active dynamic Gateway API listener bind failure degrades
    /// `/health` readiness in addition to reporting `status: "degraded"`
    /// (issue #3810).
    ///
    /// Default `false`: a Gateway listener port is control-plane input and its
    /// failure is recoverable on the 30s retry, so one unbindable port must not
    /// withdraw a replica whose other listeners are serving. Operators who
    /// would rather drain such a replica set this to `true`; either way
    /// liveness (`/live`) stays healthy and no healthy listener is closed.
    pub gateway_listener_failure_fails_readiness: bool,
    /// Which gateway-authored responses carry an opaque
    /// `X-Ferrum-Diagnostic-Ref` (`FERRUM_DIAGNOSTIC_REFS`, issues #5767 and
    /// #5846): `off`, `errors`, or `all`. Default: `off` (no store is
    /// allocated).
    pub diagnostic_refs: crate::diagnostic_ref::DiagnosticRefMode,
    /// Lifetime of a diagnostic reference in the in-memory store. Default: 900.
    pub diagnostic_ref_ttl_seconds: u64,
    /// Retained-reference ceiling; the oldest is evicted on overflow.
    /// Default: 10000.
    pub diagnostic_ref_max_entries: usize,
    /// Admin `GET /diagnostics/v1/refs/{ref}` lookups admitted per second.
    /// Default: 10.
    pub diagnostic_ref_lookup_rate_per_second: u32,
    /// Embed this process's random replica id in every diagnostic reference
    /// (`fd2_<replica>_<32 hex>`) so a lookup on another replica can name the
    /// owner (`FERRUM_DIAGNOSTIC_REF_REPLICA_TAG`, issue #5846). Default:
    /// `false` (untagged `fd1_` references that embed nothing).
    pub diagnostic_ref_replica_tag: bool,
    /// Disable admin TLS certificate verification (for testing only)
    pub admin_tls_no_verify: bool,

    // HTTP/3 / QUIC
    /// Enable HTTP/3 listener (default: false)
    pub enable_http3: bool,
    /// Port advertised in the process-global `Alt-Svc: h3=":<port>"` header
    /// (`FERRUM_HTTP3_ADVERTISED_PORT`). `0` (default) advertises
    /// [`Self::proxy_https_port`], the QUIC bind port. Set it when clients
    /// reach the UDP listener through a different public port (a Kubernetes
    /// Service or load balancer mapping 443 to 8443), or HTTP/3 discovery
    /// steers them to a port they cannot reach (issue #7611). It changes only
    /// the advertisement: the listener still binds `proxy_https_port`, and
    /// nothing is advertised until that listener has started.
    pub http3_advertised_port: u16,
    /// HTTP/3 idle timeout in seconds (default: 30)
    pub http3_idle_timeout: u64,
    /// HTTP/3 max concurrent streams (default: 1000)
    pub http3_max_streams: u32,
    /// HTTP/3 **frontend** per-stream receive window in bytes (default:
    /// 256 KiB, [`crate::http3::config::H3_FRONTEND_STREAM_RECEIVE_WINDOW`]).
    /// Controls how much data an untrusted client can send on a single QUIC
    /// stream before the receiver must send a flow-control credit update.
    /// Backend pools use `http3_backend_stream_receive_window` instead.
    pub http3_stream_receive_window: u64,
    /// HTTP/3 **frontend** connection-level receive window in bytes (default:
    /// 2 MiB, [`crate::http3::config::H3_FRONTEND_RECEIVE_WINDOW`]).
    /// Aggregate budget shared across all concurrent streams on one QUIC connection.
    pub http3_receive_window: u64,
    /// HTTP/3 **frontend** per-connection send window in bytes (default:
    /// 2 MiB, [`crate::http3::config::H3_FRONTEND_SEND_WINDOW`]).
    /// Controls how much data can be in flight (sent but unacknowledged)
    /// across all streams on a single QUIC connection.
    pub http3_send_window: u64,
    /// HTTP/3 **backend** per-stream receive window in bytes (default: 8 MiB,
    /// [`crate::http3::config::H3_STREAM_RECEIVE_WINDOW_DEFAULT`]).
    ///
    /// Separate from the frontend window because the two sit on different
    /// trust planes (issue #4755): the frontend listener serves untrusted
    /// clients and is deliberately conservative, while the backend pools dial
    /// operator-configured upstreams and are tuned for throughput. One shared
    /// knob meant restoring backend throughput also re-opened the frontend
    /// amplification exposure.
    pub http3_backend_stream_receive_window: u64,
    /// HTTP/3 **backend** connection-level receive window in bytes (default:
    /// 32 MiB, [`crate::http3::config::H3_RECEIVE_WINDOW_DEFAULT`]). This is
    /// the aggregate governor for every multiplexed stream on one backend QUIC
    /// connection.
    pub http3_backend_receive_window: u64,
    /// HTTP/3 **backend** per-connection send window in bytes (default: 8 MiB,
    /// [`crate::http3::config::H3_SEND_WINDOW_DEFAULT`]).
    pub http3_backend_send_window: u64,
    /// Number of QUIC connections to maintain per HTTP/3 backend (default: 4).
    /// Multiple connections distribute QUIC frame processing across driver tasks.
    pub http3_connections_per_backend: usize,
    /// HTTP/3 pool idle timeout in seconds (default: 120).
    /// Connections idle longer than this are evicted from the pool.
    pub http3_pool_idle_timeout_seconds: u64,
    /// Minimum bytes buffered before flushing a coalesced HTTP/3 DATA frame
    /// on the response streaming path (default: 32_768). Acts as the flush
    /// target — once the buffer reaches this size on chunk arrival, it is
    /// flushed. Clamped to `<= http3_coalesce_max_bytes` at parse time.
    /// Legal range: [1024, http3_coalesce_max_bytes].
    pub http3_coalesce_min_bytes: usize,
    /// Maximum bytes for the HTTP/3 response streaming coalesce buffer
    /// (default: 32_768). Used as the `BytesMut::with_capacity` initial
    /// allocation and as the upper bound that clamps `coalesce_min_bytes`
    /// at parse time. Higher values reduce reallocations for large-backend
    /// responses at the cost of per-stream memory. Legal range:
    /// [1024, 1_048_576].
    pub http3_coalesce_max_bytes: usize,
    /// Time-based flush interval on the HTTP/3 response streaming path in
    /// microseconds (default: 200). Floor: 50 µs to prevent "flush every
    /// poll" footguns. Legal range: [50, 100_000].
    pub http3_flush_interval_micros: u64,
    /// Bounded mpsc channel capacity for the H3→HTTP/HTTPS cross-protocol
    /// request-body bridge (default: 32). The bridge pushes H3 `recv_data`
    /// chunks into the channel; `reqwest::Body::wrap_stream` drains the
    /// receiver and feeds the backend TCP socket. This bounds in-flight
    /// request body memory to approximately `capacity × average_chunk_size`
    /// during a streaming cross-protocol upload (default ~32 × 16 KiB ≈
    /// 512 KiB per upload — enough pipeline depth to absorb backend jitter
    /// without starving throughput, while keeping 1 K concurrent uploads
    /// under ~500 MiB). Increase for high-bandwidth uploads where the
    /// client produces faster than the backend drains; decrease on
    /// memory-constrained hosts. Legal range: [1, 1024].
    pub http3_request_body_channel_capacity: usize,
    /// Whether the HTTP/3 listener advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL`
    /// and accepts WebSocket-over-HTTP/3 Extended CONNECT requests per
    /// [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220) (default: `true`).
    ///
    /// When `true`, the server signals to H3 clients that they may bootstrap a
    /// WebSocket via `:method = CONNECT` + `:protocol = "websocket"`, and the
    /// gateway bridges those streams to the backend WebSocket
    /// (HTTP/1.1 Upgrade or H2 Extended CONNECT) just like the HTTP/1.1
    /// and HTTP/2 frontends. WebSocket plugins (`on_ws_connect`,
    /// `on_ws_frame`, `on_ws_disconnect`) run unchanged.
    ///
    /// When `false`, the server does not advertise the setting and the
    /// listener returns 501 Not Implemented to any Extended CONNECT
    /// WebSocket request that still arrives. Use this to opt out of the
    /// RFC 9220 path while keeping plain HTTP/3 enabled — for instance,
    /// to constrain the attack surface of a public H3 listener until you
    /// have validated WebSocket-over-H3 in your environment.
    pub http3_websocket_enabled: bool,
    /// Enable RFC 9298 UDP proxying (`:protocol = connect-udp`) on the HTTP/3
    /// listener. Default `false`.
    ///
    /// When `true`, an Extended CONNECT request whose `:path` expands the
    /// RFC 9298 URI Template establishes a bounded UDP tunnel to a destination
    /// that is **already configured** for the matched proxy (its backend, or a
    /// target of its upstream). Payloads ride RFC 9297 DATAGRAM capsules on
    /// the CONNECT stream; `SETTINGS_H3_DATAGRAM` is never negotiated.
    ///
    /// This flag is process-wide: every H3 HTTP route whose routing and
    /// `allowed_methods` policy admits CONNECT can match a suffix such as
    /// `/udp/host/port/`. Deploy a dedicated MASQUE route (host/path),
    /// authentication/authorization, and explicit method filters on routes
    /// that must not expose CONNECT. There is no per-route enablement schema.
    ///
    /// When `false` (the default) a `connect-udp` Extended CONNECT is refused
    /// with 501, and the setting is not advertised unless the WebSocket
    /// profile is separately enabled. Enabling UDP tunnelling changes what a
    /// route can reach, so it is opt-in rather than derived.
    pub http3_connect_udp_enabled: bool,
    /// Maximum concurrent RFC 9298 CONNECT-UDP tunnels for this gateway
    /// process (default 256). `0` disables the limit.
    ///
    /// Bounded by [`crate::util::conn_limit::MAX_CONN_LIMIT`]: the value is
    /// handed to `tokio::sync::Semaphore::new`, which panics above
    /// `Semaphore::MAX_PERMITS`. A larger configured value is a validation
    /// error, never a silent clamp and never a silent "unlimited".
    pub http3_connect_udp_max_sessions: usize,
    /// Maximum concurrent RFC 9298 CONNECT-UDP tunnels per resolved client
    /// (default 32). `0` disables the per-client cap. IPv4 is keyed per
    /// address; IPv6 sources in one [`Self::per_ip_ipv6_prefix`] network
    /// (`FERRUM_PER_IP_IPV6_PREFIX`, default `/64`) share a budget. The slot is
    /// held for the tunnel's lifetime, so one client cannot occupy every
    /// `http3_connect_udp_max_sessions` slot.
    pub http3_connect_udp_max_sessions_per_ip: u64,
    /// Seconds a CONNECT-UDP tunnel may carry no datagram in either direction
    /// before it is closed (default 120). RFC 9298 §3.2 recommends that a UDP
    /// proxy "SHOULD NOT" use an idle timeout shorter than two minutes, so the
    /// default is exactly that; the accepted range stays 1–86400 so an operator
    /// can deliberately choose a tighter bound. While the profile is enabled,
    /// this value is also the floor for the frontend QUIC `max_idle_timeout`
    /// (`EnvConfig::effective_http3_idle_timeout_seconds`): the derivation
    /// only raises, leaves `FERRUM_HTTP3_IDLE_TIMEOUT=0` (disabled) alone, and
    /// does not touch H3 backend pools, so the advertised tunnel lifetime is
    /// the one that actually holds.
    pub http3_connect_udp_idle_timeout_seconds: u64,
    /// Largest UDP payload relayed in either direction (default 65527, the
    /// RFC 9298 §5 ceiling for Context ID 0). Larger datagrams received from
    /// the target are silently dropped rather than fragmented or truncated;
    /// larger client capsules terminate the session. Lower this to bound
    /// per-session buffers or to keep tunnelled datagrams inside the path MTU.
    pub http3_connect_udp_max_datagram_bytes: usize,
    /// Milliseconds the HTTP/3 listener spends draining already-buffered
    /// request-body bytes before issuing STOP_SENDING when a
    /// small/successful response is emitted while the client is likely
    /// still uploading (default: 50). Small 2xx echo / idempotent
    /// uploads typically complete inside this window so the QUIC stream
    /// terminates via natural FIN rather than STOP_SENDING — avoiding
    /// the "stopped by peer" signal on happy-path traffic. Zero
    /// disables the drain and issues the halt immediately. Error
    /// responses (413, 502, plugin reject) always halt immediately —
    /// this setting only governs the fast-response path. Legal range:
    /// [0, 1000].
    pub h3_request_body_drain_ms: u64,
    /// Initial QUIC path MTU in bytes used to build `TransportConfig`
    /// (default: 1500). quinn's baseline of 1200 forces ~9 packets for a
    /// 10 KiB payload; 1500 is safe on modern networks and quinn backs off
    /// via black-hole detection if a smaller MTU is required. Legal range:
    /// [1200, 65527] (quinn's accepted bounds).
    pub http3_initial_mtu: u16,
    /// Concurrent QUIC handshakes each HTTP/3 frontend listener runs for
    /// clients whose source address has not been validated (default: 1024).
    /// Those handshakes are held in this budget rather than the shared
    /// overload connection budget until they complete; further unvalidated
    /// Initials are answered with a stateless QUIC Retry. `0` sends a Retry to
    /// every unvalidated client.
    pub http3_max_unvalidated_handshakes: usize,

    // Connection pool warmup
    /// Pre-establish backend connections at startup (default: true).
    /// Warms HTTP, gRPC, HTTP/2, and HTTP/3 pools after DNS warmup completes.
    /// Skipped for TCP/UDP stream proxies (no persistent connection pools).
    pub pool_warmup_enabled: bool,
    /// Dispatch HTTP/1.1 backends on Ferrum's own hyper connection pool
    /// instead of reqwest (default: true). `false` restores the reqwest path.
    pub pool_http1_direct: bool,
    /// Maximum concurrent connection warmup attempts at startup (default: 500).
    pub pool_warmup_concurrency: usize,

    // Connection pool cleanup
    /// Interval in seconds between connection pool cleanup sweeps (default: 30).
    /// Applies to HTTP, gRPC, HTTP/2, and HTTP/3 connection pools.
    pub pool_cleanup_interval_seconds: u64,

    /// Interval in seconds between backend capability reprobes (default:
    /// 86400 = 24 hours). Startup classification runs before pool warmup;
    /// this interval controls the background refresh that re-checks HTTPS
    /// backends for HTTP/2 and HTTP/3 support and plaintext HTTP backends
    /// for h2c support outside the request hot path.
    pub backend_capability_refresh_interval_secs: u64,

    // Router cache
    /// Maximum entries in the router prefix/negative lookup cache (default: 0 = auto).
    /// When set to 0 (auto), the cache size is computed as `max(10_000, proxies × 3)`,
    /// scaling with proxy count to prevent eviction thrashing at high scale.
    /// Set an explicit value to cap memory usage on memory-constrained deployments.
    /// Minimum effective value: 1_000. Maximum: 10_000_000.
    pub router_cache_max_entries: usize,

    // TCP proxy
    /// Default TCP idle timeout in seconds (default: 300 / 5 min).
    /// Per-proxy `tcp_idle_timeout_seconds` overrides this. Set to 0 to disable.
    ///
    /// See [`Self::tcp_half_close_max_wait_seconds`] for how this interacts
    /// with the bidirectional-relay fast path.
    pub tcp_idle_timeout_seconds: u64,
    /// Hard cap on Phase 2 (half-close drain) of the TCP bidirectional relay.
    ///
    /// After one side of a TCP proxy stream finishes cleanly (EOF), the other
    /// direction is awaited so slow-response protocols (SMTP, IMAP,
    /// HTTP-over-TCP passthrough) are not truncated. Normally the session
    /// idle timeout bounds this wait, but `FERRUM_TCP_IDLE_TIMEOUT_SECONDS=0`
    /// disables idle entirely — in that case a stalled peer could wedge the
    /// Phase 2 future forever.
    ///
    /// This cap fires even when the idle timeout is disabled. Default 300
    /// (5 minutes). Set to `0` to disable.
    ///
    /// # Bidirectional-relay performance modes
    ///
    /// When **both** `tcp_idle_timeout_seconds` and
    /// `tcp_half_close_max_wait_seconds` are `0` and the selected proxy's
    /// `backend_read_timeout_ms` / `backend_write_timeout_ms` are also `0`,
    /// the relay selects a **fast path** that delegates to
    /// `tokio::io::copy_bidirectional_with_sizes` directly. Any non-zero
    /// relay timeout selects the **direction-tracking path**:
    ///
    /// | Mode | Trigger | Benefits | Downsides |
    /// |------|---------|----------|-----------|
    /// | Fast path | all four relay timeouts == 0 | no Phase 1/2 loop, max TCP throughput, per-direction bytes preserved on clean completion | no idle watchdog (OS TCP timers only), no half-close hard cap, `disconnect_direction` reported as `unknown` on error |
    /// | Direction-tracking | any relay timeout != 0 (default) | idle timeout, half-close cap, per-direction byte counts, first-failure direction attribution in logs/metrics | manual relay state machine plus watchdog timer work |
    ///
    /// Pick the fast path only when an external L4 load balancer already
    /// enforces per-connection timeouts and per-direction failure attribution
    /// is not consumed by your dashboards/alerts.
    pub tcp_half_close_max_wait_seconds: u64,
    /// Whether an opaque-TLS SNI stream listener may fall back to its catch-all
    /// route for a connection whose opening bytes are provably **not** TLS.
    ///
    /// An SNI-routed stream listener (`passthrough: true`, or an ordinary `tcp`
    /// listener whose group declares `hosts`) selects its backend from the
    /// client's TLS `server_name`. A connection that never sends a ClientHello
    /// has no attributable route, so the default (`false`) closes it before any
    /// backend is resolved or dialed. Set `true` only when the same port is
    /// deliberately shared with direct, non-TLS TCP clients that should reach
    /// the group's catch-all proxy — the pre-#3264 behavior.
    ///
    /// This authorizes the **determinate** non-TLS case only. A ClientHello
    /// that times out, overruns the 16 KiB peek bound, ends early, is malformed,
    /// or names a host this gateway cannot represent is always refused: such a
    /// connection may have declared any tenant's hostname, and defaulting it
    /// would be a cross-tenant downgrade.
    ///
    /// Default: `false` (fail closed).
    pub stream_sni_plaintext_fallback: bool,

    // UDP proxy
    /// Maximum concurrent UDP sessions per proxy (default: 10000).
    pub udp_max_sessions: usize,
    /// UDP session cleanup interval in seconds (default: 10).
    pub udp_cleanup_interval_seconds: u64,
    /// Number of datagrams per `recvmmsg` syscall on Linux (default: 64).
    /// Controls how many datagrams are received in a single kernel crossing.
    /// Higher values reduce syscall overhead for high-throughput UDP proxies.
    /// Ignored on non-Linux platforms (falls back to individual `try_recv_from`).
    pub udp_recvmmsg_batch_size: usize,

    // Adaptive Buffer Sizing
    /// Enable adaptive buffer sizing for TCP/WebSocket tunnel copy buffers (default: true).
    pub adaptive_buffer_enabled: bool,
    /// Enable adaptive UDP batch limit per proxy (default: true).
    pub adaptive_batch_limit_enabled: bool,
    /// EWMA smoothing factor (1-999, fixed-point where 1000 = 1.0). Default: 300 (α = 0.3).
    pub adaptive_buffer_ewma_alpha: u64,
    /// Minimum buffer size in bytes (floor). Default: 8192 (8 KiB).
    pub adaptive_buffer_min_size: usize,
    /// Maximum buffer size in bytes (ceiling). Default: 262144 (256 KiB).
    pub adaptive_buffer_max_size: usize,
    /// Default buffer size when no data recorded yet. Default: 65536 (64 KiB).
    pub adaptive_buffer_default_size: usize,
    /// Default batch limit when no data recorded yet. Default: 6000.
    pub adaptive_batch_limit_default: usize,

    // FIPS deployment mode
    /// Requested FIPS posture: "off" (default) or "enforce".
    ///
    /// This is the *runtime request*. Whether the build can satisfy it is a
    /// separate question answered by `crate::fips::BUILD_CAPABLE`; an enforce
    /// request on a build without the AWS-LC FIPS provider profile fails
    /// closed at bootstrap rather than downgrading. See `docs/fips.md`.
    pub fips_mode: String,
    /// Validated-module integration the operator requires
    /// (default: `aws-lc-fips`, the only integration Ferrum supports).
    ///
    /// Pinning it means a future build that changed integrations cannot
    /// silently satisfy an existing FIPS deployment contract.
    pub fips_required_provider: String,
    /// Requested TLS record-layer cipher-suite backend on the ordinary build:
    /// "auto" (default), "ring", or "aws-lc".
    ///
    /// `auto` chooses by CPU: AWS-LC's suites where its AVX-512 AES-GCM
    /// measurably wins, `ring`'s everywhere else. Like the FIPS request, it is
    /// acted on at provider bootstrap, before `ferrum.conf` is readable, so it
    /// must be supplied through the process environment. See
    /// `crate::fips::aead_backend`.
    pub tls_aead_backend: String,

    // TLS Hardening
    /// Minimum TLS version: "1.2" or "1.3" (default: "1.2")
    pub tls_min_version: String,
    /// Maximum TLS version: "1.2" or "1.3" (default: "1.3")
    pub tls_max_version: String,
    /// Comma-separated cipher suites (OpenSSL names). If empty, uses secure defaults.
    /// TLS 1.3: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    /// TLS 1.2: ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256,
    ///          ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305,
    ///          ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384
    pub tls_cipher_suites: Option<String>,
    /// Prefer server cipher order for TLS 1.2 (default: true)
    pub tls_prefer_server_cipher_order: bool,
    /// Comma-separated ECDH curves/groups: X25519, secp256r1, secp384r1 (default: "X25519,secp256r1")
    pub tls_curves: Option<String>,
    /// TLS stateful session cache size. Applies to inbound TLS 1.2 session IDs,
    /// outbound/backend client configs that opt into rustls session caching,
    /// and HTTP/3 server 0-RTT sessions when early data is enabled on a
    /// non-mTLS listener. Ordinary inbound TLS 1.3 uses stateless tickets.
    /// (default: 4096)
    pub tls_session_cache_size: usize,
    /// Maximum bytes admitted from any TLS material source before whole-value
    /// buffering (local files, inline PEM, external secret providers,
    /// Kubernetes Secrets, managed store, and ACME store). Default and hard
    /// maximum are both 4 MiB; `0` is rejected (not unlimited). (default: 4194304)
    pub tls_max_material_size_bytes: usize,
    /// Process-wide cap on concurrent blocking TLS source work. (default: 8)
    pub tls_source_max_blocking_concurrency: usize,
    /// End-to-end deadline for one TLS source resolution, including admission
    /// to the blocking-work budget. (default: 5 seconds)
    pub tls_source_load_timeout_seconds: u64,
    /// Per-response Kubernetes/Consul discovery success-body ceiling in bytes.
    /// Default 4 MiB, hard maximum 16 MiB; `0` is rejected (not unlimited).
    pub service_discovery_max_response_body_bytes: usize,
    /// Independent discovery error-body ceiling in bytes (tighter than success).
    /// Default 4 KiB, hard maximum 64 KiB; `0` is rejected (not unlimited).
    pub service_discovery_max_error_body_bytes: usize,
    /// Process-wide concurrent discovery-body budget in bytes across all
    /// Kubernetes/Consul pollers. Default 32 MiB, hard maximum 256 MiB; must be
    /// at least the per-response success ceiling; `0` is rejected.
    pub service_discovery_body_budget_bytes: usize,
    /// Provider-neutral maximum age of the last successfully admitted and
    /// published discovery snapshot before the expiry policy applies, in
    /// seconds. `0` is unbounded last-known retention and requires
    /// `service_discovery_allow_unbounded_stale`. (default: 300)
    pub service_discovery_max_stale_seconds: u64,
    /// Action applied when a discovery task's snapshot exceeds the staleness
    /// bound. (default: `withdraw`)
    pub service_discovery_stale_policy: crate::config::types::SdStalePolicy,
    /// Unsafe opt-in that admits unbounded (`0`) discovery staleness, both as
    /// the process default and as a per-upstream override. (default: false)
    pub service_discovery_allow_unbounded_stale: bool,
    /// Number of days before certificate expiration to emit a warning log.
    /// Expired certificates are rejected at startup/config-load time.
    /// Set to 0 to disable near-expiry warnings. (default: 30)
    pub tls_cert_expiry_warning_days: u64,
    /// Number of days before revocation material (a CRL's `nextUpdate`, a
    /// stapled OCSP response's `nextUpdate`) expires to emit a warning log.
    /// One knob covers both: they are the same operator refresh loop.
    ///
    /// Expired revocation material is *refused*, at reload and at startup
    /// alike (issue #4505), so this is the only advance notice an operator
    /// gets before a forgotten refresh becomes a handshake outage that also
    /// blocks restart. Set to 0 to disable near-expiry warnings. (default: 30)
    pub tls_crl_expiry_warning_days: u64,
    /// Maximum age of the cached, non-secret TLS inventory snapshot that backs
    /// the `/metrics` certificate gauges. A scrape only ever reads the snapshot;
    /// when it is older than this bound the scrape schedules a single-flight
    /// background refresh (bounded, off the request path) that re-reads public
    /// certificate material only. `0` disables the background refresh entirely,
    /// leaving certificate gauges absent. (default: 300)
    pub tls_inventory_snapshot_ttl_seconds: u64,
    /// Comma-separated HTTP methods allowed to be sent as TLS 1.3 0-RTT early data.
    /// When non-empty, the gateway advertises 0-RTT support on HTTPS and HTTP/3
    /// listeners and enforces that only the listed methods are accepted as early data.
    /// Default: empty (0-RTT disabled — `max_early_data_size=0`).
    /// Example: "GET" or "GET,HEAD,OPTIONS"
    pub tls_early_data_methods: HashSet<String>,

    // Stream proxy (TCP/UDP)
    /// Bind address for TCP/UDP stream proxy listeners (default: 0.0.0.0).
    pub stream_proxy_bind_address: String,
    /// Trusted listener-side gateway identity used by VirtualService L4
    /// `gateways` predicates. `None` means no binding, so those predicates
    /// fail closed. Defaults to `mesh` only in mesh Sidecar topology.
    pub stream_gateway_ref: Option<Arc<str>>,

    // DTLS frontend certificates (ECDSA P-256 or P-384 required)
    /// Path to DTLS server certificate (PEM) for frontend DTLS termination.
    /// If not set, a self-signed ECDSA P-256 certificate is generated at startup.
    pub dtls_cert_path: Option<String>,
    /// Path to DTLS server private key (PEM) for frontend DTLS termination.
    pub dtls_key_path: Option<String>,
    /// Path to CA certificate (PEM) for verifying DTLS client certificates (mTLS).
    /// When set, the gateway requires and verifies client certificates for frontend
    /// DTLS connections using this trust store. Separate from the TLS client CA used
    /// for TCP frontend mTLS (`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH`).
    pub dtls_client_ca_cert_path: Option<String>,
    /// Maximum plaintext payload bytes per DTLS record. Datagrams exceeding this are
    /// dropped with a warning. Default: 16384 (2^14, per RFC 9147 §4.1). Increase only
    /// if your UDP application sends datagrams larger than 16 KB over DTLS.
    pub dtls_max_plaintext_bytes: usize,
    /// DTLS record overhead bytes (header + auth tag). Default: 64. The output buffer
    /// per DTLS session is `dtls_max_plaintext_bytes + dtls_record_overhead_bytes`.
    pub dtls_record_overhead_bytes: usize,

    // Client IP resolution
    /// Comma-separated trusted proxy CIDRs/IPs for X-Forwarded-For resolution.
    /// When set, the gateway walks the XFF chain right-to-left, skipping trusted
    /// proxy IPs, to determine the real client IP. When unset, the TCP socket
    /// address is always used (secure default for edge deployments).
    /// Example: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1"
    pub trusted_proxies: String,
    /// Resolved backend egress policy for SSRF protection: the
    /// `FERRUM_BACKEND_ALLOW_IPS` mode (`private`/`public`/`both`) composed with
    /// `FERRUM_BACKEND_ALLOW_CIDRS`, `FERRUM_BACKEND_DENY_CIDRS`, and the
    /// dangerous-range baseline (`FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES`, on by
    /// default). See [`BackendEgressPolicy`]. The field name is retained for
    /// continuity with the many carriers that thread it through.
    pub backend_allow_ips: BackendEgressPolicy,
    /// When true, add a Via header on both request and response paths per RFC 9110 §7.6.3.
    pub add_via_header: bool,
    /// Pseudonym used in the Via header. Defaults to "ferrum-edge".
    pub via_pseudonym: String,
    /// When true, add a Forwarded header (RFC 7239) alongside X-Forwarded-* headers.
    pub add_forwarded_header: bool,
    /// Header to use as the authoritative source of client IP. When set, this
    /// header is checked first (e.g., "CF-Connecting-IP" for Cloudflare,
    /// "X-Real-IP" for nginx, or CloudFront's "CloudFront-Viewer-Address"
    /// ip:source-port value). If the configured header is absent, falls back to
    /// the X-Forwarded-For walk. If it is present but rejected, the socket IP
    /// remains the source of truth.
    pub real_ip_header: Option<String>,
    /// Inbound PROXY protocol on the plaintext `FERRUM_PROXY_HTTP_PORT`
    /// listener (`FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP`). Default `off`.
    pub frontend_proxy_protocol_http: FrontendProxyProtocolMode,
    /// Inbound PROXY protocol on the TLS `FERRUM_PROXY_HTTPS_PORT` listener
    /// (`FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS`); the header precedes the TLS
    /// ClientHello. Default `off`. HTTP/3 (QUIC) is never covered.
    pub frontend_proxy_protocol_https: FrontendProxyProtocolMode,
    /// Comma-separated CIDRs/IPs of the L4 load balancers allowed to send a
    /// PROXY header to the HTTP/HTTPS listeners
    /// (`FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS`). Required, strictly
    /// parsed, and never a catch-all when either listener enables PROXY
    /// protocol. Independent of `FERRUM_TRUSTED_PROXIES`, which keeps deciding
    /// whose `X-Forwarded-For` / real-IP header is believed.
    pub frontend_proxy_protocol_trusted_cidrs: String,

    /// HMAC-SHA256 server secret for the basic_auth plugin. Mandatory when that
    /// plugin is enabled; must be a unique random value of at least 32 bytes.
    /// There is no default. Rotating it invalidates all existing Basic-auth
    /// password hashes.
    /// Note: `basic_auth.rs` also resolves it via `resolve_ferrum_var()` because
    /// the plugin has no `EnvConfig` in scope; `fips::policy` reads this field.
    pub basic_auth_hmac_secret: Option<String>,

    /// Shared secret authenticating the datagram client-address envelope on
    /// `udp` / `dtls` listeners that set `stream_proxy_protocol: true`.
    ///
    /// When set, every such datagram must carry a valid HMAC-SHA-256 tag over a
    /// versioned domain-separation prefix naming the exact receiving listener
    /// plus the complete envelope and payload, **and** an authenticated
    /// freshness record the receiver checks against a bounded per-sender replay
    /// window; unauthenticated, cross-listener, duplicate, and stale datagrams
    /// are dropped. When unset, trust rests on the socket peer being inside
    /// `FERRUM_TRUSTED_PROXIES` alone — sufficient only on a network path where
    /// source addresses cannot be spoofed, and with no freshness protection at
    /// all. Must be at least 32 bytes. Read once at startup: rotating it
    /// requires a process restart.
    pub datagram_proxy_protocol_secret: Option<String>,

    /// Threshold in milliseconds for logging slow plugin outbound HTTP calls.
    /// When a plugin HTTP request (e.g. http_logging, JWKS fetch,
    /// OIDC discovery, OTLP export) exceeds this duration, a warning is logged.
    /// Default: 1000 (1 second).
    pub plugin_http_slow_threshold_ms: u64,
    /// Maximum retry attempts for safe/idempotent plugin outbound HTTP calls
    /// when the failure is transport-level (connection refused/reset/closed,
    /// connect timeout, DNS lookup failure). Default: 0 (disabled).
    pub plugin_http_max_retries: u32,
    /// Delay in milliseconds between automatic plugin outbound HTTP retries.
    /// Default: 100.
    pub plugin_http_retry_delay_ms: u64,

    /// Path to a PEM file containing Certificate Revocation Lists (CRLs).
    /// When set, all TLS/DTLS surfaces (frontend mTLS, backend verification, gRPC, WebSocket)
    /// will reject certificates listed in the CRL. Supports multiple CRLs in one file.
    /// Uses `-----BEGIN X509 CRL-----` PEM blocks.
    pub tls_crl_file_path: Option<String>,
    /// Comma-separated CIDRs/IPs allowed to connect to the admin API.
    /// When empty (default), all IPs are permitted. When set, connections from
    /// non-matching IPs are rejected at the TCP level before any request processing.
    /// Example: "10.0.100.0/24,10.0.200.5,::1"
    pub admin_allowed_cidrs: String,

    /// Comma-separated CIDRs/IPs allowed to scrape `/metrics` (and the detailed
    /// `/health` / `/overload` views) WITHOUT a JWT or metrics bearer token.
    /// Empty (default) means unauthenticated scraping is disabled — `/metrics`
    /// returns 401 unless the caller presents a valid admin JWT or
    /// `FERRUM_METRICS_BEARER_TOKEN`. Set this to opt the listed source ranges
    /// (e.g. a Prometheus subnet) back into unauthenticated scraping.
    /// Example: "10.0.0.0/8,127.0.0.1,::1"
    pub metrics_allowed_cidrs: String,

    /// Dedicated bearer token that authorizes `/metrics` scraping (and the
    /// detailed `/health` / `/overload` views) without a full admin JWT.
    /// When set, a request whose `Authorization: Bearer <token>` matches this
    /// trimmed value (constant-time compare) is allowed. A nonempty trimmed
    /// token must contain at least 32 characters. Blank/unset disables this path.
    /// Use this for Prometheus deployments that cannot mint admin JWTs.
    pub metrics_bearer_token: Option<String>,

    /// Maximum concurrent connections across all admin/management-plane
    /// listeners (plaintext + TLS share one cap). Independent of the data-plane
    /// `max_connections` (`FERRUM_MAX_CONNECTIONS`) so proxy traffic and
    /// management traffic can be sized separately. Enforced after the admin CIDR
    /// allowlist and before the TLS handshake / request parsing; over-limit
    /// connections are dropped (TCP RST). Default: 1024. Set to 0 to disable.
    pub admin_max_connections: usize,
    /// Maximum concurrent admin connections per resolved source IP. Default: 0
    /// (disabled) so a single monitoring/load-balancer source IP is not capped
    /// by accident. When set, over-limit connections from that IP are dropped.
    pub admin_max_connections_per_ip: usize,

    /// Max request body size in MiB for POST /restore (large config backups).
    /// Default: 100 MiB.
    pub admin_restore_max_body_size_mib: usize,

    /// Max request body size in MiB for POST/PUT /api-specs.
    /// Default: 25 MiB.
    pub admin_spec_max_body_size_mib: usize,

    /// Master process gate for OpenAPI external `$ref` resolution on
    /// `POST`/`PUT /api-specs`. Default `false` preserves fail-closed
    /// `UnsupportedExternalRef` unless both this gate and the per-spec
    /// `x-ferrum-external-refs` extension enable resolution.
    pub admin_spec_external_refs_enabled: bool,
    /// Absolute filesystem jail for `file:` / relative external `$ref` targets.
    /// Empty disables file refs.
    pub admin_spec_external_refs_file_root: String,
    /// Comma-separated HTTPS origins allowed for network external `$ref`s.
    pub admin_spec_external_refs_allowed_origins: String,
    /// Comma-separated explicit HTTP origins (fixture/dev only).
    pub admin_spec_external_refs_allow_http_origins: String,
    pub admin_spec_external_refs_max_documents: usize,
    pub admin_spec_external_refs_max_document_bytes: usize,
    pub admin_spec_external_refs_max_aggregate_bytes: usize,
    pub admin_spec_external_refs_max_refs: usize,
    pub admin_spec_external_refs_max_uri_length: usize,
    pub admin_spec_external_refs_max_redirects: usize,
    pub admin_spec_external_refs_max_nesting: usize,
    pub admin_spec_external_refs_connect_timeout_ms: u64,
    pub admin_spec_external_refs_request_timeout_ms: u64,
    pub admin_spec_external_refs_total_timeout_ms: u64,
    /// Parsed external-`$ref` process policy (fail-closed on invalid env parts).
    pub admin_spec_external_ref_policy: crate::admin::api_specs::ExternalRefProcessPolicy,

    /// Absolute deadline (seconds) for reading a **1 MiB** admin request body,
    /// applied to every admin body-collecting handler including the API-spec
    /// ones. A size cap alone does not bound *time*: a client that trickles one
    /// byte per interval pins a task and its buffer indefinitely, and over
    /// HTTP/2 a single connection can multiplex many such streams.
    ///
    /// Routes with a larger size cap scale the deadline by that cap, so the
    /// bound is one shared minimum throughput rather than a flat wall clock
    /// that would demand 25x/100x the upload rate from `POST`/`PUT /api-specs`
    /// (`FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB`) and `POST /restore`
    /// (`FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB`). At the defaults that is
    /// 30 s for 1 MiB, 750 s for a 25 MiB spec, and 3000 s for a 100 MiB
    /// restore. `0` disables the deadline on every route (bodies are then
    /// bounded only by size). Default: 30 seconds.
    pub admin_body_read_timeout_seconds: u64,

    /// Server-advertised `SETTINGS_MAX_CONCURRENT_STREAMS` for admin HTTP/2
    /// connections (TLS via ALPN `h2`, plaintext via h2c prior knowledge).
    /// Bounds how many requests one admin connection can multiplex, so the
    /// admin connection cap (`FERRUM_ADMIN_MAX_CONNECTIONS`) also bounds the
    /// number of retained request tasks/buffers. Default: 64.
    pub admin_http2_max_concurrent_streams: u32,

    /// Server-advertised `SETTINGS_MAX_HEADER_LIST_SIZE` for admin HTTP/2
    /// connections. Bounds the header block a single stream may accumulate
    /// across `HEADERS` + `CONTINUATION` frames before the peer is reset, which
    /// is the HTTP/2 analogue of the HTTP/1.1 header-read bound. Admin requests
    /// carry only a bearer token and a few small headers. Clamped to a 1 KiB
    /// floor so a misconfiguration cannot lock out ordinary JWTs.
    /// Default: 65536 (64 KiB).
    pub admin_http2_max_header_list_size_bytes: u32,

    /// Migration action: up, status, config (migrate mode only).
    /// Default: "up".
    pub migrate_action: String,

    /// When true, migration commands preview changes without applying.
    /// Default: false.
    pub migrate_dry_run: bool,

    /// When true, automatically apply pending custom-plugin database
    /// migrations at gateway startup in `database` and `cp` modes.
    ///
    /// Default: `false` (opt-in). Most operators expect schema changes to
    /// only run via an explicit `FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=up`
    /// step, so the gateway never silently mutates the database. When this
    /// flag is `false` and pending plugin migrations exist, the gateway
    /// emits a `warn!` listing them so the operator knows to run the
    /// migration command before serving traffic that depends on the new
    /// schema.
    ///
    /// Set to `true` for environments where a single binary upgrade should
    /// also apply bundled custom-plugin schema changes (e.g. embedded
    /// SQLite deployments where the binary owns the database).
    pub auto_apply_plugin_migrations: bool,

    // ── Runtime & listener tuning ────────────────────────────────────────
    /// Number of tokio worker threads. Default: number of CPU cores.
    pub worker_threads: Option<usize>,
    /// Maximum number of tokio blocking threads. Default: 512 (tokio default).
    pub blocking_threads: Option<usize>,
    /// Maximum concurrent connections the proxy will accept.
    /// Default: 100000. Not a queue: each HTTP/HTTPS (TCP) proxy listener
    /// closes connections over this many immediately, and the overload
    /// manager refuses new connections on every listener from
    /// `overload_conn_critical_threshold` of it. Set to 0 to disable the
    /// limit entirely.
    pub max_connections: usize,
    /// Maximum concurrent in-flight requests (global, all protocols).
    /// Tracks HTTP/1.1 requests, HTTP/2 streams, HTTP/3 streams, and gRPC
    /// requests independently of the connection limit. Default: 0 (unlimited).
    /// When exceeded, new requests receive 503 Service Unavailable.
    pub max_requests: usize,
    /// Maximum concurrent proxy requests per resolved client IP.
    /// Uses the same client IP resolution as trusted proxy XFF walk.
    /// Default: 0 (disabled). When exceeded, returns 429 Too Many Requests.
    pub max_concurrent_requests_per_ip: u64,
    /// IPv6 prefix for gateway-wide per-IP caps (FERRUM_PER_IP_IPV6_PREFIX).
    /// IPv4 clients always use their full address. Default: 64. Range: 1..=128.
    /// IPv4 clients translated by NAT64/SIIT arrive as IPv6 (for example
    /// `64:ff9b::/96`) and therefore share one prefix budget.
    pub per_ip_ipv6_prefix: u8,
    /// Interval in seconds between cleanup sweeps for per-IP request and
    /// WebSocket-session counters. Removes entries where the active count has
    /// dropped to zero. Relevant when `max_concurrent_requests_per_ip > 0`
    /// and/or `websocket_max_connections_per_ip > 0`. Default: 60.
    pub per_ip_cleanup_interval_seconds: u64,
    /// Process-wide ceiling on requests/connections/datagrams concurrently parked on an
    /// injected `fault_injection` (or `mesh_route_dispatch` route-local) delay.
    ///
    /// Shared by every plugin instance in the process, so aggregate exposure is
    /// bounded no matter how many proxies attach a fault. Unlike the optional
    /// per-IP request cap, `0` here does not mean "unlimited": it disables
    /// injected delays entirely. Exceeding the budget skips the delay rather
    /// than queueing it. Default: 256.
    pub max_concurrent_fault_delays: usize,
    /// Maximum entries in the circuit breaker cache. Entries are keyed by
    /// proxy_id::host:port. Stale entries from removed upstream targets are
    /// pruned during config reload. This cap prevents unbounded growth from
    /// target churn in dynamic environments (e.g., Kubernetes pod cycling).
    /// Default: 10000.
    pub circuit_breaker_cache_max_entries: usize,
    /// DashMap shard count for hot pool/cache maps (HTTP/H2/gRPC connection
    /// pools, DNS cache, per-IP request and WebSocket-session counters, TCP
    /// connection-throttle counters, router prefix/regex caches, response_caching
    /// cache/Vary-index/predictor maps, and shared local/Redis-fallback
    /// rate-limiter token-state maps). DashMap defaults to `4 * num_cpus`,
    /// which is fine for small maps but starves on write contention at high
    /// cardinality (1K+ unique pool keys, distinct DNS hosts, distinct
    /// client IPs). Higher shard counts give concurrent inserts more
    /// independent locks.
    ///
    /// Resolution: `0` (default) auto-derives `next_power_of_two(max(64,
    /// num_cpus * 16))` — 64 on small dev hosts, 256 on a 16-core box,
    /// 1024 on a 64-core box. Any positive value is rounded up to the
    /// next power of two (DashMap's API requires power-of-two shard counts).
    /// Default: 0.
    pub pool_shard_amount: usize,
    /// Maximum entries in the HTTP status code counters map. Common codes
    /// (200, 404, 500, etc.) are pre-populated at startup. Rare/exotic codes
    /// create entries on first occurrence up to this cap. Prevents unbounded
    /// growth from adversarial backends returning many distinct status codes.
    /// Default: 200.
    pub status_counts_max_entries: usize,
    /// Interval for the `/metrics/runtime` process/system sampler. Default: 1000.
    pub runtime_metrics_system_sample_interval_ms: u64,
    /// Runtime metrics status-rate window. Default: 60.
    pub runtime_metrics_window_1m_seconds: u64,
    /// Runtime metrics status-rate window. Default: 300.
    pub runtime_metrics_window_5m_seconds: u64,
    /// Count Ferrum tracing warn/error/etc. events by bounded category. Default: true.
    pub runtime_metrics_log_counter_enabled: bool,
    /// Admin `/metrics/runtime` JSON response cache TTL. Default: 1000.
    pub runtime_metrics_cache_ttl_ms: u64,
    /// Count backend pool creation/failure/eviction churn. Default: true.
    pub runtime_metrics_pool_tracking_enabled: bool,
    /// Count extra `/metrics/runtime` HTTP status windows. Default: true.
    pub runtime_metrics_status_tracking_enabled: bool,
    /// TCP listen backlog size for proxy listeners. Default: 2048.
    /// Higher values absorb connection bursts without SYN drops.
    pub tcp_listen_backlog: u32,
    /// Number of parallel accept() loops per proxy listener port. Each extra
    /// loop duplicates one exclusive listen socket (never `SO_REUSEPORT`), so
    /// tokio can poll accept on several fds while the kernel still rejects a
    /// second process binding the same TCP address/port (issue #3924). This is
    /// orthogonal to `FERRUM_WORKER_THREADS` which controls the tokio runtime
    /// thread pool for all async work; `accept_threads` specifically
    /// parallelizes connection intake. Default: 0 (auto-detect = available CPU
    /// cores). Set to 1 to disable multi-accept. Only effective on Unix;
    /// non-Unix platforms warn and run one accept loop.
    pub accept_threads: usize,
    /// Frontend HTTP/2 per-stream flow-control window (bytes).
    /// Conservative default for untrusted clients; raise for benchmarking.
    /// Clamped to 65535..128 MiB. Default: 256 KiB.
    pub frontend_h2_initial_stream_window_size: u32,
    /// Frontend HTTP/2 connection-level flow-control window (bytes).
    /// Conservative default for untrusted clients; raise for benchmarking.
    /// Clamped to 65535..128 MiB. Default: 2 MiB.
    pub frontend_h2_initial_connection_window_size: u32,
    /// Frontend HTTP/2 max frame size (bytes).
    /// Clamped to 16384..1 MiB (RFC 9113 range). Default: 16384.
    pub frontend_h2_max_frame_size: u32,
    /// Server-side HTTP/2 max concurrent streams per inbound connection.
    /// Limits how many requests a single HTTP/2 client can multiplex.
    /// Default: 1000 (nginx=128, envoy=100, unlimited by spec).
    pub server_http2_max_concurrent_streams: u32,
    /// Server-side HTTP/2 max pending accept-reset streams per connection.
    /// When exceeded, the server sends GOAWAY to mitigate rapid-reset abuse.
    /// Default: 64.
    pub server_http2_max_pending_accept_reset_streams: usize,
    /// Server-side HTTP/2 max locally reset streams per connection.
    /// When exceeded, the server sends GOAWAY to bound repeated local reset churn.
    /// Default: 256.
    pub server_http2_max_local_error_reset_streams: usize,
    /// Maximum concurrently upgraded WebSocket connections.
    /// Default: 20_000. Set to 0 to disable the dedicated WebSocket cap and
    /// rely only on the global connection limit.
    pub websocket_max_connections: usize,
    /// Maximum concurrently upgraded WebSocket sessions per resolved client IP.
    /// Uses the same client IP resolution as `FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP`
    /// (socket peer, or forwarding headers only from `FERRUM_TRUSTED_PROXIES`).
    /// Default: 0 (disabled). When exceeded, upgrades are rejected with 503.
    pub websocket_max_connections_per_ip: u64,
    /// Maximum concurrent TCP stream-proxy connections per effective source IP.
    ///
    /// Enforced in the TCP stream accept path *before* the frontend TLS
    /// handshake and before any plugin hook runs, so one source cannot occupy a
    /// listener's whole pre-handshake budget. The source is the same effective
    /// client IP the stream context carries: the forwarded address when an
    /// inbound PROXY-protocol header was accepted from a `FERRUM_TRUSTED_PROXIES`
    /// peer, otherwise the socket peer. Default: 256. `0` = unlimited.
    pub tcp_max_connections_per_ip: u64,
    /// Maximum concurrent UDP/DTLS stream-proxy sessions per effective source IP.
    ///
    /// Enforced at session-slot reservation, alongside the listener-wide
    /// `FERRUM_UDP_MAX_SESSIONS` bound, so one source cannot consume a
    /// listener's whole session table with many source ports. The source is the
    /// authenticated forwarded client when a datagram client-address envelope
    /// was accepted, otherwise the socket peer. Default: 1024. `0` = unlimited.
    pub udp_max_sessions_per_ip: u64,

    // ── Overload management ──────────────────────────────────────────────
    /// How often the overload monitor checks resource pressure in milliseconds.
    /// Default: 1000 (1 second).
    pub overload_check_interval_ms: u64,
    /// FD usage ratio above which keepalive is disabled. Default: 0.80 (80%).
    pub overload_fd_pressure_threshold: f64,
    /// FD usage ratio above which new connections are rejected. Default: 0.95 (95%).
    pub overload_fd_critical_threshold: f64,
    /// Connection semaphore usage ratio above which keepalive is disabled. Default: 0.85 (85%).
    pub overload_conn_pressure_threshold: f64,
    /// Connection semaphore usage ratio above which new connections are rejected. Default: 0.95 (95%).
    pub overload_conn_critical_threshold: f64,
    /// Request usage ratio above which keepalive is disabled. Default: 0.85 (85%).
    /// Only relevant when `max_requests > 0`.
    pub overload_req_pressure_threshold: f64,
    /// Request usage ratio above which new requests are rejected with 503. Default: 0.95 (95%).
    /// Only relevant when `max_requests > 0`.
    pub overload_req_critical_threshold: f64,
    /// Event loop latency in microseconds above which a warning is logged. Default: 10000 (10ms).
    pub overload_loop_warn_us: u64,
    /// Event loop latency in microseconds above which new connections are rejected. Default: 500000 (500ms).
    pub overload_loop_critical_us: u64,

    // ── Graceful shutdown ────────────────────────────────────────────────
    /// Seconds to wait for in-flight connections to drain on shutdown.
    /// During the drain period, the gateway stops accepting new connections,
    /// sets `Connection: close` on responses, and waits for existing requests
    /// to complete. Default: 30. Set to 0 to skip draining (immediate shutdown).
    pub shutdown_drain_seconds: u64,

    /// Seconds to keep every listener (proxy AND admin) accepting after
    /// SIGTERM/SIGINT before the shutdown signal closes the accept loops.
    ///
    /// The admin readiness verdict flips to `ready:false` (HTTP 503) as soon as
    /// the signal is observed, while `/live` keeps returning 200, so an
    /// orchestrator or load balancer can withdraw the replica from its endpoint
    /// set before a single new connection is refused. Nothing else changes:
    /// after the window the ordinary drain runs unmodified.
    ///
    /// Default: 0 (no pre-drain window; behavior identical to before). On
    /// Kubernetes prefer the chart's `preStop` sleep, which delays SIGTERM
    /// itself; this knob is for load balancers and clusters that cannot use
    /// `lifecycle.preStop.sleep`. Honored by the listener-serving modes
    /// (`database`, `file`, `cp`, `dp`, `mesh`); see
    /// [`EnvConfig::effective_shutdown_predrain_seconds`].
    pub shutdown_predrain_seconds: u64,

    // ── Admin status metrics ─────────────────────────────────────────────
    /// Window size in seconds for computing per-second rate metrics on the
    /// admin `/status` endpoint.  A background task snapshots cumulative
    /// counters every N seconds and computes average rates.  Minimum: 1.
    pub status_metrics_window_seconds: u64,

    // ── TCP socket optimizations (Linux only) ────────────────────────────
    /// Enable TCP Fast Open on server (listening) and client (connecting) sockets.
    /// Saves 1 RTT on repeat connections by allowing data in the SYN packet.
    /// Requires Linux 4.11+ and `net.ipv4.tcp_fastopen` sysctl bit 0x1 (server)
    /// or 0x2 (client) enabled. No-op on non-Linux.
    /// Values: `auto` (check sysctl at startup), `true` (force on), `false` (force off).
    /// Default: `auto`.
    pub tcp_fastopen_enabled: AutoBool,
    /// TCP Fast Open server queue length — maximum pending TFO connections.
    /// Only used when `tcp_fastopen_enabled` is true. Default: 256.
    pub tcp_fastopen_queue_len: u16,

    // ── Stream proxy performance optimizations (Linux only) ─────────────
    /// Enable kTLS (kernel TLS) probing/gating on TCP proxy TLS paths (Linux 4.13+).
    /// Startup still probes kernel ULP + dummy key install when `auto`/`true`.
    /// Handoff from the buffered tokio-rustls accept path is currently refuse-closed
    /// (issue #2955): the public buffered rustls API cannot prove inbound deframer
    /// emptiness, so frontend-TLS connections retain the userspace relay.
    /// Values: `auto` (detect kernel support), `true` (force on), `false` (force off).
    /// Default: `auto`.
    pub ktls_enabled: AutoBool,
    /// Enable io_uring-based splice for TCP proxy zero-copy relay (Linux 5.6+ only).
    /// Uses IORING_OP_SPLICE submission queue entries instead of direct libc splice
    /// syscalls. Falls back to libc splice if io_uring is unavailable.
    /// Values: `auto` (detect kernel support), `true` (force on), `false` (force off).
    /// Default: `auto`.
    pub io_uring_splice_enabled: AutoBool,
    /// Enable UDP GSO (Generic Segmentation Offload) for batched UDP sending (Linux 4.18+).
    /// Sends multiple datagrams in a single sendmsg() by specifying a segment size via
    /// ancillary data. The kernel splits them at the NIC level.
    /// Values: `auto` (probe sendmsg with UDP_SEGMENT on temp socket), `true`, `false`.
    /// Default: `auto`.
    pub udp_gso_enabled: AutoBool,
    /// Enable IP_PKTINFO / IPV6_PKTINFO on frontend UDP sockets (Linux only).
    /// Captures the per-datagram local destination address on recv and reuses
    /// it as the reply source on send, so the kernel skips the routing-table
    /// lookup. Complements UDP_SEGMENT (GSO) — both cmsgs ride in one sendmsg.
    /// Values: `auto` (probe setsockopt on temp socket), `true`, `false`.
    /// Default: `auto`.
    pub udp_pktinfo_enabled: AutoBool,
    /// SO_BUSY_POLL duration in microseconds for latency-sensitive UDP sockets (Linux 3.11+).
    /// When > 0, the kernel spins for this many microseconds waiting for incoming data
    /// before sleeping. Reduces receive latency at the cost of CPU. 0 = disabled. Default: 0.
    pub so_busy_poll_us: u32,
}

/// Network-exposure classification of the gateway's **plaintext** admin HTTP
/// listener (`FERRUM_ADMIN_HTTP_PORT`).
///
/// Used to gate startup (writable `database`/`cp` modes hard-fail on
/// [`AdminHttpExposure::ReachableUnrestricted`] unless
/// `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`) and to emit graded startup
/// warnings. The admin HTTPS listener is a separate port and does not affect
/// this classification — to serve admin TLS-only, disable plaintext with
/// `FERRUM_ADMIN_HTTP_PORT=0`.
///
/// The safe boundary is **loopback only**. A private / VPC / link-local
/// address (e.g. a pod or VM interface IP) is still reachable by other hosts on
/// that network, so it is treated as exposed — binding the writable admin there
/// in cleartext without an allowlist is a guarded posture, not a safe one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminHttpExposure {
    /// `FERRUM_ADMIN_HTTP_PORT=0` — no plaintext admin listener.
    Disabled,
    /// Bound to a loopback address (`127.0.0.0/8`, `::1`) — reachable only from
    /// within the host/network namespace.
    Loopback,
    /// Bound to a non-loopback address reachable beyond the host (incl.
    /// `0.0.0.0` / `::`, a public IP, or a private/VPC address) but
    /// `FERRUM_ADMIN_ALLOWED_CIDRS` restricts which source IPs may connect.
    /// Bearer tokens still traverse cleartext on this port.
    ReachableAllowlisted,
    /// Bound to a non-loopback address reachable beyond the host with no
    /// allowlist — the admin API and any bearer tokens are exposed in cleartext
    /// to every host that can route to that interface.
    ReachableUnrestricted,
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self {
            mode: OperatingMode::File,
            namespace: "ferrum".into(),
            log_level: "warn".into(),
            log_buffer_capacity: crate::logging::LOG_BUFFER_CAPACITY_DEFAULT,
            log_buffer_bytes: crate::logging::LOG_BUFFER_BYTES_DEFAULT,
            log_max_record_bytes: crate::logging::LOG_MAX_RECORD_BYTES_DEFAULT,
            log_shutdown_drain_timeout_ms: crate::logging::LOG_SHUTDOWN_DRAIN_TIMEOUT_MS_DEFAULT
                as u64,
            log_delivery_max_tasks: crate::logging::LOG_DELIVERY_MAX_TASKS_DEFAULT,
            log_delivery_max_retained_bytes:
                crate::plugins::utils::byte_budget::PROCESS_MAX_RETAINED_BYTES_DEFAULT,
            secret_refresh_interval_seconds:
                crate::tls::source::subscription::DEFAULT_SECRET_REFRESH_INTERVAL_SECS,
            acme_auto_renew_enabled: false,
            acme_renew_when_remaining_days: 30,
            acme_renew_check_interval_seconds: 3600,
            acme_renew_challenge_type: "http01".to_string(),
            acme_renew_poll_timeout_seconds: 60,
            acme_dns01_hook_command: None,
            acme_dns01_propagation_seconds: 60,
            acme_renewal_lease_ttl_seconds: 900,
            enable_streaming_latency_tracking: false,
            proxy_http_port: 8000,
            proxy_https_port: 8443,
            compression_gzip_enabled: true,
            compression_brotli_enabled: true,
            frontend_tls_cert_path: None,
            frontend_tls_key_path: None,
            frontend_tls_ocsp_response_source: None,
            frontend_tls_live_reload_enabled: false,
            frontend_tls_watch_interval_seconds: 30,
            backend_tls_live_reload_enabled: true,
            backend_tls_watch_interval_seconds: 30,
            proxy_bind_address: "0.0.0.0".into(),
            admin_http_port: 9000,
            admin_https_port: 9443,
            admin_https_port_configured: false,
            admin_tls_cert_path: None,
            admin_tls_key_path: None,
            admin_bind_address: "127.0.0.1".into(),
            allow_insecure_admin_http: false,
            admin_jwt_secret: None,
            admin_jwt_viewer_secret: None,
            admin_jwt_viewer_namespaces: None,
            admin_config_export_fingerprint_secret: None,
            admin_jwt_issuer: "ferrum-edge".into(),
            admin_jwt_max_ttl: 3600,
            admin_jwt_audience: None,
            db_type: None,
            db_url: None,
            db_poll_interval: 30,
            db_rejected_delta_backoff_initial_seconds: 1,
            db_rejected_delta_backoff_max_seconds: 30,
            db_rejected_delta_full_reload_threshold: 3,
            db_tls_mode: None,
            db_tls_ca_cert_path: None,
            db_tls_client_cert_path: None,
            db_tls_client_key_path: None,
            db_tls_live_reload_enabled: false,
            db_tls_watch_interval_seconds: 30,
            file_config_path: None,
            db_config_backup_path: None,
            db_failover_urls: Vec::new(),
            db_failover_allow_writes: false,
            db_read_replica_url: None,
            db_slow_query_threshold_ms: None,
            db_full_load_page_size: 10_000,
            db_pool_max_connections: 32,
            db_pool_min_connections: 1,
            db_pool_acquire_timeout_seconds: 30,
            db_pool_idle_timeout_seconds: 600,
            db_pool_max_lifetime_seconds: 300,
            db_pool_connect_timeout_seconds: 10,
            db_pool_statement_timeout_seconds: 30,
            mongo_database: "ferrum".to_string(),
            mongo_app_name: None,
            mongo_replica_set: None,
            mongo_auth_mechanism: None,
            mongo_change_stream_enabled: false,
            mongo_change_stream_debounce_ms: 250,
            mongo_change_stream_max_backoff_seconds: 30,
            mongo_server_selection_timeout_seconds: None,
            mongo_connect_timeout_seconds: None,
            cp_grpc_listen_addr: None,
            cp_dp_grpc_jwt_secret: None,
            cp_dp_grpc_jwt_issuer: "ferrum-edge-cp-dp".to_string(),
            cp_dp_grpc_trust_bundle_path: None,
            cp_dp_trust_max_stale_seconds: 900,
            cp_dp_trust_allow_unbounded_stale: false,
            cp_dp_grpc_jwt_key_id: None,
            dp_cp_grpc_token_file: None,
            dp_cp_grpc_urls: Vec::new(),
            dp_cp_failover_primary_retry_secs: 300,
            dp_config_max_stale_seconds: 3600,
            dp_config_stale_action: "fail_closed".to_string(),
            cp_dp_grpc_allow_plaintext: false,
            cp_grpc_tls_cert_path: None,
            cp_grpc_tls_key_path: None,
            cp_grpc_tls_client_ca_path: None,
            cp_grpc_max_connections: 1024,
            cp_grpc_max_connections_per_ip: 64,
            cp_grpc_max_stream_lifetime_seconds:
                crate::grpc::auth::DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS,
            cp_broadcast_channel_capacity: 128,
            cp_namespaces: Vec::new(),
            cp_require_namespace_claim: false,
            xds_enabled: false,
            xds_stream_channel_capacity: 32,
            xds_max_streams_per_node: crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_NODE,
            xds_max_total_streams: crate::xds::admission::DEFAULT_XDS_MAX_TOTAL_STREAMS,
            xds_max_streams_per_namespace:
                crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_NAMESPACE,
            xds_max_streams_per_principal:
                crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_PRINCIPAL,
            xds_max_active_nodes: crate::xds::admission::DEFAULT_XDS_MAX_ACTIVE_NODES,
            xds_max_node_id_bytes: crate::xds::admission::DEFAULT_XDS_MAX_NODE_ID_BYTES,
            xds_first_request_timeout_seconds:
                crate::xds::admission::DEFAULT_XDS_FIRST_REQUEST_TIMEOUT_SECS,
            xds_allow_unbounded_stream_limits: false,
            mesh_ca_backend: "none".to_string(),
            mesh_spire_agent_socket: "/run/spire/sockets/agent.sock".to_string(),
            mesh_cert_ttl_seconds: 3600,
            mesh_workload_api_enabled: false,
            mesh_workload_api_socket_path:
                crate::identity::workload_api::DEFAULT_FERRUM_WORKLOAD_API_SOCKET.to_string(),
            mesh_workload_api_socket_mode: "0660".to_string(),
            mesh_workload_api_svid_ttl_seconds: 3600,
            mesh_jwt_svid_ttl_seconds: 300,
            mesh_jwt_key_lifetime_seconds: 0,
            mesh_workload_api_unix_identity_rules: Vec::new(),
            mesh_workload_api_max_connections:
                crate::identity::workload_api::admission::DEFAULT_MAX_CONNECTIONS,
            mesh_workload_api_max_connections_per_uid:
                crate::identity::workload_api::admission::DEFAULT_MAX_CONNECTIONS_PER_UID,
            mesh_workload_api_max_concurrent_streams:
                crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_STREAMS,
            mesh_workload_api_max_concurrent_rpcs:
                crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_RPCS,
            mesh_workload_api_max_concurrent_rpcs_per_uid:
                crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_RPCS_PER_UID,
            mesh_workload_api_initial_connection_timeout_seconds: 10,
            mesh_workload_api_idle_timeout_seconds: 900,
            mesh_workload_api_shutdown_grace_seconds: 10,
            mesh_config_protocol: "native".to_string(),
            mesh_file_config_path: None,
            mesh_trust_domain_aliases: Vec::new(),
            mesh_trusted_hbone_assertors: Vec::new(),
            mesh_unix_socket_allowed_roots: Vec::new(),
            mesh_unix_socket_allowed_uids: Vec::new(),
            mesh_unix_ingress_max_connections:
                crate::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS,
            mesh_egress_strip_baggage_keys: Vec::new(),
            mesh_outbound_traffic_policy: "allow_any".to_string(),
            mesh_outbound_registry_reject_status: 502,
            mesh_prometheus_metrics_enabled: false,
            mesh_sidecar_enforced: false,
            mesh_sidecar_enforced_dry_run: false,
            mesh_sidecar_identity_narrowing: true,
            mesh_config_authority_id: crate::modes::mesh::revision::DEFAULT_CONFIG_AUTHORITY_ID
                .to_string(),
            mesh_config_k8s_authority_id: String::new(),
            mesh_config_revision_adopt_secs:
                crate::modes::mesh::revision::DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS,
            mesh_egress_stream_enabled: false,
            mesh_egress_stream_allow_plaintext: false,
            mesh_peer_auth_live_reload_enabled: false,
            mesh_request_auth_require_exp: true,
            mesh_federation_poll_interval_seconds: 300,
            mesh_federation_poll_timeout_seconds: 30,
            mesh_federation_max_stale_seconds: 3600,
            mesh_federation_fail_open: false,
            mesh_remote_discovery_poll_interval_seconds: 0,
            mesh_remote_discovery_poll_timeout_seconds: 30,
            mesh_remote_discovery_max_stale_seconds: 300,
            mesh_remote_discovery_credentials: None,
            mesh_cluster_audience: None,
            mesh_locality_lb_strict: false,
            mesh_node_waypoint_idle_gc_interval_secs: 30,
            mesh_node_waypoint_pod_registry_dir: "/run/ferrum/node-waypoint-pods".to_string(),
            mesh_app_probe_max_connections:
                crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_CONNECTIONS,
            mesh_app_probe_max_connections_per_ip:
                crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_CONNECTIONS_PER_IP,
            mesh_app_probe_max_active_probes:
                crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_ACTIVE_PROBES,
            mesh_node_waypoint_relay_pod_uid: None,
            mesh_svid_rotation_drain_seconds: 0,
            mesh_policy_deny_log_capacity: crate::modes::mesh::policy_deny_log::DEFAULT_CAPACITY,
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            node_agent_admin_enabled: false,
            node_agent_hbone_redirect_port: ferrum_ebpf_common::INBOUND_HBONE_PORT,
            node_agent_cni_enabled: false,
            node_agent_cni_socket_path: "/var/run/ferrum/node-agent-cni.sock".to_string(),
            k8s_controller_enabled: false,
            k8s_pod_discovery_enabled: false,
            k8s_allow_selectorless_external_endpoints: false,
            k8s_controller_namespace: "ferrum".to_string(),
            k8s_node_locality_enabled: false,
            k8s_watch_namespaces: Vec::new(),
            k8s_kubeconfig_path: None,
            k8s_reconcile_debounce_ms: 500,
            k8s_full_sync_interval_secs: 300,
            k8s_watch_idle_relist_secs: K8S_WATCH_IDLE_RELIST_SECS_DEFAULT,
            k8s_watch_istio_crds: true,
            k8s_watch_mesh_config: true,
            k8s_watch_gateway_api_crds: true,
            k8s_trust_domain: "cluster.local".to_string(),
            k8s_cluster_domain: "cluster.local".to_string(),
            k8s_istio_root_namespace: "istio-system".to_string(),
            gateway_api_data_plane_service_namespace: None,
            gateway_api_data_plane_service_name: None,
            gateway_api_status_address: None,
            dp_grpc_tls_ca_cert_path: None,
            dp_grpc_tls_client_cert_path: None,
            dp_grpc_tls_client_key_path: None,
            dp_grpc_tls_no_verify: false,
            max_header_size_bytes: 32_768,
            max_single_header_size_bytes: 16_384,
            max_header_count: 100,
            max_proxy_hops: crate::proxy::hop_limit::DEFAULT_MAX_PROXY_HOPS,
            max_request_body_size_bytes: 10_485_760,
            max_response_body_size_bytes: 10_485_760,
            response_buffer_fallback_max_bytes:
                crate::proxy::response_buffer_budget::DEFAULT_BUFFERED_RESPONSE_FALLBACK_BYTES,
            response_buffer_max_total_bytes:
                crate::proxy::response_buffer_budget::DEFAULT_RESPONSE_BUFFER_TOTAL_BYTES,
            request_buffer_fallback_max_bytes:
                crate::proxy::response_buffer_budget::DEFAULT_BUFFERED_REQUEST_FALLBACK_BYTES,
            request_buffer_max_total_bytes:
                crate::proxy::response_buffer_budget::DEFAULT_REQUEST_BUFFER_TOTAL_BYTES,
            request_decode_max_total_bytes:
                crate::proxy::response_buffer_budget::DEFAULT_REQUEST_DECODE_TOTAL_BYTES,
            response_buffer_cutoff_bytes: 65_536,
            h2_coalesce_target_bytes: 131_072,
            response_coalesce_flush_ms: 0,
            max_url_length_bytes: 8_192,
            max_query_params: 100,
            max_grpc_recv_size_bytes: 4_194_304,
            max_websocket_frame_size_bytes: 16_777_216,
            websocket_write_buffer_size: 131_072, // 128 KB
            websocket_tunnel_mode: false,
            websocket_idle_timeout_seconds: 300,
            websocket_max_lifetime_seconds: 3_600,
            authenticated_stream_max_lifetime_seconds: 3_600,
            websocket_max_incomplete_message_frames: 1_024,
            websocket_max_incomplete_message_seconds: 60,
            websocket_permessage_deflate_max_message_bytes: 1_048_576,
            max_credentials_per_type: 2,
            http_header_read_timeout_seconds: 10,
            http_client_write_timeout_seconds: 60,
            frontend_tls_handshake_timeout_seconds: 10,
            dns_overrides: HashMap::new(),
            dns_resolver_address: None,
            dns_resolver_hosts_file: None,
            dns_order: None,
            dns_ttl_override: None,
            dns_min_ttl: 5,
            dns_stale_ttl: 3600,
            dns_error_ttl: 5,
            dns_cache_max_size: 10_000,
            dns_warmup_concurrency: 500,
            dns_slow_threshold_ms: None,
            dns_refresh_threshold_percent: 90,
            dns_failed_retry_interval: 10,
            dns_try_tcp_on_error: true,
            dns_num_concurrent_reqs: 3,
            dns_max_active_requests: 512,
            dns_max_concurrent_refreshes: 64,
            tls_ca_bundle_path: None,
            backend_tls_client_cert_path: None,
            backend_tls_client_key_path: None,
            gateway_svid_cert_path: None,
            gateway_svid_key_path: None,
            gateway_svid_trust_bundle_path: None,
            gateway_spiffe_id: None,
            frontend_tls_client_ca_bundle_path: None,
            admin_tls_ocsp_response_source: None,
            admin_tls_client_ca_bundle_path: None,
            tls_no_verify: false,
            admin_read_only: false,
            admin_audit_enabled: false,
            audit_retention_days: None,
            audit_retention_max_rows: Some(crate::admin::audit::AUDIT_RETENTION_MAX_ROWS_DEFAULT),
            admin_audit_pipeline: crate::admin::audit::AuditPipelineConfig::default(),
            admin_require_namespace_claim: false,
            gateway_listener_failure_fails_readiness: false,
            diagnostic_refs: crate::diagnostic_ref::DiagnosticRefMode::Off,
            diagnostic_ref_ttl_seconds: crate::diagnostic_ref::DEFAULT_TTL_SECONDS,
            diagnostic_ref_max_entries: crate::diagnostic_ref::DEFAULT_MAX_ENTRIES,
            diagnostic_ref_lookup_rate_per_second:
                crate::diagnostic_ref::DEFAULT_LOOKUP_RATE_PER_SECOND,
            diagnostic_ref_replica_tag: false,
            admin_tls_no_verify: false,
            stream_proxy_bind_address: "0.0.0.0".into(),
            stream_gateway_ref: None,
            dtls_cert_path: None,
            dtls_key_path: None,
            dtls_client_ca_cert_path: None,
            dtls_max_plaintext_bytes: 16_384,
            dtls_record_overhead_bytes: 64,
            enable_http3: false,
            http3_advertised_port: 0,
            http3_idle_timeout: 30,
            http3_max_streams: 1000,
            http3_stream_receive_window: crate::http3::config::H3_FRONTEND_STREAM_RECEIVE_WINDOW,
            http3_receive_window: crate::http3::config::H3_FRONTEND_RECEIVE_WINDOW,
            http3_send_window: crate::http3::config::H3_FRONTEND_SEND_WINDOW,
            http3_backend_stream_receive_window:
                crate::http3::config::H3_STREAM_RECEIVE_WINDOW_DEFAULT,
            http3_backend_receive_window: crate::http3::config::H3_RECEIVE_WINDOW_DEFAULT,
            http3_backend_send_window: crate::http3::config::H3_SEND_WINDOW_DEFAULT,
            http3_connections_per_backend: 4,
            http3_pool_idle_timeout_seconds: 120,
            http3_coalesce_min_bytes: crate::http3::config::H3_COALESCE_MAX_DEFAULT,
            http3_coalesce_max_bytes: crate::http3::config::H3_COALESCE_MAX_DEFAULT,
            http3_flush_interval_micros: 200,
            http3_request_body_channel_capacity: 32,
            http3_websocket_enabled: true,
            http3_connect_udp_enabled: false,
            http3_connect_udp_max_sessions: 256,
            http3_connect_udp_max_sessions_per_ip: 32,
            http3_connect_udp_idle_timeout_seconds: 120,
            http3_connect_udp_max_datagram_bytes:
                crate::http3::connect_udp::CONNECT_UDP_MAX_PAYLOAD_BYTES,
            h3_request_body_drain_ms: 50,
            http3_initial_mtu: 1500,
            http3_max_unvalidated_handshakes:
                crate::http3::address_validation::H3_MAX_UNVALIDATED_HANDSHAKES_DEFAULT,
            pool_warmup_enabled: true,
            pool_http1_direct: true,
            pool_warmup_concurrency: 500,
            pool_cleanup_interval_seconds: 30,
            backend_capability_refresh_interval_secs: 86_400,
            router_cache_max_entries: 0, // 0 = auto-scale based on proxy count
            tcp_idle_timeout_seconds: 300,
            tcp_half_close_max_wait_seconds: 300,
            stream_sni_plaintext_fallback: false,
            udp_max_sessions: 10_000,
            udp_cleanup_interval_seconds: 10,
            udp_recvmmsg_batch_size: 64,
            adaptive_buffer_enabled: true,
            adaptive_batch_limit_enabled: true,
            adaptive_buffer_ewma_alpha: 300,
            adaptive_buffer_min_size: 8_192,
            adaptive_buffer_max_size: 262_144,
            adaptive_buffer_default_size: 65_536,
            adaptive_batch_limit_default: 6_000,
            fips_mode: "off".into(),
            fips_required_provider: crate::fips::SUPPORTED_PROVIDER_ID.into(),
            tls_aead_backend: "auto".into(),
            tls_min_version: "1.2".into(),
            tls_max_version: "1.3".into(),
            tls_cipher_suites: None,
            tls_prefer_server_cipher_order: true,
            tls_curves: None,
            tls_session_cache_size: 4096,
            tls_max_material_size_bytes: DEFAULT_TLS_MAX_MATERIAL_SIZE_BYTES,
            tls_source_max_blocking_concurrency: DEFAULT_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY,
            tls_source_load_timeout_seconds: DEFAULT_TLS_SOURCE_LOAD_TIMEOUT_SECONDS,
            service_discovery_max_response_body_bytes:
                DEFAULT_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES,
            service_discovery_max_error_body_bytes: DEFAULT_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES,
            service_discovery_body_budget_bytes: DEFAULT_SERVICE_DISCOVERY_BODY_BUDGET_BYTES,
            service_discovery_max_stale_seconds: DEFAULT_SERVICE_DISCOVERY_MAX_STALE_SECONDS,
            service_discovery_stale_policy: crate::config::types::SdStalePolicy::Withdraw,
            service_discovery_allow_unbounded_stale: false,
            tls_cert_expiry_warning_days: 30,
            tls_crl_expiry_warning_days: 30,
            tls_inventory_snapshot_ttl_seconds: DEFAULT_SNAPSHOT_TTL_SECONDS,
            tls_early_data_methods: HashSet::new(),
            trusted_proxies: String::new(),
            backend_allow_ips: BackendEgressPolicy::unrestricted(),
            add_via_header: true,
            via_pseudonym: "ferrum-edge".into(),
            add_forwarded_header: false,
            real_ip_header: None,
            frontend_proxy_protocol_http: FrontendProxyProtocolMode::Off,
            frontend_proxy_protocol_https: FrontendProxyProtocolMode::Off,
            frontend_proxy_protocol_trusted_cidrs: String::new(),
            basic_auth_hmac_secret: None,
            datagram_proxy_protocol_secret: None,
            plugin_http_slow_threshold_ms: 1000,
            plugin_http_max_retries: 0,
            plugin_http_retry_delay_ms: 100,
            tls_crl_file_path: None,
            admin_allowed_cidrs: String::new(),
            metrics_allowed_cidrs: String::new(),
            metrics_bearer_token: None,
            admin_max_connections: 1024,
            admin_max_connections_per_ip: 0,
            admin_restore_max_body_size_mib: 100,
            admin_spec_max_body_size_mib: 25,
            admin_spec_external_refs_enabled: false,
            admin_spec_external_refs_file_root: String::new(),
            admin_spec_external_refs_allowed_origins: String::new(),
            admin_spec_external_refs_allow_http_origins: String::new(),
            admin_spec_external_refs_max_documents: 32,
            admin_spec_external_refs_max_document_bytes: 5_242_880,
            admin_spec_external_refs_max_aggregate_bytes: 20_971_520,
            admin_spec_external_refs_max_refs: 256,
            admin_spec_external_refs_max_uri_length: 2048,
            admin_spec_external_refs_max_redirects: 3,
            admin_spec_external_refs_max_nesting: 16,
            admin_spec_external_refs_connect_timeout_ms: 5000,
            admin_spec_external_refs_request_timeout_ms: 15_000,
            admin_spec_external_refs_total_timeout_ms: 60_000,
            admin_spec_external_ref_policy:
                crate::admin::api_specs::ExternalRefProcessPolicy::default(),
            admin_body_read_timeout_seconds: crate::admin::DEFAULT_ADMIN_BODY_READ_TIMEOUT_SECONDS,
            admin_http2_max_concurrent_streams:
                crate::admin::DEFAULT_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS,
            admin_http2_max_header_list_size_bytes:
                crate::admin::DEFAULT_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES,
            migrate_action: "up".into(),
            migrate_dry_run: false,
            auto_apply_plugin_migrations: false,
            worker_threads: None,
            blocking_threads: None,
            max_connections: 100_000,
            max_requests: 0,
            max_concurrent_requests_per_ip: 0,
            per_ip_ipv6_prefix: 64,
            per_ip_cleanup_interval_seconds: 60,
            max_concurrent_fault_delays: DEFAULT_MAX_CONCURRENT_FAULT_DELAYS,
            circuit_breaker_cache_max_entries: 10_000,
            pool_shard_amount: 0,
            status_counts_max_entries: 200,
            runtime_metrics_system_sample_interval_ms: 1000,
            runtime_metrics_window_1m_seconds: 60,
            runtime_metrics_window_5m_seconds: 300,
            runtime_metrics_log_counter_enabled: true,
            runtime_metrics_cache_ttl_ms: 1000,
            runtime_metrics_pool_tracking_enabled: true,
            runtime_metrics_status_tracking_enabled: true,
            tcp_listen_backlog: 2048,
            accept_threads: 0,
            frontend_h2_initial_stream_window_size:
                crate::proxy::FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE,
            frontend_h2_initial_connection_window_size:
                crate::proxy::FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE,
            frontend_h2_max_frame_size: crate::proxy::FRONTEND_H2_MAX_FRAME_SIZE,
            server_http2_max_concurrent_streams: 1000,
            server_http2_max_pending_accept_reset_streams: 64,
            server_http2_max_local_error_reset_streams: 256,
            websocket_max_connections: 20_000,
            websocket_max_connections_per_ip: 0,
            tcp_max_connections_per_ip: 256,
            udp_max_sessions_per_ip: 1024,
            overload_check_interval_ms: 1000,
            overload_fd_pressure_threshold: 0.80,
            overload_fd_critical_threshold: 0.95,
            overload_conn_pressure_threshold: 0.85,
            overload_conn_critical_threshold: 0.95,
            overload_req_pressure_threshold: 0.85,
            overload_req_critical_threshold: 0.95,
            overload_loop_warn_us: 10_000,
            overload_loop_critical_us: 500_000,
            shutdown_drain_seconds: 30,
            shutdown_predrain_seconds: 0,
            status_metrics_window_seconds: 30,
            tcp_fastopen_enabled: AutoBool::Auto,
            tcp_fastopen_queue_len: 256,
            ktls_enabled: AutoBool::Auto,
            io_uring_splice_enabled: AutoBool::Auto,
            udp_gso_enabled: AutoBool::Auto,
            udp_pktinfo_enabled: AutoBool::Auto,
            so_busy_poll_us: 0,
        }
    }
}

impl EnvConfig {
    /// Load configuration from environment variables and validate.
    ///
    /// When using external secret sources (`_FILE`, `_VAULT`, `_AWS`, `_GCP`,
    /// `_AZURE`), call `secrets::resolve_all_env_secrets()` before this method
    /// so that resolved values are available as plain env vars.
    pub fn from_env() -> Result<Self, String> {
        let conf = ConfFile::load()?;
        Self::from_env_with_conf(&conf)
    }

    /// Build config using values from the given conf file (takes precedence)
    /// with fallback to environment variables.
    pub fn from_env_with_conf(conf: &ConfFile) -> Result<Self, String> {
        let mode = OperatingMode::resolve(conf)?;

        // Mechanical env vars are declared in one place so parse/default semantics
        // stay consistent and malformed values fail loudly instead of silently
        // falling back to defaults.
        env_config! {
            conf = conf, mode = &mode;
            [core]
            dns_overrides: HashMap<String, String> = "FERRUM_DNS_OVERRIDES" => HashMap::new();
            namespace: String = "FERRUM_NAMESPACE" => "ferrum".to_string();
            log_level: String = "FERRUM_LOG_LEVEL" => "warn".to_string();
            log_buffer_capacity: usize = "FERRUM_LOG_BUFFER_CAPACITY" => crate::logging::LOG_BUFFER_CAPACITY_DEFAULT, clamp(crate::logging::LOG_BUFFER_CAPACITY_MIN, crate::logging::LOG_BUFFER_CAPACITY_MAX);
            log_buffer_bytes: usize = "FERRUM_LOG_BUFFER_BYTES" => crate::logging::LOG_BUFFER_BYTES_DEFAULT, clamp(crate::logging::LOG_BUFFER_BYTES_MIN, crate::logging::LOG_BUFFER_BYTES_MAX);
            log_max_record_bytes: usize = "FERRUM_LOG_MAX_RECORD_BYTES" => crate::logging::LOG_MAX_RECORD_BYTES_DEFAULT, clamp(crate::logging::LOG_MAX_RECORD_BYTES_MIN, crate::logging::LOG_MAX_RECORD_BYTES_MAX);
            log_shutdown_drain_timeout_ms: u64 = "FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS" => crate::logging::LOG_SHUTDOWN_DRAIN_TIMEOUT_MS_DEFAULT as u64, clamp(crate::logging::LOG_SHUTDOWN_DRAIN_TIMEOUT_MS_MIN as u64, crate::logging::LOG_SHUTDOWN_DRAIN_TIMEOUT_MS_MAX as u64);
            log_delivery_max_tasks: usize = "FERRUM_LOG_DELIVERY_MAX_TASKS" => crate::logging::LOG_DELIVERY_MAX_TASKS_DEFAULT, clamp(crate::logging::LOG_DELIVERY_MAX_TASKS_MIN, crate::logging::LOG_DELIVERY_MAX_TASKS_MAX);
            log_delivery_max_retained_bytes: usize = "FERRUM_LOG_DELIVERY_MAX_RETAINED_BYTES" => crate::plugins::utils::byte_budget::PROCESS_MAX_RETAINED_BYTES_DEFAULT, clamp(crate::plugins::utils::byte_budget::PROCESS_MAX_RETAINED_BYTES_MIN, crate::plugins::utils::byte_budget::PROCESS_MAX_RETAINED_BYTES_MAX);
            secret_refresh_interval_seconds: u64 = "FERRUM_SECRET_REFRESH_INTERVAL_SECONDS" => crate::tls::source::subscription::DEFAULT_SECRET_REFRESH_INTERVAL_SECS, clamp(1u64, 86_400u64);
            acme_auto_renew_enabled: bool = "FERRUM_ACME_AUTO_RENEW_ENABLED" => false;
            acme_renew_when_remaining_days: u64 = "FERRUM_ACME_RENEW_WHEN_REMAINING_DAYS" => 30u64, clamp(1u64, 365u64);
            acme_renew_check_interval_seconds: u64 = "FERRUM_ACME_RENEW_CHECK_INTERVAL_SECONDS" => 3600u64, clamp(60u64, 86_400u64);
            acme_renew_challenge_type: String = "FERRUM_ACME_RENEW_CHALLENGE_TYPE" => "http01".to_string();
            acme_renew_poll_timeout_seconds: u64 = "FERRUM_ACME_RENEW_POLL_TIMEOUT_SECONDS" => 60u64, clamp(1u64, 600u64);
            acme_dns01_hook_command: Option<String> = "FERRUM_ACME_DNS01_HOOK_COMMAND";
            acme_dns01_propagation_seconds: u64 = "FERRUM_ACME_DNS01_PROPAGATION_SECONDS" => 60u64, clamp(0u64, 3600u64);
            acme_renewal_lease_ttl_seconds: u64 = "FERRUM_ACME_RENEWAL_LEASE_TTL_SECONDS" => 900u64, clamp(60u64, 7_200u64);
            enable_streaming_latency_tracking: bool = "FERRUM_ENABLE_STREAMING_LATENCY_TRACKING" => false;
        }
        let log_buffer_bytes = log_buffer_bytes.max(log_max_record_bytes);

        env_config! {
            conf = conf, mode = &mode;
            [proxy]
            proxy_http_port: u16 = "FERRUM_PROXY_HTTP_PORT" => 8000u16;
            proxy_https_port: u16 = "FERRUM_PROXY_HTTPS_PORT" => 8443u16;
            compression_gzip_enabled: bool = "FERRUM_COMPRESSION_GZIP_ENABLED" => true;
            compression_brotli_enabled: bool = "FERRUM_COMPRESSION_BROTLI_ENABLED" => true;
            frontend_tls_cert_path: Option<String> = "FERRUM_FRONTEND_TLS_CERT_PATH";
            frontend_tls_key_path: Option<String> = "FERRUM_FRONTEND_TLS_KEY_PATH";
            frontend_tls_live_reload_enabled: bool = "FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED" => false;
            frontend_tls_watch_interval_seconds: u64 = "FERRUM_FRONTEND_TLS_WATCH_INTERVAL_SECONDS" => 30u64, clamp(1u64, 3600u64);
            backend_tls_live_reload_enabled: bool = "FERRUM_BACKEND_TLS_LIVE_RELOAD_ENABLED" => true;
            backend_tls_watch_interval_seconds: u64 = "FERRUM_BACKEND_TLS_WATCH_INTERVAL_SECONDS" => 30u64, clamp(1u64, 3600u64);
            proxy_bind_address: String = "FERRUM_PROXY_BIND_ADDRESS" => "0.0.0.0".to_string();
        }

        env_config! {
            conf = conf, mode = &mode;
            [admin]
            admin_http_port: u16 = "FERRUM_ADMIN_HTTP_PORT" => 9000u16;
            admin_https_port: u16 = "FERRUM_ADMIN_HTTPS_PORT" => 9443u16;
            admin_tls_cert_path: Option<String> = "FERRUM_ADMIN_TLS_CERT_PATH";
            admin_tls_key_path: Option<String> = "FERRUM_ADMIN_TLS_KEY_PATH";
            admin_bind_address: String = "FERRUM_ADMIN_BIND_ADDRESS" => "127.0.0.1".to_string();
            allow_insecure_admin_http: bool = "FERRUM_ALLOW_INSECURE_ADMIN_HTTP" => false;
            admin_jwt_secret: Option<String> = "FERRUM_ADMIN_JWT_SECRET"
                => required_for(["database", "cp"]) min_len(crate::config::types::MIN_JWT_SECRET_LENGTH);
            admin_jwt_viewer_secret: Option<String> = "FERRUM_ADMIN_JWT_VIEWER_SECRET";
            admin_jwt_viewer_namespaces: Option<String> = "FERRUM_ADMIN_JWT_VIEWER_NAMESPACES";
            admin_config_export_fingerprint_secret: Option<String> = "FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET";
            admin_jwt_issuer: String = "FERRUM_ADMIN_JWT_ISSUER" => "ferrum-edge".to_string();
            admin_jwt_max_ttl: u64 = "FERRUM_ADMIN_JWT_MAX_TTL" => 3600u64;
            admin_jwt_audience: Option<String> = "FERRUM_ADMIN_JWT_AUDIENCE";
            admin_audit_enabled: bool = "FERRUM_ADMIN_AUDIT_ENABLED" => false;
            audit_retention_days: Option<u64> = "FERRUM_AUDIT_RETENTION_DAYS";
            audit_retention_max_rows: u64 = "FERRUM_AUDIT_RETENTION_MAX_ROWS"
                => crate::admin::audit::AUDIT_RETENTION_MAX_ROWS_DEFAULT;
            admin_audit_spool_dir: String = "FERRUM_ADMIN_AUDIT_SPOOL_DIR"
                => crate::admin::audit::AUDIT_SPOOL_DIR_DEFAULT.to_string();
            admin_audit_unavailable_policy: String = "FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY"
                => crate::admin::audit::AuditUnavailablePolicy::FailOpen.as_str().to_string();
            admin_audit_queue_capacity: usize = "FERRUM_ADMIN_AUDIT_QUEUE_CAPACITY"
                => crate::admin::audit::AUDIT_QUEUE_CAPACITY_DEFAULT;
            admin_audit_spool_max_records: u64 = "FERRUM_ADMIN_AUDIT_SPOOL_MAX_RECORDS"
                => crate::admin::audit::AUDIT_SPOOL_MAX_RECORDS_DEFAULT;
            admin_audit_retained_max_records: u64 = "FERRUM_ADMIN_AUDIT_RETAINED_MAX_RECORDS"
                => crate::admin::audit::AUDIT_RETAINED_MAX_RECORDS_DEFAULT;
            admin_audit_max_delivery_attempts: u32 = "FERRUM_ADMIN_AUDIT_MAX_DELIVERY_ATTEMPTS"
                => crate::admin::audit::AUDIT_MAX_DELIVERY_ATTEMPTS_DEFAULT;
            admin_audit_local_retention_max_records: u64
                = "FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_RECORDS"
                => crate::admin::audit::AUDIT_LOCAL_RETENTION_MAX_RECORDS_DEFAULT;
            admin_audit_local_retention_max_bytes: u64
                = "FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_BYTES"
                => crate::admin::audit::AUDIT_LOCAL_RETENTION_MAX_BYTES_DEFAULT;
            admin_require_namespace_claim: bool = "FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM" => false;
            gateway_listener_failure_fails_readiness: bool
                = "FERRUM_GATEWAY_LISTENER_FAILURE_FAILS_READINESS" => false;
        }

        env_config! {
            conf = conf, mode = &mode;
            [diagnostics]
            diagnostic_refs: String = "FERRUM_DIAGNOSTIC_REFS" => "off".to_string();
            diagnostic_ref_ttl_seconds: u64 = "FERRUM_DIAGNOSTIC_REF_TTL_SECONDS"
                => crate::diagnostic_ref::DEFAULT_TTL_SECONDS,
                clamp(
                    crate::diagnostic_ref::MIN_TTL_SECONDS,
                    crate::diagnostic_ref::MAX_TTL_SECONDS
                );
            diagnostic_ref_max_entries: usize = "FERRUM_DIAGNOSTIC_REF_MAX_ENTRIES"
                => crate::diagnostic_ref::DEFAULT_MAX_ENTRIES,
                clamp(
                    crate::diagnostic_ref::MIN_MAX_ENTRIES,
                    crate::diagnostic_ref::MAX_MAX_ENTRIES
                );
            diagnostic_ref_lookup_rate_per_second: u32
                = "FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND"
                => crate::diagnostic_ref::DEFAULT_LOOKUP_RATE_PER_SECOND,
                clamp(
                    crate::diagnostic_ref::MIN_LOOKUP_RATE_PER_SECOND,
                    crate::diagnostic_ref::MAX_LOOKUP_RATE_PER_SECOND
                );
            diagnostic_ref_replica_tag: bool = "FERRUM_DIAGNOSTIC_REF_REPLICA_TAG" => false;
        }
        // Unknown values fail closed: a typo must neither disable nor widen
        // which responses carry a diagnostic reference.
        let diagnostic_refs = crate::diagnostic_ref::DiagnosticRefMode::parse(&diagnostic_refs)?;
        // Durable HTTPS-intent signal: the inherited default `9443` alone is not
        // an operator request. Capture whether the port key was actually present
        // so node-agent / shared planners can fail closed on explicit incomplete
        // TLS without breaking raw HTTP-only defaults (issue #3704).
        let admin_https_port_configured = resolve_var(conf, "FERRUM_ADMIN_HTTPS_PORT").is_some();
        let audit_retention_policy = crate::admin::audit::AuditRetentionPolicy::from_parts(
            audit_retention_days,
            Some(audit_retention_max_rows),
        )?;
        let audit_retention_days = audit_retention_policy.retention_days;
        let audit_retention_max_rows = audit_retention_policy.max_rows_per_namespace;
        // An empty spool directory explicitly opts out of durable delivery.
        // `AuditPipelineConfig::validate` rejects that combination under
        // `fail_closed`, so opting out can never silently weaken a deployment
        // that asked to fail closed.
        let admin_audit_spool_dir = {
            let trimmed = admin_audit_spool_dir.trim();
            (!trimmed.is_empty()).then(|| std::path::PathBuf::from(trimmed))
        };
        let admin_audit_unavailable_policy =
            crate::admin::audit::AuditUnavailablePolicy::parse(&admin_audit_unavailable_policy)?;

        env_config! {
            conf = conf, mode = &mode;
            [database]
            db_type: Option<String> = "FERRUM_DB_TYPE";
            db_url: Option<String> = "FERRUM_DB_URL";
            db_poll_interval: u64 = "FERRUM_DB_POLL_INTERVAL" => 30u64, max(1u64);
            db_rejected_delta_backoff_initial_seconds: u64 = "FERRUM_DB_REJECTED_DELTA_BACKOFF_INITIAL_SECONDS" => 1u64, clamp(1u64, 3600u64);
            db_rejected_delta_backoff_max_seconds: u64 = "FERRUM_DB_REJECTED_DELTA_BACKOFF_MAX_SECONDS" => 30u64, clamp(1u64, 3600u64);
            db_rejected_delta_full_reload_threshold: u64 = "FERRUM_DB_REJECTED_DELTA_FULL_RELOAD_THRESHOLD" => 3u64, max(1u64);
            db_tls_mode: Option<DbTlsMode> = "FERRUM_DB_TLS_MODE";
            db_tls_ca_cert_path: Option<String> = "FERRUM_DB_TLS_CA_CERT_PATH";
            db_tls_client_cert_path: Option<String> = "FERRUM_DB_TLS_CLIENT_CERT_PATH";
            db_tls_client_key_path: Option<String> = "FERRUM_DB_TLS_CLIENT_KEY_PATH";
            db_tls_live_reload_enabled: bool = "FERRUM_DB_TLS_LIVE_RELOAD_ENABLED" => false;
            db_tls_watch_interval_seconds: u64 = "FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS" => 30u64, clamp(1u64, 3600u64);
            file_config_path: Option<String> = "FERRUM_FILE_CONFIG_PATH";
            db_config_backup_path: Option<String> = "FERRUM_DB_CONFIG_BACKUP_PATH";
            db_failover_allow_writes: bool = "FERRUM_DB_FAILOVER_ALLOW_WRITES" => false;
            db_read_replica_url: Option<String> = "FERRUM_DB_READ_REPLICA_URL";
            db_slow_query_threshold_ms: Option<u64> = "FERRUM_DB_SLOW_QUERY_THRESHOLD_MS";
            db_full_load_page_size: u64 = "FERRUM_DB_FULL_LOAD_PAGE_SIZE" => 10_000u64, clamp(100u64, 100_000u64);
            db_pool_max_connections: u32 = "FERRUM_DB_POOL_MAX_CONNECTIONS" => 32u32, max(1u32);
            db_pool_min_connections: u32 = "FERRUM_DB_POOL_MIN_CONNECTIONS" => 1u32;
            db_pool_acquire_timeout_seconds: u64 = "FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS" => 30u64;
            db_pool_idle_timeout_seconds: u64 = "FERRUM_DB_POOL_IDLE_TIMEOUT_SECONDS" => 600u64;
            db_pool_max_lifetime_seconds: u64 = "FERRUM_DB_POOL_MAX_LIFETIME_SECONDS" => 300u64;
            db_pool_connect_timeout_seconds: u64 = "FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS" => 10u64;
            db_pool_statement_timeout_seconds: u64 = "FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS" => 30u64;
            mongo_database: String = "FERRUM_MONGO_DATABASE" => "ferrum".to_string();
            mongo_app_name: Option<String> = "FERRUM_MONGO_APP_NAME";
            mongo_replica_set: Option<String> = "FERRUM_MONGO_REPLICA_SET";
            mongo_auth_mechanism: Option<String> = "FERRUM_MONGO_AUTH_MECHANISM";
            mongo_change_stream_enabled: bool = "FERRUM_MONGO_CHANGE_STREAM_ENABLED" => false;
            mongo_change_stream_debounce_ms: u64 = "FERRUM_MONGO_CHANGE_STREAM_DEBOUNCE_MS" => 250u64, clamp(10u64, 60_000u64);
            mongo_change_stream_max_backoff_seconds: u64 = "FERRUM_MONGO_CHANGE_STREAM_MAX_BACKOFF_SECONDS" => 30u64, clamp(1u64, 3600u64);
            mongo_server_selection_timeout_seconds: Option<u64> = "FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS";
            mongo_connect_timeout_seconds: Option<u64> = "FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS";
        }
        // Durable audit pipeline (issue #2421). Built here because every
        // durable record is bound to a non-secret audit-destination identity
        // derived from the backend type, the namespace, and a digest of the
        // *redacted* connection URL, so a reconfigured gateway can never replay
        // another deployment's audit evidence into the wrong database. The
        // connection secret itself is neither stored nor logged.
        let admin_audit_pipeline = crate::admin::audit::AuditPipelineConfig {
            enabled: admin_audit_enabled,
            spool_dir: admin_audit_spool_dir,
            policy: admin_audit_unavailable_policy,
            destination: crate::admin::audit::audit_destination_identity(
                db_type.as_deref(),
                db_url.as_deref(),
                &namespace,
            ),
            queue_capacity: admin_audit_queue_capacity,
            spool_max_records: admin_audit_spool_max_records,
            retained_max_records: admin_audit_retained_max_records,
            max_delivery_attempts: admin_audit_max_delivery_attempts,
            // Resolved from `FERRUM_ADMIN_AUDIT_FALLBACK_PATH` at first write,
            // like the backup fallback file it sits beside.
            local_retention_dir: None,
            local_retention: crate::admin::audit::LocalAuditRetentionBounds {
                max_records: admin_audit_local_retention_max_records,
                max_bytes: admin_audit_local_retention_max_bytes,
            },
        };
        admin_audit_pipeline.validate()?;
        if resolve_var(conf, "FERRUM_DB_POLL_INTERVAL")
            .as_deref()
            .is_some_and(|raw| raw.trim() == "0")
        {
            tracing::warn!(
                "{} is clamped to 1 second; set a positive interval to avoid this implicit floor",
                crate::secrets::report_env_assignment("FERRUM_DB_POLL_INTERVAL", "0")
            );
        }
        let db_rejected_delta_backoff_max_seconds = if db_rejected_delta_backoff_max_seconds
            < db_rejected_delta_backoff_initial_seconds
        {
            tracing::warn!(
                configured_initial = %crate::startup::sanitize_startup_cause(
                    crate::startup::quoted_config_value(
                        "FERRUM_DB_REJECTED_DELTA_BACKOFF_INITIAL_SECONDS",
                        &db_rejected_delta_backoff_initial_seconds.to_string()
                    ),
                    &[]
                ),
                configured_max = %crate::startup::sanitize_startup_cause(
                    crate::startup::quoted_config_value(
                        "FERRUM_DB_REJECTED_DELTA_BACKOFF_MAX_SECONDS",
                        &db_rejected_delta_backoff_max_seconds.to_string()
                    ),
                    &[]
                ),
                "FERRUM_DB_REJECTED_DELTA_BACKOFF_MAX_SECONDS is below the initial backoff; clamped to the initial value"
            );
            db_rejected_delta_backoff_initial_seconds
        } else {
            db_rejected_delta_backoff_max_seconds
        };
        // Clamp statement timeout at parse time so the warning fires once at
        // startup instead of on every new database connection.
        const MAX_STATEMENT_TIMEOUT_SECONDS: u64 = 3600;
        let db_pool_statement_timeout_seconds =
            if db_pool_statement_timeout_seconds > MAX_STATEMENT_TIMEOUT_SECONDS {
                tracing::warn!(
                    configured = %crate::startup::sanitize_startup_cause(
                        crate::startup::quoted_config_value(
                            "FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS",
                            &db_pool_statement_timeout_seconds.to_string()
                        ),
                        &[]
                    ),
                    clamped = MAX_STATEMENT_TIMEOUT_SECONDS,
                    max = MAX_STATEMENT_TIMEOUT_SECONDS,
                    "FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS exceeds maximum, clamped"
                );
                MAX_STATEMENT_TIMEOUT_SECONDS
            } else {
                db_pool_statement_timeout_seconds
            };

        env_config! {
            conf = conf, mode = &mode;
            [cp_dp]
            // Mesh mode also requires this secret unless the localized `file`
            // config protocol is active — that conditional check lives in
            // `EnvConfig::validate()`'s Mesh arm (the macro cannot see
            // FERRUM_MESH_CONFIG_PROTOCOL).
            // Presence is mode- AND credential-conditional (advisory
            // GHSA-3f2j-wwqw-grmg): a CP configured with a namespace-bound
            // trust bundle, and a DP/mesh node presenting an externally issued
            // token file, both hold no shared secret at all. The requirement
            // and the minimum length are enforced together in
            // `EnvConfig::validate()`, which can see those settings; the macro
            // cannot.
            cp_dp_grpc_jwt_secret: Option<String> = "FERRUM_CP_DP_GRPC_JWT_SECRET";
            cp_dp_grpc_jwt_issuer: String = "FERRUM_CP_DP_GRPC_JWT_ISSUER" => "ferrum-edge-cp-dp".to_string();
            cp_dp_grpc_trust_bundle_path: Option<String> = "FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH";
            // Bounded stale-verifier retention (issue #3813). Nonzero by
            // default: retaining an unrevalidatable verifier forever is opt-in,
            // never the silent default.
            cp_dp_trust_max_stale_seconds: u64 = "FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS" => 900u64;
            cp_dp_trust_allow_unbounded_stale: bool = "FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE" => false;
            cp_dp_grpc_jwt_key_id: Option<String> = "FERRUM_CP_DP_GRPC_JWT_KEY_ID";
            dp_cp_grpc_token_file: Option<String> = "FERRUM_DP_CP_GRPC_TOKEN_FILE";
            dp_cp_grpc_urls: Vec<String> = "FERRUM_DP_CP_GRPC_URLS" => Vec::new();
            dp_cp_failover_primary_retry_secs: u64 = "FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS" => 300u64;
            // Bounded last-known-good config age (issue #3726). Nonzero by
            // default: an unbounded window is opt-in, never the silent default.
            dp_config_max_stale_seconds: u64 = "FERRUM_DP_CONFIG_MAX_STALE_SECONDS" => 3600u64;
            dp_config_stale_action: String = "FERRUM_DP_CONFIG_STALE_ACTION" => "fail_closed".to_string();
            cp_dp_grpc_allow_plaintext: bool = "FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT" => false;
            cp_grpc_tls_cert_path: Option<String> = "FERRUM_CP_GRPC_TLS_CERT_PATH";
            cp_grpc_tls_key_path: Option<String> = "FERRUM_CP_GRPC_TLS_KEY_PATH";
            cp_grpc_tls_client_ca_path: Option<String> = "FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH";
            cp_grpc_max_connections: usize = "FERRUM_CP_GRPC_MAX_CONNECTIONS" => 1024usize;
            cp_grpc_max_connections_per_ip: usize = "FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP" => 64usize;
            cp_grpc_max_stream_lifetime_seconds: u64 = "FERRUM_CP_GRPC_MAX_STREAM_LIFETIME_SECONDS" => crate::grpc::auth::DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS;
            cp_broadcast_channel_capacity: usize = "FERRUM_CP_BROADCAST_CHANNEL_CAPACITY" => 128usize;
            cp_namespaces: Vec<String> = "FERRUM_CP_NAMESPACES" => Vec::new();
            cp_require_namespace_claim: bool = "FERRUM_CP_REQUIRE_NAMESPACE_CLAIM" => false;
            xds_enabled: bool = "FERRUM_XDS_ENABLED" => false;
            xds_stream_channel_capacity: usize = "FERRUM_XDS_STREAM_CHANNEL_CAPACITY" => 32usize;
            xds_max_streams_per_node: usize = "FERRUM_XDS_MAX_STREAMS_PER_NODE" => crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_NODE;
            xds_max_total_streams: usize = "FERRUM_XDS_MAX_TOTAL_STREAMS" => crate::xds::admission::DEFAULT_XDS_MAX_TOTAL_STREAMS;
            xds_max_streams_per_namespace: usize = "FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE" => crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_NAMESPACE;
            xds_max_streams_per_principal: usize = "FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL" => crate::xds::admission::DEFAULT_XDS_MAX_STREAMS_PER_PRINCIPAL;
            xds_max_active_nodes: usize = "FERRUM_XDS_MAX_ACTIVE_NODES" => crate::xds::admission::DEFAULT_XDS_MAX_ACTIVE_NODES;
            xds_max_node_id_bytes: usize = "FERRUM_XDS_MAX_NODE_ID_BYTES" => crate::xds::admission::DEFAULT_XDS_MAX_NODE_ID_BYTES;
            xds_first_request_timeout_seconds: u64 = "FERRUM_XDS_FIRST_REQUEST_TIMEOUT_SECONDS" => crate::xds::admission::DEFAULT_XDS_FIRST_REQUEST_TIMEOUT_SECS;
            xds_allow_unbounded_stream_limits: bool = "FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS" => false;
            mesh_ca_backend: String = "FERRUM_MESH_CA_BACKEND" => "none".to_string();
            mesh_spire_agent_socket: String = "FERRUM_MESH_SPIRE_AGENT_SOCKET" => "/run/spire/sockets/agent.sock".to_string();
            mesh_cert_ttl_seconds: u64 = "FERRUM_MESH_CERT_TTL_SECONDS" => 3600u64;
            mesh_workload_api_enabled: bool = "FERRUM_MESH_WORKLOAD_API_ENABLED" => false;
            mesh_workload_api_socket_path: String = "FERRUM_MESH_WORKLOAD_API_SOCKET_PATH" => crate::identity::workload_api::DEFAULT_FERRUM_WORKLOAD_API_SOCKET.to_string();
            mesh_workload_api_socket_mode: String = "FERRUM_MESH_WORKLOAD_API_SOCKET_MODE" => "0660".to_string();
            mesh_workload_api_svid_ttl_seconds: u64 = "FERRUM_MESH_WORKLOAD_API_SVID_TTL_SECONDS" => 3600u64;
            mesh_jwt_svid_ttl_seconds: u64 = "FERRUM_MESH_JWT_SVID_TTL_SECONDS" => 300u64;
            mesh_jwt_key_lifetime_seconds: u64 = "FERRUM_MESH_JWT_KEY_LIFETIME_SECONDS" => 0u64;
            mesh_workload_api_unix_identity_rules: Vec<String> = "FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES" => Vec::new();
            mesh_workload_api_max_connections: usize = "FERRUM_MESH_WORKLOAD_API_MAX_CONNECTIONS" => crate::identity::workload_api::admission::DEFAULT_MAX_CONNECTIONS;
            mesh_workload_api_max_connections_per_uid: usize = "FERRUM_MESH_WORKLOAD_API_MAX_CONNECTIONS_PER_UID" => crate::identity::workload_api::admission::DEFAULT_MAX_CONNECTIONS_PER_UID;
            mesh_workload_api_max_concurrent_streams: u32 = "FERRUM_MESH_WORKLOAD_API_MAX_CONCURRENT_STREAMS" => crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_STREAMS;
            mesh_workload_api_max_concurrent_rpcs: usize = "FERRUM_MESH_WORKLOAD_API_MAX_CONCURRENT_RPCS" => crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_RPCS;
            mesh_workload_api_max_concurrent_rpcs_per_uid: usize = "FERRUM_MESH_WORKLOAD_API_MAX_CONCURRENT_RPCS_PER_UID" => crate::identity::workload_api::admission::DEFAULT_MAX_CONCURRENT_RPCS_PER_UID;
            mesh_workload_api_initial_connection_timeout_seconds: u64 = "FERRUM_MESH_WORKLOAD_API_INITIAL_CONNECTION_TIMEOUT_SECONDS" => 10u64;
            mesh_workload_api_idle_timeout_seconds: u64 = "FERRUM_MESH_WORKLOAD_API_IDLE_TIMEOUT_SECONDS" => 900u64;
            mesh_workload_api_shutdown_grace_seconds: u64 = "FERRUM_MESH_WORKLOAD_API_SHUTDOWN_GRACE_SECONDS" => 10u64;
            mesh_config_protocol: String = "FERRUM_MESH_CONFIG_PROTOCOL" => "native".to_string();
            mesh_file_config_path: Option<String> = "FERRUM_MESH_FILE_CONFIG_PATH";
            mesh_trust_domain_aliases: Vec<String> = "FERRUM_MESH_TRUST_DOMAIN_ALIASES" => Vec::new();
            mesh_trusted_hbone_assertors: Vec<String> = "FERRUM_MESH_TRUSTED_HBONE_ASSERTORS" => Vec::new();
            mesh_unix_socket_allowed_roots: Vec<String> = "FERRUM_MESH_UNIX_SOCKET_ALLOWED_ROOTS" => Vec::new();
            mesh_unix_socket_allowed_uids: Vec<u32> = "FERRUM_MESH_UNIX_SOCKET_ALLOWED_UIDS" => Vec::new();
            mesh_unix_ingress_max_connections: u32 = "FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS" => crate::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS;
            mesh_egress_strip_baggage_keys: Vec<String> = "FERRUM_MESH_EGRESS_STRIP_BAGGAGE_KEYS" => Vec::new();
            mesh_outbound_traffic_policy: String = "FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY" => "allow_any".to_string();
            mesh_outbound_registry_reject_status: u16 = "FERRUM_MESH_OUTBOUND_REGISTRY_REJECT_STATUS" => 502u16;
            mesh_prometheus_metrics_enabled: bool = "FERRUM_MESH_PROMETHEUS_METRICS_ENABLED" => false;
            mesh_sidecar_enforced: bool = "FERRUM_MESH_SIDECAR_ENFORCED" => false;
            mesh_sidecar_enforced_dry_run: bool = "FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN" => false;
            mesh_sidecar_identity_narrowing: bool = "FERRUM_MESH_SIDECAR_IDENTITY_NARROWING" => true;
            mesh_config_authority_id: String = "FERRUM_MESH_CONFIG_AUTHORITY_ID" => crate::modes::mesh::revision::DEFAULT_CONFIG_AUTHORITY_ID.to_string();
            mesh_config_k8s_authority_id: String = "FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID" => String::new();
            mesh_config_revision_adopt_secs: u64 = "FERRUM_MESH_CONFIG_REVISION_ADOPT_SECS" => crate::modes::mesh::revision::DEFAULT_FOREIGN_AUTHORITY_ADOPT_SECS;
            mesh_egress_stream_enabled: bool = "FERRUM_MESH_EGRESS_STREAM_ENABLED" => false;
            mesh_egress_stream_allow_plaintext: bool = "FERRUM_MESH_EGRESS_STREAM_ALLOW_PLAINTEXT" => false;
            mesh_peer_auth_live_reload_enabled: bool = "FERRUM_MESH_PEER_AUTH_LIVE_RELOAD_ENABLED" => false;
            mesh_request_auth_require_exp: bool = "FERRUM_MESH_REQUEST_AUTH_REQUIRE_EXP" => true;
            mesh_federation_poll_interval_seconds: u64 = "FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS" => 300u64;
            mesh_federation_poll_timeout_seconds: u64 = "FERRUM_MESH_FEDERATION_POLL_TIMEOUT_SECONDS" => 30u64;
            mesh_federation_max_stale_seconds: u64 = "FERRUM_MESH_FEDERATION_MAX_STALE_SECONDS" => 3600u64;
            mesh_federation_fail_open: bool = "FERRUM_MESH_FEDERATION_FAIL_OPEN" => false;
            mesh_remote_discovery_poll_interval_seconds: u64 = "FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS" => 0u64;
            mesh_remote_discovery_poll_timeout_seconds: u64 = "FERRUM_MESH_REMOTE_DISCOVERY_POLL_TIMEOUT_SECONDS" => 30u64;
            mesh_remote_discovery_max_stale_seconds: u64 = "FERRUM_MESH_REMOTE_DISCOVERY_MAX_STALE_SECONDS" => 300u64;
            mesh_remote_discovery_credentials: Option<String> = "FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS";
            mesh_cluster_audience: Option<String> = "FERRUM_MESH_CLUSTER_AUDIENCE";
            mesh_locality_lb_strict: bool = "FERRUM_MESH_LOCALITY_LB_STRICT" => false;
            mesh_node_waypoint_idle_gc_interval_secs: u64 = "FERRUM_MESH_NODE_WAYPOINT_IDLE_GC_INTERVAL_SECS" => 30u64;
            mesh_node_waypoint_pod_registry_dir: String = "FERRUM_MESH_NODE_WAYPOINT_POD_REGISTRY_DIR" => "/run/ferrum/node-waypoint-pods".to_string();
            mesh_app_probe_max_connections: usize = "FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS" => crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_CONNECTIONS;
            mesh_app_probe_max_connections_per_ip: usize = "FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS_PER_IP" => crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_CONNECTIONS_PER_IP;
            mesh_app_probe_max_active_probes: usize = "FERRUM_MESH_APP_PROBE_MAX_ACTIVE_PROBES" => crate::modes::mesh::app_probe::DEFAULT_APP_PROBE_MAX_ACTIVE_PROBES;
            mesh_node_waypoint_relay_pod_uid: Option<String> = "FERRUM_MESH_NODE_WAYPOINT_RELAY_POD_UID";
            mesh_svid_rotation_drain_seconds: u64 = "FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS" => 0u64;
            mesh_policy_deny_log_capacity: usize = "FERRUM_MESH_POLICY_DENY_LOG_CAPACITY" => crate::modes::mesh::policy_deny_log::DEFAULT_CAPACITY;
            node_agent_proxy_mode: NodeAgentProxyMode = "FERRUM_NODE_AGENT_PROXY_MODE" => NodeAgentProxyMode::LocalPod;
            node_agent_admin_enabled: bool = "FERRUM_NODE_AGENT_ADMIN_ENABLED" => false;
            node_agent_hbone_redirect_port: u16 = "FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT" => ferrum_ebpf_common::INBOUND_HBONE_PORT;
            node_agent_cni_enabled: bool = "FERRUM_NODE_AGENT_CNI_ENABLED" => false;
            node_agent_cni_socket_path: String = "FERRUM_NODE_AGENT_CNI_SOCKET_PATH" => "/var/run/ferrum/node-agent-cni.sock".to_string();
            k8s_controller_namespace: String = "FERRUM_K8S_CONTROLLER_NAMESPACE" => namespace.clone();
            k8s_node_locality_enabled: bool = "FERRUM_K8S_NODE_LOCALITY_ENABLED" => false;
            k8s_allow_selectorless_external_endpoints: bool = "FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS" => false;
            k8s_watch_namespaces: Vec<String> = "FERRUM_K8S_WATCH_NAMESPACES" => Vec::new();
            k8s_kubeconfig_path: Option<String> = "FERRUM_K8S_KUBECONFIG_PATH";
            k8s_reconcile_debounce_ms: u64 = "FERRUM_K8S_RECONCILE_DEBOUNCE_MS" => 500u64;
            k8s_full_sync_interval_secs: u64 = "FERRUM_K8S_FULL_SYNC_INTERVAL_SECS" => 300u64;
            k8s_watch_idle_relist_secs: u64 = "FERRUM_K8S_WATCH_IDLE_RELIST_SECS" => K8S_WATCH_IDLE_RELIST_SECS_DEFAULT, clamp(K8S_WATCH_IDLE_RELIST_SECS_MIN, K8S_WATCH_IDLE_RELIST_SECS_MAX);
            k8s_watch_istio_crds: bool = "FERRUM_K8S_WATCH_ISTIO_CRDS" => true;
            k8s_watch_mesh_config: bool = "FERRUM_K8S_WATCH_MESH_CONFIG" => true;
            k8s_watch_gateway_api_crds: bool = "FERRUM_K8S_WATCH_GATEWAY_API_CRDS" => true;
            k8s_trust_domain: String = "FERRUM_K8S_TRUST_DOMAIN" => "cluster.local".to_string();
            k8s_cluster_domain: String = "FERRUM_K8S_CLUSTER_DOMAIN" => "cluster.local".to_string();
            k8s_istio_root_namespace: String = "FERRUM_K8S_ISTIO_ROOT_NAMESPACE" => "istio-system".to_string();
            gateway_api_data_plane_service_namespace: Option<String> = "FERRUM_GATEWAY_API_DATA_PLANE_SERVICE_NAMESPACE";
            gateway_api_data_plane_service_name: Option<String> = "FERRUM_GATEWAY_API_DATA_PLANE_SERVICE_NAME";
            gateway_api_status_address: Option<String> = "FERRUM_GATEWAY_API_STATUS_ADDRESS";
            dp_grpc_tls_ca_cert_path: Option<String> = "FERRUM_DP_GRPC_TLS_CA_CERT_PATH";
            dp_grpc_tls_client_cert_path: Option<String> = "FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH";
            dp_grpc_tls_client_key_path: Option<String> = "FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH";
            dp_grpc_tls_no_verify: bool = "FERRUM_DP_GRPC_TLS_NO_VERIFY" => false;
        }

        // T2-B: `FERRUM_K8S_CONTROLLER_ENABLED` and
        // `FERRUM_K8S_POD_DISCOVERY_ENABLED` default to `true` when the
        // process is running inside a Kubernetes pod (detected via
        // `KUBERNETES_SERVICE_HOST`). Outside a pod the historic `false`
        // default applies. Explicit `false` from the operator (env var or
        // ferrum.conf) always wins, so pod-side opt-out remains one
        // setting away. See `resolve_in_cluster_default_bool` for the
        // contract.
        let k8s_controller_enabled =
            resolve_in_cluster_default_bool(conf, "FERRUM_K8S_CONTROLLER_ENABLED")?;
        let k8s_pod_discovery_enabled =
            resolve_in_cluster_default_bool(conf, "FERRUM_K8S_POD_DISCOVERY_ENABLED")?;

        env_config! {
            conf = conf, mode = &mode;
            [limits]
            max_header_size_bytes: usize = "FERRUM_MAX_HEADER_SIZE_BYTES" => 32_768usize;
            max_single_header_size_bytes: usize = "FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES" => 16_384usize;
            max_header_count: usize = "FERRUM_MAX_HEADER_COUNT" => 100usize;
            max_proxy_hops: u8 = "FERRUM_MAX_PROXY_HOPS" => crate::proxy::hop_limit::DEFAULT_MAX_PROXY_HOPS;
            max_request_body_size_bytes: usize = "FERRUM_MAX_REQUEST_BODY_SIZE_BYTES" => 10_485_760usize;
            max_response_body_size_bytes: usize = "FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES" => 10_485_760usize;
            response_buffer_fallback_max_bytes: usize = "FERRUM_RESPONSE_BUFFER_FALLBACK_MAX_BYTES" => crate::proxy::response_buffer_budget::DEFAULT_BUFFERED_RESPONSE_FALLBACK_BYTES;
            response_buffer_max_total_bytes: usize = "FERRUM_RESPONSE_BUFFER_MAX_TOTAL_BYTES" => crate::proxy::response_buffer_budget::DEFAULT_RESPONSE_BUFFER_TOTAL_BYTES;
            request_buffer_fallback_max_bytes: usize = "FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES" => crate::proxy::response_buffer_budget::DEFAULT_BUFFERED_REQUEST_FALLBACK_BYTES;
            request_buffer_max_total_bytes: usize = "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES" => crate::proxy::response_buffer_budget::DEFAULT_REQUEST_BUFFER_TOTAL_BYTES;
            request_decode_max_total_bytes: usize = "FERRUM_REQUEST_DECODE_MAX_TOTAL_BYTES" => crate::proxy::response_buffer_budget::DEFAULT_REQUEST_DECODE_TOTAL_BYTES;
            response_buffer_cutoff_bytes: usize = "FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES" => 65_536usize;
            h2_coalesce_target_bytes: usize = "FERRUM_H2_COALESCE_TARGET_BYTES" => 131_072usize, clamp(16_384usize, 1_048_576usize);
            response_coalesce_flush_ms: u64 = "FERRUM_RESPONSE_COALESCE_FLUSH_MS" => 0u64, clamp(0u64, 1_000u64);
            max_url_length_bytes: usize = "FERRUM_MAX_URL_LENGTH_BYTES" => 8_192usize;
            max_query_params: usize = "FERRUM_MAX_QUERY_PARAMS" => 100usize;
            max_grpc_recv_size_bytes: usize = "FERRUM_MAX_GRPC_RECV_SIZE_BYTES" => 4_194_304usize;
            max_websocket_frame_size_bytes: usize = "FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES" => 16_777_216usize;
            websocket_write_buffer_size: usize = "FERRUM_WEBSOCKET_WRITE_BUFFER_SIZE" => 131_072usize;
            websocket_tunnel_mode: bool = "FERRUM_WEBSOCKET_TUNNEL_MODE" => false;
            websocket_idle_timeout_seconds: u64 = "FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS" => 300u64;
            websocket_max_lifetime_seconds: u64 = "FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS" => 3_600u64;
            authenticated_stream_max_lifetime_seconds: u64 = "FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS" => 3_600u64;
            websocket_max_incomplete_message_frames: usize = "FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_FRAMES" => 1_024usize;
            websocket_max_incomplete_message_seconds: u64 = "FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_SECONDS" => 60u64;
            websocket_permessage_deflate_max_message_bytes: usize = "FERRUM_WEBSOCKET_PERMESSAGE_DEFLATE_MAX_MESSAGE_BYTES" => 1_048_576usize;
            max_credentials_per_type: usize = "FERRUM_MAX_CREDENTIALS_PER_TYPE" => 2usize;
            http_header_read_timeout_seconds: u64 = "FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS" => 10u64;
            http_client_write_timeout_seconds: u64 = "FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS" => 60u64;
            frontend_tls_handshake_timeout_seconds: u64 = "FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS" => 10u64;
        }

        env_config! {
            conf = conf, mode = &mode;
            [dns]
            dns_resolver_address: Option<String> = "FERRUM_DNS_RESOLVER_ADDRESS";
            dns_resolver_hosts_file: Option<String> = "FERRUM_DNS_RESOLVER_HOSTS_FILE";
            dns_order: Option<String> = "FERRUM_DNS_ORDER";
            dns_ttl_override: Option<u64> = "FERRUM_DNS_TTL_OVERRIDE_SECONDS";
            dns_min_ttl: u64 = "FERRUM_DNS_MIN_TTL_SECONDS" => 5u64;
            dns_stale_ttl: u64 = "FERRUM_DNS_STALE_TTL" => 3600u64;
            dns_error_ttl: u64 = "FERRUM_DNS_ERROR_TTL" => 5u64;
            dns_cache_max_size: usize = "FERRUM_DNS_CACHE_MAX_SIZE" => 10_000usize;
            dns_warmup_concurrency: usize = "FERRUM_DNS_WARMUP_CONCURRENCY" => 500usize, max(1usize);
            dns_slow_threshold_ms: Option<u64> = "FERRUM_DNS_SLOW_THRESHOLD_MS";
            dns_refresh_threshold_percent: u8 = "FERRUM_DNS_REFRESH_THRESHOLD_PERCENT" => 90u8, clamp(1u8, 99u8);
            dns_failed_retry_interval: u64 = "FERRUM_DNS_FAILED_RETRY_INTERVAL_SECONDS" => 10u64;
            dns_try_tcp_on_error: bool = "FERRUM_DNS_TRY_TCP_ON_ERROR" => true;
            dns_num_concurrent_reqs: usize = "FERRUM_DNS_NUM_CONCURRENT_REQS" => 3usize, clamp(1usize, 10usize);
            dns_max_active_requests: usize = "FERRUM_DNS_MAX_ACTIVE_REQUESTS" => 512usize, clamp(1usize, 4096usize);
            dns_max_concurrent_refreshes: usize = "FERRUM_DNS_MAX_CONCURRENT_REFRESHES" => 64usize, clamp(1usize, 1000usize);
        }

        env_config! {
            conf = conf, mode = &mode;
            [tls]
            tls_ca_bundle_path: Option<String> = "FERRUM_TLS_CA_BUNDLE_PATH";
            backend_tls_client_cert_path: Option<String> = "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH";
            backend_tls_client_key_path: Option<String> = "FERRUM_BACKEND_TLS_CLIENT_KEY_PATH";
            gateway_svid_cert_path: Option<String> = "FERRUM_GATEWAY_SVID_CERT_PATH";
            gateway_svid_key_path: Option<String> = "FERRUM_GATEWAY_SVID_KEY_PATH";
            gateway_svid_trust_bundle_path: Option<String> = "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH";
            gateway_spiffe_id: Option<String> = "FERRUM_GATEWAY_SPIFFE_ID";
            frontend_tls_client_ca_bundle_path: Option<String> = "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH";
            frontend_tls_ocsp_response_source: Option<String> = "FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE";
            admin_tls_ocsp_response_source: Option<String> = "FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE";
            admin_tls_client_ca_bundle_path: Option<String> = "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH";
            tls_no_verify: bool = "FERRUM_TLS_NO_VERIFY" => false;
            admin_tls_no_verify: bool = "FERRUM_ADMIN_TLS_NO_VERIFY" => false;
            admin_read_only: bool = "FERRUM_ADMIN_READ_ONLY" => false;
            stream_proxy_bind_address: String = "FERRUM_STREAM_PROXY_BIND_ADDRESS" => "0.0.0.0".to_string();
            dtls_cert_path: Option<String> = "FERRUM_DTLS_CERT_PATH";
            dtls_key_path: Option<String> = "FERRUM_DTLS_KEY_PATH";
            dtls_client_ca_cert_path: Option<String> = "FERRUM_DTLS_CLIENT_CA_CERT_PATH";
            dtls_max_plaintext_bytes: usize = "FERRUM_DTLS_MAX_PLAINTEXT_BYTES" => 16_384usize;
            dtls_record_overhead_bytes: usize = "FERRUM_DTLS_RECORD_OVERHEAD_BYTES" => 64usize;
            enable_http3: bool = "FERRUM_ENABLE_HTTP3" => false;
            http3_advertised_port: u16 = "FERRUM_HTTP3_ADVERTISED_PORT" => 0u16;
            http3_idle_timeout: u64 = "FERRUM_HTTP3_IDLE_TIMEOUT" => 30u64;
            http3_max_streams: u32 = "FERRUM_HTTP3_MAX_STREAMS" => 1000u32;
            http3_stream_receive_window: u64 = "FERRUM_HTTP3_STREAM_RECEIVE_WINDOW" => crate::http3::config::H3_FRONTEND_STREAM_RECEIVE_WINDOW;
            http3_receive_window: u64 = "FERRUM_HTTP3_RECEIVE_WINDOW" => crate::http3::config::H3_FRONTEND_RECEIVE_WINDOW;
            http3_send_window: u64 = "FERRUM_HTTP3_SEND_WINDOW" => crate::http3::config::H3_FRONTEND_SEND_WINDOW;
            http3_backend_stream_receive_window: u64 = "FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW" => crate::http3::config::H3_STREAM_RECEIVE_WINDOW_DEFAULT;
            http3_backend_receive_window: u64 = "FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW" => crate::http3::config::H3_RECEIVE_WINDOW_DEFAULT;
            http3_backend_send_window: u64 = "FERRUM_HTTP3_BACKEND_SEND_WINDOW" => crate::http3::config::H3_SEND_WINDOW_DEFAULT;
            http3_connections_per_backend: usize = "FERRUM_HTTP3_CONNECTIONS_PER_BACKEND" => 4usize, max(1usize);
            http3_pool_idle_timeout_seconds: u64 = "FERRUM_HTTP3_POOL_IDLE_TIMEOUT_SECONDS" => 120u64;
            http3_coalesce_max_bytes: usize = "FERRUM_HTTP3_COALESCE_MAX_BYTES" => crate::http3::config::H3_COALESCE_MAX_DEFAULT, clamp(crate::http3::config::H3_COALESCE_MIN_FLOOR, crate::http3::config::H3_COALESCE_MAX_CAP);
            http3_flush_interval_micros: u64 = "FERRUM_HTTP3_FLUSH_INTERVAL_MICROS" => 200u64, clamp(crate::http3::config::H3_FLUSH_INTERVAL_MIN_MICROS, crate::http3::config::H3_FLUSH_INTERVAL_MAX_MICROS);
            http3_request_body_channel_capacity: usize = "FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY" => 32usize, clamp(1usize, 1024usize);
            http3_websocket_enabled: bool = "FERRUM_HTTP3_WEBSOCKET_ENABLED" => true;
            http3_connect_udp_enabled: bool = "FERRUM_HTTP3_CONNECT_UDP_ENABLED" => false;
            http3_connect_udp_max_sessions: usize = "FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS" => 256usize;
            http3_connect_udp_max_sessions_per_ip: u64 = "FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS_PER_IP" => 32u64;
            http3_connect_udp_idle_timeout_seconds: u64 = "FERRUM_HTTP3_CONNECT_UDP_IDLE_TIMEOUT_SECONDS" => 120u64, clamp(1u64, 86_400u64);
            http3_connect_udp_max_datagram_bytes: usize = "FERRUM_HTTP3_CONNECT_UDP_MAX_DATAGRAM_BYTES" => crate::http3::connect_udp::CONNECT_UDP_MAX_PAYLOAD_BYTES, clamp(1usize, crate::http3::connect_udp::CONNECT_UDP_MAX_PAYLOAD_BYTES);
            h3_request_body_drain_ms: u64 = "FERRUM_H3_REQUEST_BODY_DRAIN_MS" => 50u64, clamp(0u64, 1000u64);
            http3_initial_mtu: u16 = "FERRUM_HTTP3_INITIAL_MTU" => 1500u16;
            http3_max_unvalidated_handshakes: usize = "FERRUM_HTTP3_MAX_UNVALIDATED_HANDSHAKES" => crate::http3::address_validation::H3_MAX_UNVALIDATED_HANDSHAKES_DEFAULT;
            pool_warmup_enabled: bool = "FERRUM_POOL_WARMUP_ENABLED" => true;
            pool_http1_direct: bool = "FERRUM_POOL_HTTP1_DIRECT" => true;
            pool_warmup_concurrency: usize = "FERRUM_POOL_WARMUP_CONCURRENCY" => 500usize, max(1usize);
            pool_cleanup_interval_seconds: u64 = "FERRUM_POOL_CLEANUP_INTERVAL_SECONDS" => 30u64;
        }

        // Connection-pool sizes share EnvConfig parse/error semantics so
        // `ferrum-edge validate` and `run` both refuse malformed values
        // (issue #4428). ProxyState construction re-reads via
        // `PoolConfig::from_env` using the same parser.
        crate::config::PoolConfig::from_env_with_conf(conf)?;

        env_config! {
            conf = conf, mode = &mode;
            [tls_continued]
            backend_capability_refresh_interval_secs: u64 = "FERRUM_BACKEND_CAPABILITY_REFRESH_INTERVAL_SECS" => 86_400u64;
            router_cache_max_entries: usize = "FERRUM_ROUTER_CACHE_MAX_ENTRIES" => 0usize;
            tcp_idle_timeout_seconds: u64 = "FERRUM_TCP_IDLE_TIMEOUT_SECONDS" => 300u64;
            tcp_half_close_max_wait_seconds: u64 = "FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS" => 300u64;
            stream_sni_plaintext_fallback: bool = "FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK" => false;
            udp_max_sessions: usize = "FERRUM_UDP_MAX_SESSIONS" => 10_000usize, max(1usize);
            udp_cleanup_interval_seconds: u64 = "FERRUM_UDP_CLEANUP_INTERVAL_SECONDS" => 10u64;
            udp_recvmmsg_batch_size: usize = "FERRUM_UDP_RECVMMSG_BATCH_SIZE" => 64usize, clamp(1usize, 1024usize);
            adaptive_buffer_enabled: bool = "FERRUM_ADAPTIVE_BUFFER_ENABLED" => true;
            adaptive_batch_limit_enabled: bool = "FERRUM_ADAPTIVE_BATCH_LIMIT_ENABLED" => true;
            adaptive_buffer_ewma_alpha: u64 = "FERRUM_ADAPTIVE_BUFFER_EWMA_ALPHA" => 300u64, clamp(1u64, 999u64);
            adaptive_buffer_min_size: usize = "FERRUM_ADAPTIVE_BUFFER_MIN_SIZE" => 8_192usize, clamp(1024usize, 1_048_576usize);
            adaptive_buffer_max_size: usize = "FERRUM_ADAPTIVE_BUFFER_MAX_SIZE" => 262_144usize, clamp(1024usize, 1_048_576usize);
            adaptive_buffer_default_size: usize = "FERRUM_ADAPTIVE_BUFFER_DEFAULT_SIZE" => 65_536usize, clamp(1024usize, 1_048_576usize);
            adaptive_batch_limit_default: usize = "FERRUM_ADAPTIVE_BATCH_LIMIT_DEFAULT" => 6_000usize, max(1usize);
            fips_mode: String = "FERRUM_FIPS_MODE" => "off".to_string();
            fips_required_provider: String = "FERRUM_FIPS_REQUIRED_PROVIDER" => crate::fips::SUPPORTED_PROVIDER_ID.to_string();
            tls_aead_backend: String = "FERRUM_TLS_AEAD_BACKEND" => "auto".to_string();
            tls_min_version: String = "FERRUM_TLS_MIN_VERSION" => "1.2".to_string();
            tls_max_version: String = "FERRUM_TLS_MAX_VERSION" => "1.3".to_string();
            tls_cipher_suites: Option<String> = "FERRUM_TLS_CIPHER_SUITES";
            tls_prefer_server_cipher_order: bool = "FERRUM_TLS_PREFER_SERVER_CIPHER_ORDER" => true;
            tls_key_exchange_groups: Option<String> = "FERRUM_TLS_KEY_EXCHANGE_GROUPS";
            tls_session_cache_size: usize = "FERRUM_TLS_SESSION_CACHE_SIZE" => 4096usize;
            tls_cert_expiry_warning_days: u64 = "FERRUM_TLS_CERT_EXPIRY_WARNING_DAYS" => 30u64;
            tls_crl_expiry_warning_days: u64 = "FERRUM_TLS_CRL_EXPIRY_WARNING_DAYS" => 30u64;
            tls_inventory_snapshot_ttl_seconds: u64 = "FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS" => DEFAULT_SNAPSHOT_TTL_SECONDS, clamp(0u64, 86_400u64);
        }

        // Same pure parser as free-helper / loader paths. Install the validated
        // limit as the authoritative process snapshot. Identical reinstall is
        // accepted; a mismatching repeated value fails closed so this field
        // cannot diverge from what production loaders enforce.
        let tls_max_material_size_bytes = parse_tls_max_material_size_bytes(
            resolve_var(conf, TLS_MAX_MATERIAL_SIZE_BYTES_KEY).as_deref(),
        )?;
        crate::tls::source::install_tls_max_material_size_bytes(tls_max_material_size_bytes)
            .map_err(|error| match error {
                crate::tls::source::MaterialError::InvalidSource { details, .. } => details,
                other => other.to_string(),
            })?;

        // Lazily read TLS store limits and lease identity (issue #7710).
        validate_tls_store_settings(|key| resolve_var(conf, key))?;

        // Shared by the Kubernetes translator, mesh slice validation, and
        // DestinationRule application, so install one process snapshot.
        let mesh_tenant_tls_file_roots = parse_mesh_tenant_tls_file_roots(
            resolve_var(conf, MESH_TENANT_TLS_FILE_ROOTS_KEY).as_deref(),
        )?;
        crate::tls::source::install_mesh_tenant_tls_file_roots(mesh_tenant_tls_file_roots)?;

        // `kafka_logging` reads the opt-in at admission; validate it here so a
        // malformed value refuses startup instead of reading as `false`.
        parse_kafka_allow_native_config(
            resolve_var(conf, KAFKA_ALLOW_NATIVE_CONFIG_KEY).as_deref(),
        )?;
        // Same for the broker attestation: a malformed list must refuse
        // startup rather than read as an empty allowance.
        parse_kafka_allowed_brokers(resolve_var(conf, KAFKA_ALLOWED_BROKERS_KEY).as_deref())?;

        let (tls_source_max_blocking_concurrency, tls_source_load_timeout_seconds) =
            parse_tls_source_execution_policy(
                resolve_var(conf, TLS_SOURCE_MAX_BLOCKING_CONCURRENCY_KEY).as_deref(),
                resolve_var(conf, TLS_SOURCE_LOAD_TIMEOUT_SECONDS_KEY).as_deref(),
            )?;
        crate::tls::source::install_tls_source_execution_policy(
            tls_source_max_blocking_concurrency,
            tls_source_load_timeout_seconds,
        )
        .map_err(|error| error.to_string())?;

        // Consumed by the secrets registry, not stored here: startup secret
        // resolution reads it from the environment before this parse, and the
        // runtime single-key fetches re-read it conf-file-aware. Validating the
        // conf-file-aware value with the same pure parser makes a malformed,
        // zero, or out-of-range `ferrum.conf` entry fail `run` / `validate`
        // instead of the first runtime secret fetch.
        let secret_fetch_timeout_raw = resolve_var(conf, SECRET_FETCH_TIMEOUT_SECONDS_KEY);
        parse_secret_fetch_timeout(secret_fetch_timeout_raw.as_deref())?;

        let discovery_body_limits = parse_discovery_body_limits(
            resolve_var(conf, SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES_KEY).as_deref(),
            resolve_var(conf, SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES_KEY).as_deref(),
            resolve_var(conf, SERVICE_DISCOVERY_BODY_BUDGET_BYTES_KEY).as_deref(),
        )?;
        // Parsing stays pure: do not publish the process OnceLock here.
        // `main` installs the accepted EnvConfig snapshot once before any
        // discovery poller can run (identical reinstall accepted; mismatch
        // fails closed at that seam).
        let service_discovery_max_response_body_bytes = discovery_body_limits.max_response_bytes;
        let service_discovery_max_error_body_bytes = discovery_body_limits.max_error_bytes;
        let service_discovery_body_budget_bytes = discovery_body_limits.body_budget_bytes;

        // Provider-neutral bounded staleness policy (issue #3717). Parsing is
        // pure here as well; the runtime snapshot is installed once from `main`
        // before any poller can start.
        let discovery_staleness = parse_discovery_staleness_policy(
            resolve_var(conf, SERVICE_DISCOVERY_MAX_STALE_SECONDS_KEY).as_deref(),
            resolve_var(conf, SERVICE_DISCOVERY_STALE_POLICY_KEY).as_deref(),
            resolve_var(conf, SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE_KEY).as_deref(),
        )?;
        let service_discovery_max_stale_seconds = discovery_staleness.max_stale_seconds;
        let service_discovery_stale_policy = discovery_staleness.policy;
        let service_discovery_allow_unbounded_stale = discovery_staleness.allow_unbounded;

        // This binding is trusted process configuration, never connection or
        // header data. An explicit empty value deliberately clears it. When it
        // is omitted, only the mesh Sidecar topology receives Istio's implicit
        // `mesh` binding; unrelated listeners and waypoint topologies do not.
        let stream_gateway_ref = match resolve_var(conf, "FERRUM_STREAM_GATEWAY_REF") {
            Some(raw) if raw.is_empty() => None,
            Some(raw) => {
                crate::proxy::stream_match::validate_canonical_gateway_ref(&raw)
                    .map_err(|e| format!("FERRUM_STREAM_GATEWAY_REF: {e}"))?;
                Some(Arc::<str>::from(raw))
            }
            None if mode == OperatingMode::Mesh => {
                let topology = resolve_var(conf, "FERRUM_MESH_TOPOLOGY")
                    .unwrap_or_else(|| "sidecar".to_string());
                topology
                    .eq_ignore_ascii_case("sidecar")
                    .then(|| Arc::<str>::from(crate::proxy::stream_match::MESH_GATEWAY_TOKEN))
            }
            None => None,
        };
        let tls_curves = tls_key_exchange_groups;

        env_config! {
            conf = conf, mode = &mode;
            [client_ip]
            trusted_proxies: String = "FERRUM_TRUSTED_PROXIES" => String::new();
            backend_allow_ips: BackendAllowIps = "FERRUM_BACKEND_ALLOW_IPS" => BackendAllowIps::Both;
            backend_allow_cidrs: String = "FERRUM_BACKEND_ALLOW_CIDRS" => String::new();
            backend_deny_cidrs: String = "FERRUM_BACKEND_DENY_CIDRS" => String::new();
            backend_block_dangerous_ranges: bool = "FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES" => true;
            add_via_header: bool = "FERRUM_ADD_VIA_HEADER" => true;
            via_pseudonym: String = "FERRUM_VIA_PSEUDONYM" => "ferrum-edge".to_string();
            add_forwarded_header: bool = "FERRUM_ADD_FORWARDED_HEADER" => false;
            frontend_proxy_protocol_http: FrontendProxyProtocolMode = "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP" => FrontendProxyProtocolMode::Off;
            frontend_proxy_protocol_https: FrontendProxyProtocolMode = "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS" => FrontendProxyProtocolMode::Off;
            frontend_proxy_protocol_trusted_cidrs: String = "FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS" => String::new();
            basic_auth_hmac_secret: Option<String> = "FERRUM_BASIC_AUTH_HMAC_SECRET";
            datagram_proxy_protocol_secret: Option<String> = "FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET";
            plugin_http_slow_threshold_ms: u64 = "FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS" => 1000u64;
            plugin_http_max_retries: u32 = "FERRUM_PLUGIN_HTTP_MAX_RETRIES" => 0u32;
            plugin_http_retry_delay_ms: u64 = "FERRUM_PLUGIN_HTTP_RETRY_DELAY_MS" => 100u64;
            tls_crl_file_path: Option<String> = "FERRUM_TLS_CRL_FILE_PATH";
            admin_allowed_cidrs: String = "FERRUM_ADMIN_ALLOWED_CIDRS" => String::new();
            metrics_allowed_cidrs: String = "FERRUM_METRICS_ALLOWED_CIDRS" => String::new();
            metrics_bearer_token: Option<String> = "FERRUM_METRICS_BEARER_TOKEN";
            admin_max_connections: usize = "FERRUM_ADMIN_MAX_CONNECTIONS" => 1024usize;
            admin_max_connections_per_ip: usize = "FERRUM_ADMIN_MAX_CONNECTIONS_PER_IP" => 0usize;
            admin_restore_max_body_size_mib: usize = "FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB" => 100usize;
            admin_spec_max_body_size_mib: usize = "FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB" => 25usize;
            admin_spec_external_refs_enabled: bool = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_ENABLED" => false;
            admin_spec_external_refs_file_root: String = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_FILE_ROOT" => String::new();
            admin_spec_external_refs_allowed_origins: String = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_ALLOWED_ORIGINS" => String::new();
            admin_spec_external_refs_allow_http_origins: String = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_ALLOW_HTTP_ORIGINS" => String::new();
            admin_spec_external_refs_max_documents: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_DOCUMENTS" => 32usize;
            admin_spec_external_refs_max_document_bytes: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_DOCUMENT_BYTES" => 5_242_880usize;
            admin_spec_external_refs_max_aggregate_bytes: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_AGGREGATE_BYTES" => 20_971_520usize;
            admin_spec_external_refs_max_refs: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_REFS" => 256usize;
            admin_spec_external_refs_max_uri_length: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_URI_LENGTH" => 2048usize;
            admin_spec_external_refs_max_redirects: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_REDIRECTS" => 3usize;
            admin_spec_external_refs_max_nesting: usize = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_MAX_NESTING" => 16usize;
            admin_spec_external_refs_connect_timeout_ms: u64 = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_CONNECT_TIMEOUT_MS" => 5000u64;
            admin_spec_external_refs_request_timeout_ms: u64 = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_REQUEST_TIMEOUT_MS" => 15_000u64;
            admin_spec_external_refs_total_timeout_ms: u64 = "FERRUM_ADMIN_SPEC_EXTERNAL_REFS_TOTAL_TIMEOUT_MS" => 60_000u64;
            admin_body_read_timeout_seconds: u64 = "FERRUM_ADMIN_BODY_READ_TIMEOUT_SECONDS" => crate::admin::DEFAULT_ADMIN_BODY_READ_TIMEOUT_SECONDS;
            admin_http2_max_concurrent_streams: u32 = "FERRUM_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS" => crate::admin::DEFAULT_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS, max(1u32);
            admin_http2_max_header_list_size_bytes: u32 = "FERRUM_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES" => crate::admin::DEFAULT_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES, max(1_024u32);
            migrate_action: String = "FERRUM_MIGRATE_ACTION" => "up".to_string(), lowercase();
            migrate_dry_run: bool = "FERRUM_MIGRATE_DRY_RUN" => false;
            auto_apply_plugin_migrations: bool = "FERRUM_AUTO_APPLY_PLUGIN_MIGRATIONS" => false;
        }

        env_config! {
            conf = conf, mode = &mode;
            [runtime]
            max_connections: usize = "FERRUM_MAX_CONNECTIONS" => 100_000usize;
            max_requests: usize = "FERRUM_MAX_REQUESTS" => 0usize;
            max_concurrent_requests_per_ip: u64 = "FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP" => 0u64;
            per_ip_ipv6_prefix: u8 = "FERRUM_PER_IP_IPV6_PREFIX" => 64u8;
            per_ip_cleanup_interval_seconds: u64 = "FERRUM_PER_IP_CLEANUP_INTERVAL_SECONDS" => 60u64;
            max_concurrent_fault_delays: usize = "FERRUM_MAX_CONCURRENT_FAULT_DELAYS" => DEFAULT_MAX_CONCURRENT_FAULT_DELAYS;
            circuit_breaker_cache_max_entries: usize = "FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES" => 10_000usize;
            pool_shard_amount: usize = "FERRUM_POOL_SHARD_AMOUNT" => 0usize;
            status_counts_max_entries: usize = "FERRUM_STATUS_COUNTS_MAX_ENTRIES" => 200usize;
            runtime_metrics_system_sample_interval_ms: u64 = "FERRUM_METRICS_SYSTEM_SAMPLE_INTERVAL_MS" => 1000u64, max(100u64);
            runtime_metrics_window_1m_seconds: u64 = "FERRUM_METRICS_WINDOW_1M_SECONDS" => 60u64, max(1u64);
            runtime_metrics_window_5m_seconds: u64 = "FERRUM_METRICS_WINDOW_5M_SECONDS" => 300u64, max(1u64);
            runtime_metrics_log_counter_enabled: bool = "FERRUM_METRICS_LOG_COUNTER_ENABLED" => true;
            runtime_metrics_cache_ttl_ms: u64 = "FERRUM_METRICS_RUNTIME_CACHE_MS" => 1000u64;
            runtime_metrics_pool_tracking_enabled: bool = "FERRUM_METRICS_POOL_TRACKING_ENABLED" => true;
            runtime_metrics_status_tracking_enabled: bool = "FERRUM_METRICS_STATUS_TRACKING_ENABLED" => true;
            tcp_listen_backlog: u32 = "FERRUM_TCP_LISTEN_BACKLOG" => 2048u32, max(128u32);
            frontend_h2_initial_stream_window_size: u32 = "FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE" => crate::proxy::FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE, clamp(65_535u32, 128 * 1024 * 1024u32);
            frontend_h2_initial_connection_window_size: u32 = "FERRUM_FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE" => crate::proxy::FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE, clamp(65_535u32, 128 * 1024 * 1024u32);
            frontend_h2_max_frame_size: u32 = "FERRUM_FRONTEND_H2_MAX_FRAME_SIZE" => crate::proxy::FRONTEND_H2_MAX_FRAME_SIZE, clamp(16_384u32, 1_048_576u32);
            server_http2_max_concurrent_streams: u32 = "FERRUM_SERVER_HTTP2_MAX_CONCURRENT_STREAMS" => 1000u32, max(1u32);
            server_http2_max_pending_accept_reset_streams: usize = "FERRUM_SERVER_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS" => 64usize, max(1usize);
            server_http2_max_local_error_reset_streams: usize = "FERRUM_SERVER_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS" => 256usize, max(1usize);
            websocket_max_connections: usize = "FERRUM_WEBSOCKET_MAX_CONNECTIONS" => 20_000usize;
            websocket_max_connections_per_ip: u64 = "FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP" => 0u64;
            tcp_max_connections_per_ip: u64 = "FERRUM_TCP_MAX_CONNECTIONS_PER_IP" => 256u64;
            udp_max_sessions_per_ip: u64 = "FERRUM_UDP_MAX_SESSIONS_PER_IP" => 1024u64;
            overload_check_interval_ms: u64 = "FERRUM_OVERLOAD_CHECK_INTERVAL_MS" => 1000u64, max(100u64);
            overload_fd_pressure_threshold: f64 = "FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD" => 0.80f64, clamp(0.0f64, 1.0f64);
            overload_fd_critical_threshold: f64 = "FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD" => 0.95f64, clamp(0.0f64, 1.0f64);
            overload_conn_pressure_threshold: f64 = "FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD" => 0.85f64, clamp(0.0f64, 1.0f64);
            overload_conn_critical_threshold: f64 = "FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD" => 0.95f64, clamp(0.0f64, 1.0f64);
            overload_req_pressure_threshold: f64 = "FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD" => 0.85f64, clamp(0.0f64, 1.0f64);
            overload_req_critical_threshold: f64 = "FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD" => 0.95f64, clamp(0.0f64, 1.0f64);
            overload_loop_warn_us: u64 = "FERRUM_OVERLOAD_LOOP_WARN_US" => 10_000u64;
            overload_loop_critical_us: u64 = "FERRUM_OVERLOAD_LOOP_CRITICAL_US" => 500_000u64;
            shutdown_drain_seconds: u64 = "FERRUM_SHUTDOWN_DRAIN_SECONDS" => 30u64;
            shutdown_predrain_seconds: u64 = "FERRUM_SHUTDOWN_PREDRAIN_SECONDS" => 0u64;
            status_metrics_window_seconds: u64 = "FERRUM_STATUS_METRICS_WINDOW_SECONDS" => 30u64, max(1u64);
            tcp_fastopen_queue_len: u16 = "FERRUM_TCP_FASTOPEN_QUEUE_LEN" => 256u16;
            so_busy_poll_us: u32 = "FERRUM_SO_BUSY_POLL_US" => 0u32;
        }

        // The CP gRPC listener is a JWT-authenticated config-distribution server
        // that data planes connect to over the network, so it defaults to
        // 0.0.0.0 (all interfaces) — deliberately NOT coupled to the admin bind,
        // which is loopback-by-default. Inheriting the loopback admin default
        // here would make a fresh CP unreachable by remote DPs. Operators narrow
        // it (or go TLS-only with port 0) via an explicit FERRUM_CP_GRPC_LISTEN_ADDR.
        let cp_grpc_listen_addr =
            match env_config_macro::resolve_optional::<String>(conf, "FERRUM_CP_GRPC_LISTEN_ADDR")?
            {
                Some(addr) => Some(addr),
                None if matches!(mode, OperatingMode::ControlPlane) => {
                    Some("0.0.0.0:50051".to_string())
                }
                None => None,
            };

        // Keep this hand-written: failover URLs are part of a broader
        // cross-variable validation path (TLS consistency vs. the primary).
        let db_failover_urls =
            env_config_macro::resolve_optional::<Vec<String>>(conf, "FERRUM_DB_FAILOVER_URLS")?
                .unwrap_or_default();

        // Keep this hand-written: 0-RTT methods emit startup warnings/info and
        // normalize each token to uppercase.
        let tls_early_data_methods: HashSet<String> = env_config_macro::resolve_optional::<
            Vec<String>,
        >(
            conf, "FERRUM_TLS_EARLY_DATA_METHODS"
        )?
        .unwrap_or_default()
        .into_iter()
        .map(|method| method.to_ascii_uppercase())
        .filter(|method| !method.is_empty())
        .collect();
        for method in &tls_early_data_methods {
            if method != "GET" {
                tracing::warn!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!(
                            "FERRUM_TLS_EARLY_DATA_METHODS includes non-GET method {} — \
                             0-RTT early data is replayable, which is dangerous for \
                             non-idempotent operations",
                            crate::startup::quoted_config_value(
                                "FERRUM_TLS_EARLY_DATA_METHODS",
                                method,
                            )
                        ),
                        &[]
                    )
                );
            }
        }
        if !tls_early_data_methods.is_empty() {
            // The `{:?}` rendering is uppercased and re-quoted, so it is a
            // transformed form like the warning above; withhold by key.
            tracing::info!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "TLS 1.3 0-RTT early data enabled for methods: {}",
                        crate::startup::quoted_config_value(
                            "FERRUM_TLS_EARLY_DATA_METHODS",
                            &format!("{:?}", tls_early_data_methods)
                        )
                    ),
                    &[]
                )
            );
        }

        let metrics_bearer_token =
            normalized_metrics_bearer_token(metrics_bearer_token.as_deref())?.map(str::to_owned);

        // Keep this hand-written: the value is pre-lowercased at load time so
        // request handling can avoid allocating on every lookup.
        let real_ip_header =
            env_config_macro::resolve_optional::<String>(conf, "FERRUM_REAL_IP_HEADER")?
                .map(|header| header.to_ascii_lowercase());

        // Keep these hand-written: optional runtime tunables clamp only when
        // set, and accept_threads has an `auto` runtime probe fallback.
        let worker_threads =
            env_config_macro::resolve_optional::<usize>(conf, "FERRUM_WORKER_THREADS")?
                .map(|threads| threads.max(1));
        let blocking_threads =
            env_config_macro::resolve_optional::<usize>(conf, "FERRUM_BLOCKING_THREADS")?
                .map(|threads| threads.max(1));
        let accept_threads_raw =
            env_config_macro::resolve_default::<usize, _>(conf, "FERRUM_ACCEPT_THREADS", || {
                0usize
            })?;
        let accept_threads = if accept_threads_raw == 0 {
            std::thread::available_parallelism()
                .map(|parallelism| parallelism.get())
                .unwrap_or(1)
        } else {
            accept_threads_raw
        };

        // Keep these hand-written: `auto` probe toggles deliberately stay out
        // of the macro escape hatch so their startup semantics remain obvious.
        let tcp_fastopen_enabled = env_config_macro::resolve_default::<AutoBool, _>(
            conf,
            "FERRUM_TCP_FASTOPEN_ENABLED",
            || AutoBool::Auto,
        )?;
        let ktls_enabled =
            env_config_macro::resolve_default::<AutoBool, _>(conf, "FERRUM_KTLS_ENABLED", || {
                AutoBool::Auto
            })?;
        let io_uring_splice_enabled = env_config_macro::resolve_default::<AutoBool, _>(
            conf,
            "FERRUM_IO_URING_SPLICE_ENABLED",
            || AutoBool::Auto,
        )?;
        let udp_gso_enabled = env_config_macro::resolve_default::<AutoBool, _>(
            conf,
            "FERRUM_UDP_GSO_ENABLED",
            || AutoBool::Auto,
        )?;
        let udp_pktinfo_enabled = env_config_macro::resolve_default::<AutoBool, _>(
            conf,
            "FERRUM_UDP_PKTINFO_ENABLED",
            || AutoBool::Auto,
        )?;

        // `http3_coalesce_min_bytes` depends on the runtime-parsed
        // `http3_coalesce_max_bytes`, so it lives outside the macro block.
        let http3_coalesce_min_bytes: usize = {
            let raw: usize =
                env_config_macro::resolve_default(conf, "FERRUM_HTTP3_COALESCE_MIN_BYTES", || {
                    crate::http3::config::H3_COALESCE_MAX_DEFAULT
                })?;
            let clamped = raw.clamp(
                crate::http3::config::H3_COALESCE_MIN_FLOOR,
                http3_coalesce_max_bytes,
            );
            if raw > http3_coalesce_max_bytes {
                tracing::warn!(
                    "{} exceeds {}; clamping MIN to MAX",
                    crate::startup::sanitize_startup_cause(
                        format!("FERRUM_HTTP3_COALESCE_MIN_BYTES=\"{raw}\""),
                        &[]
                    ),
                    crate::startup::sanitize_startup_cause(
                        format!("FERRUM_HTTP3_COALESCE_MAX_BYTES=\"{http3_coalesce_max_bytes}\""),
                        &[]
                    ),
                );
            }
            clamped
        };

        let frontend_tls_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_FRONTEND_TLS_CERT_SOURCE",
            "FERRUM_FRONTEND_TLS_CERT_PATH",
            frontend_tls_cert_path,
        );
        let frontend_tls_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_FRONTEND_TLS_KEY_SOURCE",
            "FERRUM_FRONTEND_TLS_KEY_PATH",
            frontend_tls_key_path,
        );
        let frontend_tls_client_ca_bundle_path = resolve_tls_source_override(
            conf,
            "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_SOURCE",
            "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH",
            frontend_tls_client_ca_bundle_path,
        );
        let admin_tls_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_ADMIN_TLS_CERT_SOURCE",
            "FERRUM_ADMIN_TLS_CERT_PATH",
            admin_tls_cert_path,
        );
        let admin_tls_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_ADMIN_TLS_KEY_SOURCE",
            "FERRUM_ADMIN_TLS_KEY_PATH",
            admin_tls_key_path,
        );
        let admin_tls_client_ca_bundle_path = resolve_tls_source_override(
            conf,
            "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_SOURCE",
            "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH",
            admin_tls_client_ca_bundle_path,
        );
        let db_tls_ca_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DB_TLS_CA_CERT_SOURCE",
            "FERRUM_DB_TLS_CA_CERT_PATH",
            db_tls_ca_cert_path,
        );
        let db_tls_client_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DB_TLS_CLIENT_CERT_SOURCE",
            "FERRUM_DB_TLS_CLIENT_CERT_PATH",
            db_tls_client_cert_path,
        );
        let db_tls_client_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_DB_TLS_CLIENT_KEY_SOURCE",
            "FERRUM_DB_TLS_CLIENT_KEY_PATH",
            db_tls_client_key_path,
        );
        let cp_grpc_tls_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_CP_GRPC_TLS_CERT_SOURCE",
            "FERRUM_CP_GRPC_TLS_CERT_PATH",
            cp_grpc_tls_cert_path,
        );
        let cp_grpc_tls_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_CP_GRPC_TLS_KEY_SOURCE",
            "FERRUM_CP_GRPC_TLS_KEY_PATH",
            cp_grpc_tls_key_path,
        );
        let cp_grpc_tls_client_ca_path = resolve_tls_source_override(
            conf,
            "FERRUM_CP_GRPC_TLS_CLIENT_CA_SOURCE",
            "FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH",
            cp_grpc_tls_client_ca_path,
        );
        let dp_grpc_tls_ca_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DP_GRPC_TLS_CA_CERT_SOURCE",
            "FERRUM_DP_GRPC_TLS_CA_CERT_PATH",
            dp_grpc_tls_ca_cert_path,
        );
        let dp_grpc_tls_client_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DP_GRPC_TLS_CLIENT_CERT_SOURCE",
            "FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH",
            dp_grpc_tls_client_cert_path,
        );
        let dp_grpc_tls_client_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_DP_GRPC_TLS_CLIENT_KEY_SOURCE",
            "FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH",
            dp_grpc_tls_client_key_path,
        );
        let tls_ca_bundle_path = resolve_tls_source_override(
            conf,
            "FERRUM_TLS_CA_BUNDLE_SOURCE",
            "FERRUM_TLS_CA_BUNDLE_PATH",
            tls_ca_bundle_path,
        );
        let backend_tls_client_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_BACKEND_TLS_CLIENT_CERT_SOURCE",
            "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH",
            backend_tls_client_cert_path,
        );
        let backend_tls_client_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_BACKEND_TLS_CLIENT_KEY_SOURCE",
            "FERRUM_BACKEND_TLS_CLIENT_KEY_PATH",
            backend_tls_client_key_path,
        );
        let gateway_svid_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_GATEWAY_SVID_CERT_SOURCE",
            "FERRUM_GATEWAY_SVID_CERT_PATH",
            gateway_svid_cert_path,
        );
        let gateway_svid_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_GATEWAY_SVID_KEY_SOURCE",
            "FERRUM_GATEWAY_SVID_KEY_PATH",
            gateway_svid_key_path,
        );
        let gateway_svid_trust_bundle_path = resolve_tls_source_override(
            conf,
            "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_SOURCE",
            "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
            gateway_svid_trust_bundle_path,
        );
        // Normalize blank/whitespace SVID paths to "unset" so every consumer —
        // the no-identity startup gate and `load_gateway_svid_bundle` — agrees
        // that an empty `FERRUM_GATEWAY_SVID_*` value means "no material", not
        // `Some("")` (which would otherwise be treated as configured).
        let gateway_svid_cert_path = gateway_svid_cert_path.filter(|s| !s.trim().is_empty());
        let gateway_svid_key_path = gateway_svid_key_path.filter(|s| !s.trim().is_empty());
        let gateway_svid_trust_bundle_path =
            gateway_svid_trust_bundle_path.filter(|s| !s.trim().is_empty());
        // Same blank-means-unset normalization for the localized mesh config
        // file path so the `file` protocol's required-path validation can use
        // a plain presence check.
        let mesh_file_config_path = mesh_file_config_path.filter(|s| !s.trim().is_empty());
        // Blank-means-unset so the per-remote credential map is `None` (shared
        // secret fallback) rather than an empty-string JSON parse attempt.
        let mesh_remote_discovery_credentials =
            mesh_remote_discovery_credentials.filter(|s| !s.trim().is_empty());
        // Blank-means-unset: an empty audience identifier must never become
        // an accepted `aud` value. Unset keeps cross-cluster discovery
        // serving refused (fail closed).
        let mesh_cluster_audience = mesh_cluster_audience
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let dtls_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DTLS_CERT_SOURCE",
            "FERRUM_DTLS_CERT_PATH",
            dtls_cert_path,
        );
        let dtls_key_path = resolve_tls_source_override(
            conf,
            "FERRUM_DTLS_KEY_SOURCE",
            "FERRUM_DTLS_KEY_PATH",
            dtls_key_path,
        );
        let dtls_client_ca_cert_path = resolve_tls_source_override(
            conf,
            "FERRUM_DTLS_CLIENT_CA_CERT_SOURCE",
            "FERRUM_DTLS_CLIENT_CA_CERT_PATH",
            dtls_client_ca_cert_path,
        );
        let tls_crl_file_path = resolve_tls_source_override(
            conf,
            "FERRUM_TLS_CRL_SOURCE",
            "FERRUM_TLS_CRL_FILE_PATH",
            tls_crl_file_path,
        );

        // Compose the raw allow-ips mode + CIDR overlays + baseline flag into
        // the resolved egress policy, shadowing the bare-mode local. Invalid
        // CIDR entries fail startup loudly rather than silently opening egress.
        let backend_allow_ips = BackendEgressPolicy::from_env(
            backend_allow_ips,
            &backend_allow_cidrs,
            &backend_deny_cidrs,
            backend_block_dangerous_ranges,
        )?;

        // Fail closed on invalid external-$ref policy parts (empty budgets,
        // non-absolute file root, malformed origins, etc.).
        let admin_spec_external_ref_policy =
            crate::admin::api_specs::ExternalRefProcessPolicy::from_env_parts(
                admin_spec_external_refs_enabled,
                crate::admin::api_specs::external_refs::ExternalRefEnvOrigins {
                    file_root: &admin_spec_external_refs_file_root,
                    allowed_origins: &admin_spec_external_refs_allowed_origins,
                    allow_http_origins: &admin_spec_external_refs_allow_http_origins,
                },
                crate::admin::api_specs::external_refs::ExternalRefEnvBudgets {
                    max_documents: admin_spec_external_refs_max_documents,
                    max_document_bytes: admin_spec_external_refs_max_document_bytes,
                    max_aggregate_bytes: admin_spec_external_refs_max_aggregate_bytes,
                    max_refs: admin_spec_external_refs_max_refs,
                    max_uri_length: admin_spec_external_refs_max_uri_length,
                    max_redirects: admin_spec_external_refs_max_redirects,
                    max_nesting: admin_spec_external_refs_max_nesting,
                },
                crate::admin::api_specs::external_refs::ExternalRefEnvTimeouts {
                    connect_timeout_ms: admin_spec_external_refs_connect_timeout_ms,
                    request_timeout_ms: admin_spec_external_refs_request_timeout_ms,
                    total_timeout_ms: admin_spec_external_refs_total_timeout_ms,
                },
            )?;

        let mut config = Self {
            mode: mode.clone(),
            namespace,
            log_level,
            log_buffer_capacity,
            log_buffer_bytes,
            log_max_record_bytes,
            log_shutdown_drain_timeout_ms,
            log_delivery_max_tasks,
            log_delivery_max_retained_bytes,
            secret_refresh_interval_seconds,
            acme_auto_renew_enabled,
            acme_renew_when_remaining_days,
            acme_renew_check_interval_seconds,
            acme_renew_challenge_type,
            acme_renew_poll_timeout_seconds,
            acme_dns01_hook_command,
            acme_dns01_propagation_seconds,
            acme_renewal_lease_ttl_seconds,
            enable_streaming_latency_tracking,
            proxy_http_port,
            proxy_https_port,
            compression_gzip_enabled,
            compression_brotli_enabled,
            frontend_tls_cert_path,
            frontend_tls_key_path,
            frontend_tls_live_reload_enabled,
            frontend_tls_watch_interval_seconds,
            backend_tls_live_reload_enabled,
            backend_tls_watch_interval_seconds,
            proxy_bind_address,
            admin_http_port,
            admin_https_port,
            admin_https_port_configured,
            admin_tls_cert_path,
            admin_tls_key_path,
            admin_bind_address,
            allow_insecure_admin_http,
            admin_jwt_secret,
            admin_jwt_viewer_secret,
            admin_jwt_viewer_namespaces,
            admin_config_export_fingerprint_secret,
            admin_jwt_issuer,
            admin_jwt_max_ttl,
            admin_jwt_audience,
            db_type,
            db_url,
            db_poll_interval,
            db_rejected_delta_backoff_initial_seconds,
            db_rejected_delta_backoff_max_seconds,
            db_rejected_delta_full_reload_threshold,
            db_tls_mode,
            db_tls_ca_cert_path,
            db_tls_client_cert_path,
            db_tls_client_key_path,
            db_tls_live_reload_enabled,
            db_tls_watch_interval_seconds,
            file_config_path,
            db_config_backup_path,
            db_failover_urls,
            db_failover_allow_writes,
            db_read_replica_url,
            db_slow_query_threshold_ms,
            db_full_load_page_size,
            db_pool_max_connections,
            db_pool_min_connections,
            db_pool_acquire_timeout_seconds,
            db_pool_idle_timeout_seconds,
            db_pool_max_lifetime_seconds,
            db_pool_connect_timeout_seconds,
            db_pool_statement_timeout_seconds,
            mongo_database,
            mongo_app_name,
            mongo_replica_set,
            mongo_auth_mechanism,
            mongo_change_stream_enabled,
            mongo_change_stream_debounce_ms,
            mongo_change_stream_max_backoff_seconds,
            mongo_server_selection_timeout_seconds,
            mongo_connect_timeout_seconds,
            cp_grpc_listen_addr,
            cp_dp_grpc_jwt_secret,
            cp_dp_grpc_jwt_issuer,
            cp_dp_grpc_trust_bundle_path,
            cp_dp_trust_max_stale_seconds,
            cp_dp_trust_allow_unbounded_stale,
            cp_dp_grpc_jwt_key_id,
            dp_cp_grpc_token_file,
            dp_cp_grpc_urls,
            dp_cp_failover_primary_retry_secs,
            dp_config_max_stale_seconds,
            dp_config_stale_action,
            cp_dp_grpc_allow_plaintext,
            cp_grpc_tls_cert_path,
            cp_grpc_tls_key_path,
            cp_grpc_tls_client_ca_path,
            cp_grpc_max_connections,
            cp_grpc_max_connections_per_ip,
            cp_grpc_max_stream_lifetime_seconds,
            cp_broadcast_channel_capacity,
            cp_namespaces,
            cp_require_namespace_claim,
            xds_enabled,
            xds_stream_channel_capacity,
            xds_max_streams_per_node,
            xds_max_total_streams,
            xds_max_streams_per_namespace,
            xds_max_streams_per_principal,
            xds_max_active_nodes,
            xds_max_node_id_bytes,
            xds_first_request_timeout_seconds,
            xds_allow_unbounded_stream_limits,
            mesh_ca_backend,
            mesh_spire_agent_socket,
            mesh_cert_ttl_seconds,
            mesh_workload_api_enabled,
            mesh_workload_api_socket_path,
            mesh_workload_api_socket_mode,
            mesh_workload_api_svid_ttl_seconds,
            mesh_jwt_svid_ttl_seconds,
            mesh_jwt_key_lifetime_seconds,
            mesh_workload_api_unix_identity_rules,
            mesh_workload_api_max_connections,
            mesh_workload_api_max_connections_per_uid,
            mesh_workload_api_max_concurrent_streams,
            mesh_workload_api_max_concurrent_rpcs,
            mesh_workload_api_max_concurrent_rpcs_per_uid,
            mesh_workload_api_initial_connection_timeout_seconds,
            mesh_workload_api_idle_timeout_seconds,
            mesh_workload_api_shutdown_grace_seconds,
            mesh_config_protocol,
            mesh_file_config_path,
            mesh_trust_domain_aliases,
            mesh_trusted_hbone_assertors,
            mesh_unix_socket_allowed_roots,
            mesh_unix_socket_allowed_uids,
            mesh_unix_ingress_max_connections,
            mesh_egress_strip_baggage_keys,
            mesh_outbound_traffic_policy,
            mesh_outbound_registry_reject_status,
            mesh_prometheus_metrics_enabled,
            mesh_sidecar_enforced,
            mesh_sidecar_enforced_dry_run,
            mesh_sidecar_identity_narrowing,
            mesh_config_authority_id,
            mesh_config_k8s_authority_id,
            mesh_config_revision_adopt_secs,
            mesh_egress_stream_enabled,
            mesh_egress_stream_allow_plaintext,
            mesh_peer_auth_live_reload_enabled,
            mesh_request_auth_require_exp,
            mesh_federation_poll_interval_seconds,
            mesh_federation_poll_timeout_seconds,
            mesh_federation_max_stale_seconds,
            mesh_federation_fail_open,
            mesh_remote_discovery_poll_interval_seconds,
            mesh_remote_discovery_poll_timeout_seconds,
            mesh_remote_discovery_max_stale_seconds,
            mesh_remote_discovery_credentials,
            mesh_cluster_audience,
            mesh_locality_lb_strict,
            mesh_node_waypoint_idle_gc_interval_secs,
            mesh_node_waypoint_pod_registry_dir,
            mesh_app_probe_max_connections,
            mesh_app_probe_max_connections_per_ip,
            mesh_app_probe_max_active_probes,
            mesh_node_waypoint_relay_pod_uid,
            mesh_svid_rotation_drain_seconds,
            mesh_policy_deny_log_capacity,
            node_agent_proxy_mode,
            node_agent_admin_enabled,
            node_agent_hbone_redirect_port,
            node_agent_cni_enabled,
            node_agent_cni_socket_path,
            k8s_controller_enabled,
            k8s_pod_discovery_enabled,
            k8s_allow_selectorless_external_endpoints,
            k8s_controller_namespace,
            k8s_node_locality_enabled,
            k8s_watch_namespaces,
            k8s_kubeconfig_path,
            k8s_reconcile_debounce_ms,
            k8s_full_sync_interval_secs,
            k8s_watch_idle_relist_secs,
            k8s_watch_istio_crds,
            k8s_watch_mesh_config,
            k8s_watch_gateway_api_crds,
            k8s_trust_domain,
            k8s_cluster_domain,
            k8s_istio_root_namespace,
            gateway_api_data_plane_service_namespace,
            gateway_api_data_plane_service_name,
            gateway_api_status_address,
            dp_grpc_tls_ca_cert_path,
            dp_grpc_tls_client_cert_path,
            dp_grpc_tls_client_key_path,
            dp_grpc_tls_no_verify,
            max_header_size_bytes,
            max_single_header_size_bytes,
            max_header_count,
            max_proxy_hops,
            max_request_body_size_bytes,
            max_response_body_size_bytes,
            response_buffer_fallback_max_bytes,
            response_buffer_max_total_bytes,
            request_buffer_fallback_max_bytes,
            request_buffer_max_total_bytes,
            request_decode_max_total_bytes,
            response_buffer_cutoff_bytes,
            h2_coalesce_target_bytes,
            response_coalesce_flush_ms,
            max_url_length_bytes,
            max_query_params,
            max_grpc_recv_size_bytes,
            max_websocket_frame_size_bytes,
            websocket_write_buffer_size,
            websocket_tunnel_mode,
            websocket_idle_timeout_seconds,
            websocket_max_lifetime_seconds,
            authenticated_stream_max_lifetime_seconds,
            websocket_max_incomplete_message_frames,
            websocket_max_incomplete_message_seconds,
            websocket_permessage_deflate_max_message_bytes,
            max_credentials_per_type,
            http_header_read_timeout_seconds,
            http_client_write_timeout_seconds,
            frontend_tls_handshake_timeout_seconds,
            dns_overrides,
            dns_resolver_address,
            dns_resolver_hosts_file,
            dns_order,
            dns_ttl_override,
            dns_min_ttl,
            dns_stale_ttl,
            dns_error_ttl,
            dns_cache_max_size,
            dns_warmup_concurrency,
            dns_slow_threshold_ms,
            dns_refresh_threshold_percent,
            dns_failed_retry_interval,
            dns_try_tcp_on_error,
            dns_num_concurrent_reqs,
            dns_max_active_requests,
            dns_max_concurrent_refreshes,
            tls_ca_bundle_path,
            backend_tls_client_cert_path,
            backend_tls_client_key_path,
            gateway_svid_cert_path,
            gateway_svid_key_path,
            gateway_svid_trust_bundle_path,
            gateway_spiffe_id,
            frontend_tls_client_ca_bundle_path,
            frontend_tls_ocsp_response_source,
            admin_tls_ocsp_response_source,
            admin_tls_client_ca_bundle_path,
            tls_no_verify,
            admin_read_only,
            admin_audit_enabled,
            audit_retention_days,
            audit_retention_max_rows,
            admin_audit_pipeline,
            admin_require_namespace_claim,
            gateway_listener_failure_fails_readiness,
            diagnostic_refs,
            diagnostic_ref_ttl_seconds,
            diagnostic_ref_max_entries,
            diagnostic_ref_lookup_rate_per_second,
            diagnostic_ref_replica_tag,
            admin_tls_no_verify,
            enable_http3,
            http3_advertised_port,
            http3_idle_timeout,
            http3_max_streams,
            http3_stream_receive_window,
            http3_receive_window,
            http3_send_window,
            http3_backend_stream_receive_window,
            http3_backend_receive_window,
            http3_backend_send_window,
            http3_connections_per_backend,
            http3_pool_idle_timeout_seconds,
            http3_coalesce_min_bytes,
            http3_coalesce_max_bytes,
            http3_flush_interval_micros,
            http3_request_body_channel_capacity,
            http3_websocket_enabled,
            http3_connect_udp_enabled,
            http3_connect_udp_max_sessions,
            http3_connect_udp_max_sessions_per_ip,
            http3_connect_udp_idle_timeout_seconds,
            http3_connect_udp_max_datagram_bytes,
            h3_request_body_drain_ms,
            http3_initial_mtu,
            http3_max_unvalidated_handshakes,
            pool_warmup_enabled,
            pool_http1_direct,
            pool_warmup_concurrency,
            pool_cleanup_interval_seconds,
            backend_capability_refresh_interval_secs,
            router_cache_max_entries,
            tcp_idle_timeout_seconds,
            tcp_half_close_max_wait_seconds,
            stream_sni_plaintext_fallback,
            udp_max_sessions,
            udp_cleanup_interval_seconds,
            udp_recvmmsg_batch_size,
            adaptive_buffer_enabled,
            adaptive_batch_limit_enabled,
            adaptive_buffer_ewma_alpha,
            adaptive_buffer_min_size,
            adaptive_buffer_max_size,
            adaptive_buffer_default_size,
            adaptive_batch_limit_default,
            fips_mode,
            fips_required_provider,
            tls_aead_backend,
            tls_min_version,
            tls_max_version,
            tls_cipher_suites,
            tls_prefer_server_cipher_order,
            tls_curves,
            tls_session_cache_size,
            tls_max_material_size_bytes,
            tls_source_max_blocking_concurrency,
            tls_source_load_timeout_seconds,
            service_discovery_max_response_body_bytes,
            service_discovery_max_error_body_bytes,
            service_discovery_body_budget_bytes,
            service_discovery_max_stale_seconds,
            service_discovery_stale_policy,
            service_discovery_allow_unbounded_stale,
            tls_cert_expiry_warning_days,
            tls_crl_expiry_warning_days,
            tls_inventory_snapshot_ttl_seconds,
            tls_early_data_methods,
            stream_proxy_bind_address,
            stream_gateway_ref,
            dtls_cert_path,
            dtls_key_path,
            dtls_client_ca_cert_path,
            dtls_max_plaintext_bytes,
            dtls_record_overhead_bytes,
            trusted_proxies,
            backend_allow_ips,
            add_via_header,
            via_pseudonym,
            add_forwarded_header,
            real_ip_header,
            frontend_proxy_protocol_http,
            frontend_proxy_protocol_https,
            frontend_proxy_protocol_trusted_cidrs,
            basic_auth_hmac_secret,
            datagram_proxy_protocol_secret,
            plugin_http_slow_threshold_ms,
            plugin_http_max_retries,
            plugin_http_retry_delay_ms,
            tls_crl_file_path,
            admin_allowed_cidrs,
            metrics_allowed_cidrs,
            metrics_bearer_token,
            admin_max_connections,
            admin_max_connections_per_ip,
            admin_restore_max_body_size_mib,
            admin_spec_max_body_size_mib,
            admin_spec_external_refs_enabled,
            admin_spec_external_refs_file_root,
            admin_spec_external_refs_allowed_origins,
            admin_spec_external_refs_allow_http_origins,
            admin_spec_external_refs_max_documents,
            admin_spec_external_refs_max_document_bytes,
            admin_spec_external_refs_max_aggregate_bytes,
            admin_spec_external_refs_max_refs,
            admin_spec_external_refs_max_uri_length,
            admin_spec_external_refs_max_redirects,
            admin_spec_external_refs_max_nesting,
            admin_spec_external_refs_connect_timeout_ms,
            admin_spec_external_refs_request_timeout_ms,
            admin_spec_external_refs_total_timeout_ms,
            admin_spec_external_ref_policy,
            admin_body_read_timeout_seconds,
            admin_http2_max_concurrent_streams,
            admin_http2_max_header_list_size_bytes,
            migrate_action,
            migrate_dry_run,
            auto_apply_plugin_migrations,
            worker_threads,
            blocking_threads,
            max_connections,
            max_requests,
            max_concurrent_requests_per_ip,
            per_ip_ipv6_prefix,
            per_ip_cleanup_interval_seconds,
            max_concurrent_fault_delays,
            circuit_breaker_cache_max_entries,
            pool_shard_amount,
            status_counts_max_entries,
            runtime_metrics_system_sample_interval_ms,
            runtime_metrics_window_1m_seconds,
            runtime_metrics_window_5m_seconds,
            runtime_metrics_log_counter_enabled,
            runtime_metrics_cache_ttl_ms,
            runtime_metrics_pool_tracking_enabled,
            runtime_metrics_status_tracking_enabled,
            tcp_listen_backlog,
            accept_threads,
            frontend_h2_initial_stream_window_size,
            frontend_h2_initial_connection_window_size,
            frontend_h2_max_frame_size,
            server_http2_max_concurrent_streams,
            server_http2_max_pending_accept_reset_streams,
            server_http2_max_local_error_reset_streams,
            websocket_max_connections,
            websocket_max_connections_per_ip,
            tcp_max_connections_per_ip,
            udp_max_sessions_per_ip,
            overload_check_interval_ms,
            overload_fd_pressure_threshold,
            overload_fd_critical_threshold,
            overload_conn_pressure_threshold,
            overload_conn_critical_threshold,
            overload_req_pressure_threshold,
            overload_req_critical_threshold,
            overload_loop_warn_us,
            overload_loop_critical_us,
            shutdown_drain_seconds,
            shutdown_predrain_seconds,
            status_metrics_window_seconds,
            tcp_fastopen_enabled,
            tcp_fastopen_queue_len,
            ktls_enabled,
            io_uring_splice_enabled,
            udp_gso_enabled,
            udp_pktinfo_enabled,
            so_busy_poll_us,
        };

        config.validate()?;
        Ok(config)
    }

    /// Build an [`OverloadConfig`] from the parsed env vars.
    pub fn overload_config(&self) -> crate::overload::OverloadConfig {
        crate::overload::OverloadConfig {
            check_interval_ms: self.overload_check_interval_ms,
            fd_pressure_threshold: self.overload_fd_pressure_threshold,
            fd_critical_threshold: self.overload_fd_critical_threshold,
            conn_pressure_threshold: self.overload_conn_pressure_threshold,
            conn_critical_threshold: self.overload_conn_critical_threshold,
            req_pressure_threshold: self.overload_req_pressure_threshold,
            req_critical_threshold: self.overload_req_critical_threshold,
            loop_warn_us: self.overload_loop_warn_us,
            loop_critical_us: self.overload_loop_critical_us,
        }
    }

    /// Parsed `FERRUM_DP_CONFIG_STALE_ACTION` (issue #3726). An unrecognized
    /// value is an error, never a silent downgrade to the weaker mode.
    pub fn dp_config_stale_action_parsed(
        &self,
    ) -> Result<crate::dp_config_freshness::StaleAction, String> {
        crate::dp_config_freshness::StaleAction::parse(&self.dp_config_stale_action)
    }

    /// Configured maximum age of the DP's applied config snapshot.
    /// `Duration::ZERO` means the bound is disabled.
    pub fn dp_config_max_stale(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.dp_config_max_stale_seconds)
    }

    /// Configured maximum age of the CP's last revalidated trust generation
    /// (issue #3813). `Duration::ZERO` means unbounded retention, which
    /// [`Self::validate`] admits only behind the explicit unsafe opt-in.
    pub fn cp_dp_trust_max_stale(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.cp_dp_trust_max_stale_seconds)
    }

    /// Fail closed on a CP stale-trust policy that cannot mean what it says.
    ///
    /// Two shapes are refused, both only when a trust bundle is actually
    /// watched. An unbounded window without the explicit opt-in would silently
    /// restore "retain a verifier nobody can revalidate, forever, while
    /// ready". A bound shorter than three poll intervals would latch on a
    /// perfectly healthy control plane, because the age it measures is reset
    /// only by a completed reload.
    fn validate_cp_trust_stale_policy(&self) -> Result<(), String> {
        if self.cp_dp_grpc_trust_bundle_path.is_none() {
            return Ok(());
        }
        if self.cp_dp_trust_max_stale_seconds == 0 {
            if !self.cp_dp_trust_allow_unbounded_stale {
                return Err(
                    "FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS=0 keeps this control plane authorizing \
                     with a trust generation it can no longer revalidate for an unbounded time, \
                     so a credential an operator removed from the bundle stays usable until the \
                     process restarts. Set a finite bound, or set \
                     FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE=true to accept that risk \
                     explicitly."
                        .to_string(),
                );
            }
            return Ok(());
        }
        let minimum = self.secret_refresh_interval_seconds.saturating_mul(3);
        if self.cp_dp_trust_max_stale_seconds < minimum {
            return Err(format!(
                "FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS ({}) is below three trust-bundle poll \
                 intervals ({minimum}s at FERRUM_SECRET_REFRESH_INTERVAL_SECONDS={}). The bound \
                 is measured from the last accepted reload, so a healthy control plane would \
                 cross it between polls and refuse its own data planes. Raise the bound or lower \
                 the poll interval.",
                self.cp_dp_trust_max_stale_seconds, self.secret_refresh_interval_seconds
            ));
        }
        Ok(())
    }

    /// Refuse overlapping binary-owned TCP listeners before any socket binds.
    /// Distinct specific addresses may share a port; wildcard and dual-stack
    /// binds overlap all addresses they can receive on. Port zero is disabled.
    pub fn validate_gateway_listener_bindings(&self) -> Result<(), String> {
        use std::net::{IpAddr, SocketAddr};

        let serving = matches!(
            self.mode,
            OperatingMode::Database
                | OperatingMode::File
                | OperatingMode::DataPlane
                | OperatingMode::Mesh
        );
        if !serving && self.mode != OperatingMode::ControlPlane {
            return Ok(());
        }
        let proxy_ip = self
            .proxy_bind_address
            .parse::<IpAddr>()
            .map_err(|_| "FERRUM_PROXY_BIND_ADDRESS must be an IP address".to_string())?;
        let admin_ip = self
            .admin_bind_address
            .parse::<IpAddr>()
            .map_err(|_| "FERRUM_ADMIN_BIND_ADDRESS must be an IP address".to_string())?;
        let mut listeners = Vec::new();
        if serving {
            listeners.push((
                "FERRUM_PROXY_HTTP_PORT",
                SocketAddr::new(proxy_ip, self.proxy_http_port),
            ));
            if self.frontend_tls_cert_path.is_some() && self.frontend_tls_key_path.is_some() {
                listeners.push((
                    "FERRUM_PROXY_HTTPS_PORT",
                    SocketAddr::new(proxy_ip, self.proxy_https_port),
                ));
            }
        }
        listeners.push((
            "FERRUM_ADMIN_HTTP_PORT",
            SocketAddr::new(admin_ip, self.admin_http_port),
        ));
        if self.admin_https_listener_enabled() {
            listeners.push((
                "FERRUM_ADMIN_HTTPS_PORT",
                SocketAddr::new(admin_ip, self.admin_https_port),
            ));
        }
        if self.mode == OperatingMode::ControlPlane
            && let Some(addr) = &self.cp_grpc_listen_addr
        {
            let addr = addr.parse::<SocketAddr>().map_err(|_| {
                "FERRUM_CP_GRPC_LISTEN_ADDR must be an IP socket address".to_string()
            })?;
            listeners.push(("FERRUM_CP_GRPC_LISTEN_ADDR", addr));
        }
        for (index, (left_key, left)) in listeners.iter().enumerate() {
            if left.port() == 0 {
                continue;
            }
            for (right_key, right) in &listeners[index + 1..] {
                if left.port() != right.port() {
                    continue;
                }
                // Canonicalize IPv4-mapped IPv6 addresses before comparison.
                let canonical = |ip: IpAddr| match ip {
                    IpAddr::V6(ip) => ip
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(ip)),
                    ip => ip,
                };
                let left_ip = canonical(left.ip());
                let right_ip = canonical(right.ip());
                let overlap = left_ip == right_ip
                    || (left_ip.is_unspecified() && (left_ip.is_ipv6() || right_ip.is_ipv4()))
                    || (right_ip.is_unspecified() && (right_ip.is_ipv6() || left_ip.is_ipv4()));
                if overlap {
                    return Err(format!(
                        "{left_key} and {right_key} configure overlapping listener binds; \
                         choose distinct ports or non-overlapping bind addresses"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Build a `SocketAddr` from the proxy bind address and the given port.
    /// The bind address is validated at config load time, so the parse is safe.
    pub fn proxy_socket_addr(&self, port: u16) -> std::net::SocketAddr {
        let ip: std::net::IpAddr = self
            .proxy_bind_address
            .parse()
            .expect("proxy_bind_address validated at config load");
        std::net::SocketAddr::new(ip, port)
    }

    /// Build a `SocketAddr` from the admin bind address and the given port.
    pub fn admin_socket_addr(&self, port: u16) -> std::net::SocketAddr {
        let ip: std::net::IpAddr = self
            .admin_bind_address
            .parse()
            .expect("admin_bind_address validated at config load");
        std::net::SocketAddr::new(ip, port)
    }

    /// Whether a **binary-owned** admin HTTPS listener should be started: TLS
    /// cert and key are configured AND `FERRUM_ADMIN_HTTPS_PORT` is not the
    /// disable sentinel (`0`). Every serving mode must gate creation of a
    /// listener it binds itself, plus the matching TLS reload watchers and
    /// startup signals, on this predicate — with port 0 the process must never
    /// bind an ephemeral admin HTTPS socket.
    ///
    /// This predicate is deliberately EnvConfig-only, so it does not describe
    /// listeners the process did not bind. Embedded file mode
    /// (`file::serve` with `ServeOptions.admin_https`) can serve a caller-owned,
    /// already-bound HTTPS socket under port 0 when both admin TLS paths are
    /// configured: the pre-bound listener wins over the port setting, loads
    /// the TLS material, and sets up frontend TLS live reload, starting the
    /// watcher when enabled. Without both TLS paths, file mode drops the socket
    /// unused. The `ferrum-edge` binary never passes a pre-bound socket, so for
    /// the binary this predicate alone decides the listener.
    ///
    /// It is also config-level, and therefore says nothing about
    /// `secrets::resolve_all_env_secrets()`, which runs before `EnvConfig` is
    /// parsed: suffixed admin TLS inputs are resolved (and can fail startup)
    /// regardless of this gate.
    pub fn admin_https_listener_enabled(&self) -> bool {
        self.admin_https_port != 0
            && self.admin_tls_cert_path.is_some()
            && self.admin_tls_key_path.is_some()
    }

    /// Whether the operator explicitly requested admin HTTPS configuration.
    ///
    /// True when `FERRUM_ADMIN_HTTPS_PORT` was present in env/`ferrum.conf`,
    /// either admin TLS cert/key path is set, a client CA / OCSP source is set,
    /// or `FERRUM_ADMIN_TLS_NO_VERIFY=true`. The inherited global default port
    /// `9443` with none of those signals is **not** an explicit request — that
    /// is the raw binary HTTP-only compatibility posture (issue #3704). Port
    /// `0` remains the unconditional HTTPS disable sentinel even when TLS
    /// intent fields are present.
    pub fn admin_https_explicitly_requested(&self) -> bool {
        self.admin_https_port_configured
            || self.admin_tls_cert_path.is_some()
            || self.admin_tls_key_path.is_some()
            || self.admin_tls_client_ca_bundle_path.is_some()
            || self.admin_tls_ocsp_response_source.is_some()
            || self.admin_tls_no_verify
    }

    /// The settings that make [`Self::admin_https_explicitly_requested`] true,
    /// by name (never value), in a fixed order, so a fail-closed diagnostic
    /// can name the setting that actually requested admin HTTPS (#7784). A
    /// path field that its `_SOURCE` spelling also populates names both, since
    /// the resolved value does not record which one was set.
    pub fn admin_https_request_signals(&self) -> Vec<&'static str> {
        [
            (self.admin_https_port_configured, "FERRUM_ADMIN_HTTPS_PORT"),
            (
                self.admin_tls_cert_path.is_some(),
                "FERRUM_ADMIN_TLS_CERT_PATH (or FERRUM_ADMIN_TLS_CERT_SOURCE)",
            ),
            (
                self.admin_tls_key_path.is_some(),
                "FERRUM_ADMIN_TLS_KEY_PATH (or FERRUM_ADMIN_TLS_KEY_SOURCE)",
            ),
            (
                self.admin_tls_client_ca_bundle_path.is_some(),
                "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH (or FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_SOURCE)",
            ),
            (
                self.admin_tls_ocsp_response_source.is_some(),
                "FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE",
            ),
            (self.admin_tls_no_verify, "FERRUM_ADMIN_TLS_NO_VERIFY=true"),
        ]
        .into_iter()
        .filter_map(|(present, name)| present.then_some(name))
        .collect()
    }

    /// Classify the network exposure of the **plaintext** admin HTTP listener
    /// (`FERRUM_ADMIN_HTTP_PORT`). This is independent of whether an admin
    /// HTTPS listener is also configured: a TLS listener on the HTTPS port does
    /// not protect the separate plaintext HTTP port. To run admin TLS-only, set
    /// `FERRUM_ADMIN_HTTP_PORT=0`.
    ///
    /// Only a **loopback** bind is treated as safe. Any other bind — `0.0.0.0` /
    /// `::`, a public IP, or a private/VPC/link-local interface address — is
    /// reachable by other hosts on that network and is classified as exposed.
    pub fn admin_http_exposure(&self) -> AdminHttpExposure {
        if self.admin_http_port == 0 {
            return AdminHttpExposure::Disabled;
        }
        // An unparseable bind address is rejected separately in `validate()`;
        // treat it as non-exposing here so this method never panics.
        let Ok(ip) = self.admin_bind_address.parse::<std::net::IpAddr>() else {
            return AdminHttpExposure::Loopback;
        };
        // Loopback (127.0.0.0/8, ::1) is the only bind reachable solely from
        // within the host. Everything else (unspecified/public/private/
        // link-local) is reachable beyond loopback and must be protected.
        if ip.is_loopback() {
            return AdminHttpExposure::Loopback;
        }
        // An empty allowlist — or a catch-all one (a `/0` CIDR like `0.0.0.0/0`,
        // `::/0`, or an IPv4-mapped spelling the filter folds to a `/0`, which
        // the admin middleware then matches against every source) — provides no
        // real restriction, so the listener is still unrestricted. Reuse the
        // runtime filter's own canonicalization via `cidr_list_permits_all`.
        if self.admin_allowed_cidrs.trim().is_empty()
            || crate::proxy::client_ip::TrustedProxies::cidr_list_permits_all(
                &self.admin_allowed_cidrs,
            )
        {
            AdminHttpExposure::ReachableUnrestricted
        } else {
            AdminHttpExposure::ReachableAllowlisted
        }
    }

    /// Why an exposed plaintext admin listener counts as unrestricted, as the
    /// clause the startup refusal and warnings print after the bind address.
    ///
    /// An unset allowlist and a catch-all one ([`Self::admin_http_exposure`]
    /// treats a list that admits every address of either family, such as
    /// `0.0.0.0/0`, `::/0`, or `0.0.0.0/1,128.0.0.0/1`, as no restriction,
    /// whichever family the listener uses) need different remedies, so the
    /// message must not claim "no allowlist" to an operator who did set one
    /// (issue #7576).
    ///
    /// The text has no quote characters, because the startup diagnostic
    /// sanitizer withholds quoted spans.
    pub fn admin_allowlist_gap_clause(&self) -> &'static str {
        if self.admin_allowed_cidrs.trim().is_empty() {
            "with no FERRUM_ADMIN_ALLOWED_CIDRS allowlist"
        } else {
            "with a FERRUM_ADMIN_ALLOWED_CIDRS allowlist that covers an entire address family \
             (for example 0.0.0.0/0, ::/0, or 0.0.0.0/1,128.0.0.0/1), which this check does not \
             count as a restriction, whichever family the listener uses"
        }
    }

    /// The peer address the admin listener sees for a local `ferrum-edge
    /// health` run with no `--host` (the official image's `HEALTHCHECK` and the
    /// documented exec probes), when it is known.
    ///
    /// Only a wildcard bind has a known source: the CLI then targets loopback,
    /// so the probe arrives from `127.0.0.1` for `0.0.0.0`, `::1` for `::`, and
    /// `::ffff:127.0.0.1` for the IPv4-mapped wildcard `::ffff:0.0.0.0` (an
    /// IPv6 socket reports the mapped form, which IPv4 rules and IPv6 rules
    /// covering it both admit). For a specific bind the CLI targets the bind
    /// address and the OS picks the source, so this returns `None`, as it does
    /// for a bind that does not parse (startup validation reports that).
    pub fn admin_local_health_probe_source(&self) -> Option<std::net::IpAddr> {
        Self::local_health_probe_source_for_bind(&self.admin_bind_address)
    }

    fn local_health_probe_source_for_bind(bind: &str) -> Option<std::net::IpAddr> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        match bind.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) if ip.is_unspecified() => Some(Ipv4Addr::LOCALHOST.into()),
            IpAddr::V6(ip) if ip.is_unspecified() => Some(Ipv6Addr::LOCALHOST.into()),
            IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified()) => {
                Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()))
            }
            _ => None,
        }
    }

    /// Whether this mode runs the admin listener a local `ferrum-edge health`
    /// probe would connect to: plaintext when `FERRUM_ADMIN_HTTP_PORT` is
    /// nonzero, otherwise HTTPS when it is enabled (the CLI switches to TLS
    /// when plaintext is disabled). Node-agent admin is opt-in.
    fn admin_health_probe_listener_active(&self) -> bool {
        let serves_admin = match self.mode {
            OperatingMode::Database
            | OperatingMode::File
            | OperatingMode::ControlPlane
            | OperatingMode::DataPlane
            | OperatingMode::Mesh => true,
            OperatingMode::NodeAgent => self.node_agent_admin_enabled,
            _ => false,
        };
        serves_admin && (self.admin_http_port != 0 || self.admin_https_listener_enabled())
    }

    /// The source address of a local `ferrum-edge health` probe that
    /// `FERRUM_ADMIN_ALLOWED_CIDRS` will refuse, so the container `HEALTHCHECK`
    /// and exec probes fail while the gateway serves normally (issue #7576).
    /// IPv4-mapped sources are returned in IPv4 form, for display.
    ///
    /// The allowlist is enforced at TCP accept for every source, loopback
    /// included. Returns `None` when no allowlist is set, the list does not
    /// parse (startup validation reports that), no admin listener the probe
    /// would use is active, the probe source is not known
    /// ([`Self::admin_local_health_probe_source`]), or the list admits it.
    pub fn admin_allowlist_refused_health_probe(&self) -> Option<std::net::IpAddr> {
        self.admin_allowlist_refused_health_probe_at(&self.admin_bind_address)
    }

    /// [`Self::admin_allowlist_refused_health_probe`] for the admin listener's
    /// effective bind address, when the mode binds somewhere other than
    /// `FERRUM_ADMIN_BIND_ADDRESS` (node-agent admin with only an allowlist
    /// set binds `0.0.0.0` while `FERRUM_ADMIN_BIND_ADDRESS` keeps its
    /// `127.0.0.1` default, which is where the CLI connects, so the probe
    /// arrives from loopback as for any IPv4 wildcard bind).
    pub fn admin_allowlist_refused_health_probe_at(
        &self,
        effective_bind: &str,
    ) -> Option<std::net::IpAddr> {
        if self.admin_allowed_cidrs.trim().is_empty() || !self.admin_health_probe_listener_active()
        {
            return None;
        }
        let source = Self::local_health_probe_source_for_bind(effective_bind)?;
        let allowlist = crate::util::cidr::CidrSet::parse_strict(&self.admin_allowed_cidrs).ok()?;
        (!allowlist.contains(&source)).then(|| source.to_canonical())
    }

    /// The startup warning for an allowlist that refuses a local
    /// `ferrum-edge health` probe, or `None`, with the settings resolved as
    /// startup resolves them (environment, then the settings file).
    pub fn admin_health_probe_startup_warning(&self) -> Option<String> {
        self.admin_health_probe_startup_warning_with(super::conf_file::resolve_ferrum_var)
    }

    /// [`Self::admin_health_probe_startup_warning`] with the settings read
    /// through `lookup`. Uses the admin listener's effective bind: node-agent
    /// admin with only an allowlist set binds `0.0.0.0` (see
    /// [`crate::modes::node_agent::node_agent_effective_admin_bind`]); every
    /// other mode binds `FERRUM_ADMIN_BIND_ADDRESS`.
    pub fn admin_health_probe_startup_warning_with(
        &self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let effective_bind = if self.mode == OperatingMode::NodeAgent {
            crate::modes::node_agent::node_agent_effective_admin_bind(
                &self.admin_bind_address,
                lookup,
            )
        } else {
            self.admin_bind_address.clone()
        };
        let source = self.admin_allowlist_refused_health_probe_at(&effective_bind)?;
        let prefix = if source.is_ipv4() { 32 } else { 128 };
        Some(format!(
            "FERRUM_ADMIN_ALLOWED_CIDRS does not admit {source}, the address a local \
             `ferrum-edge health` connects from when the admin listener binds a wildcard \
             address, so health probes that read the same settings (the container image \
             HEALTHCHECK and exec probes) will be refused. Add {source}/{prefix} to \
             FERRUM_ADMIN_ALLOWED_CIDRS."
        ))
    }

    /// Allowlist advice for the local health probe, for the startup refusal
    /// (no quote characters: the startup sanitizer withholds quoted spans).
    /// A wildcard bind is probed over loopback. A specific bind is probed at
    /// that address from a source the OS picks; the message does not echo the
    /// address because it is a configuration value.
    fn admin_allowlist_health_probe_hint(&self) -> &'static str {
        match self
            .admin_local_health_probe_source()
            .map(|ip| ip.to_canonical())
        {
            Some(std::net::IpAddr::V4(_)) => {
                "include 127.0.0.1/32 so a local ferrum-edge health probe still connects"
            }
            Some(std::net::IpAddr::V6(_)) => {
                "include ::1/128 so a local ferrum-edge health probe still connects"
            }
            None => {
                "include the source address a local ferrum-edge health probe connects from: it \
                 targets the bind address and the OS picks the source, normally that same \
                 address"
            }
        }
    }

    /// Hard-fail guard for the admin API. Returns `Some(error)` when a
    /// `database`/`cp`-mode gateway would start a plaintext admin HTTP listener
    /// reachable beyond loopback with no (effective) `FERRUM_ADMIN_ALLOWED_CIDRS`
    /// allowlist and without the explicit `FERRUM_ALLOW_INSECURE_ADMIN_HTTP` dev
    /// opt-in.
    ///
    /// `FERRUM_ADMIN_READ_ONLY=true` blocks admin mutations, but it is not a
    /// substitute for loopback binding, TLS-only admin, or an effective IP
    /// allowlist: read-only admin still serves sensitive management-plane reads
    /// (for example unredacted backups), and plaintext listeners still expose
    /// operator bearer tokens on the network. The read-only modes
    /// (`file`/`dp`/`mesh`) warn instead of failing; the node-agent admin listener
    /// has its own safe-by-default loopback fallback.
    ///
    /// Pure (reads only `self`), so it is unit-testable without touching the
    /// process environment.
    pub fn admin_insecure_plaintext_startup_error(&self) -> Option<String> {
        if !matches!(
            self.mode,
            OperatingMode::Database | OperatingMode::ControlPlane
        ) {
            return None;
        }
        if self.admin_http_exposure() != AdminHttpExposure::ReachableUnrestricted {
            return None;
        }
        if self.allow_insecure_admin_http {
            return None;
        }
        Some(format!(
            "Refusing to start {mode:?} mode: the plaintext admin HTTP listener \
             (FERRUM_ADMIN_HTTP_PORT={port}) is bound to {bind:?}, a non-loopback address \
             reachable beyond this host, {gap}. The \
             admin API (read endpoints still serve sensitive management-plane data, e.g. \
             unredacted backups) and any operator bearer tokens would be served in cleartext to \
             every caller that can route to it and that the allowlist, if any, admits (a \
             private/VPC interface IP is still LAN-reachable). \
             Choose one: \
             (1) bind admin to loopback — FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1; \
             (2) restrict callers — FERRUM_ADMIN_ALLOWED_CIDRS=<cidr-list> that does not \
             cover a whole address family ({probe_hint}); \
             (3) serve admin over TLS and disable plaintext — set FERRUM_ADMIN_TLS_CERT_PATH \
             and FERRUM_ADMIN_TLS_KEY_PATH, then FERRUM_ADMIN_HTTP_PORT=0; \
             or (4) for local development only — FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true.",
            mode = self.mode,
            gap = self.admin_allowlist_gap_clause(),
            probe_hint = self.admin_allowlist_health_probe_hint(),
            port = crate::startup::quoted_config_value(
                "FERRUM_ADMIN_HTTP_PORT",
                &self.admin_http_port.to_string()
            ),
            bind = crate::startup::quoted_config_value(
                "FERRUM_ADMIN_BIND_ADDRESS",
                &self.admin_bind_address
            ),
        ))
    }

    /// Seconds the shutdown signal handler holds the accept loops open after
    /// SIGTERM/SIGINT, after the process-wide draining verdict is published.
    ///
    /// The window is honored by every mode that runs BOTH a listener an
    /// orchestrator steers traffic at AND the admin readiness surface that
    /// publishes `ready:false`:
    ///
    /// * `database` / `file` / `dp` / `mesh` — proxy + admin listeners.
    /// * `cp` — admin HTTP/HTTPS plus the CP gRPC (and optional xDS) listeners.
    ///   `mode=cp` is what the mesh chart's `controlPlane` and `ca` workloads
    ///   run, and both sit behind a ClusterIP Service whose endpoint set is
    ///   withdrawn by the readiness probe. `/health` derives `ready` from the
    ///   process-wide latch (`overload::shutdown_drain_announced`), which is
    ///   published before this window opens, and every CP listener is closed by
    ///   the same `shutdown_tx` broadcast this window delays — so the only
    ///   effect is that the CP keeps serving admin/gRPC while it is already
    ///   advertising not-ready. The bounded listener drain and the audit /
    ///   background / observability finalizers all run afterwards, unchanged.
    ///
    /// `injector`, `node_agent`, and `migrate` return 0: the injector is an
    /// admission webhook rather than a Ferrum serving listener, the node agent
    /// has no proxy listeners, and `migrate` exits on its own. Holding a
    /// non-serving mode open would only burn grace-period budget.
    pub fn effective_shutdown_predrain_seconds(&self) -> u64 {
        match self.mode {
            OperatingMode::Database
            | OperatingMode::File
            | OperatingMode::ControlPlane
            | OperatingMode::DataPlane
            | OperatingMode::Mesh => self.shutdown_predrain_seconds,
            OperatingMode::Injector | OperatingMode::NodeAgent | OperatingMode::Migrate => 0,
        }
    }

    /// Collect all ports reserved by the gateway's own listeners.
    ///
    /// Stream proxy `listen_port` values must not collide with these ports.
    /// Includes proxy HTTP/HTTPS, admin HTTP/HTTPS, and CP gRPC (when configured).
    pub fn reserved_gateway_ports(&self) -> std::collections::HashSet<u16> {
        let mut ports = std::collections::HashSet::new();
        // Port 0 means "disabled" — skip it so stream proxy validation
        // doesn't treat 0 as a reserved conflict.
        for &p in &[
            self.proxy_http_port,
            self.proxy_https_port,
            self.admin_http_port,
            self.admin_https_port,
        ] {
            if p != 0 {
                ports.insert(p);
            }
        }
        // CP gRPC listen address is "host:port" — extract the port if present.
        if let Some(ref addr) = self.cp_grpc_listen_addr
            && let Some(port_str) = addr.rsplit(':').next()
            && let Ok(port) = port_str.parse::<u16>()
            && port != 0
        {
            ports.insert(port);
        }
        // Mesh UDP TPROXY capture listener port (F3 §3.3): when UDP capture is
        // enabled the mesh runtime binds a real UDP socket on this port, so
        // reserve it for stream-listener validation. Otherwise a mesh UDP/DTLS
        // stream proxy or ServiceEntry declaring the same listen port passes
        // validation and then races the capture listener at startup, failing one
        // UDP bind and aborting startup (codex r4). Default-off, so non-capture
        // deployments are unaffected; a malformed setting is handled fail-closed
        // by the dedicated startup validation, so a parse error is ignored here.
        //
        // SIDECAR and Ambient host placement (#2013/#3288): the CURRENT-netns
        // capture listener
        // (`MeshRuntimeConfig::udp_capture_listener()`) binds this port in the
        // sidecar's own (pod) netns, so a UDP/DTLS stream proxy or ServiceEntry
        // declaring the same listen port would race that bind at startup —
        // reserve it. Ambient's default per-pod-netns producer binds inside each
        // enrolled pod and leaves the host port free, but the opt-in host-netns
        // placement binds the shared capture socket in the mesh proxy's own
        // namespace and therefore needs the same reservation. UNSET
        // `FERRUM_MESH_TOPOLOGY` defaults to `sidecar` in
        // `MeshRuntimeConfig::from_env_config`, so treat unset as sidecar here too.
        // MESH MODE ONLY (codex r2): `reserved_gateway_ports()` is shared by
        // file/database/CP/DP validation, where no mesh capture listener ever binds
        // (`MeshRuntimeConfig::listener_plan()` runs only in mesh mode). Reserving
        // the mesh-only UDP capture port outside mesh mode would wrongly reject a
        // valid UDP/DTLS stream proxy or ServiceEntry on it.
        let udp_capture_topology =
            crate::config::conf_file::resolve_ferrum_var("FERRUM_MESH_TOPOLOGY")
                .unwrap_or_else(|| "sidecar".to_string());
        let udp_capture_topology = udp_capture_topology.trim();
        if self.mode == OperatingMode::Mesh
            && let Ok(udp) = crate::capture::udp_capture_settings_from_env()
            && udp.udp_capture_enabled
            && udp.udp_outbound_port != 0
            && (udp_capture_topology.eq_ignore_ascii_case("sidecar")
                || (udp_capture_topology.eq_ignore_ascii_case("ambient")
                    && udp.udp_host_netns_enabled))
        {
            ports.insert(udp.udp_outbound_port);
        }
        ports
    }

    /// The URL a config store is opened with: `base_url`, the canonical
    /// `FERRUM_DB_TLS_*` parameters and, while FIPS mode is enforced, a guard
    /// against a PostgreSQL password that turns up after admission.
    fn config_store_url(&self, base_url: &str, db_type: &str) -> Result<String, String> {
        let url = self.append_db_tls_params_to_url(base_url, db_type)?;
        if crate::fips::is_enforcing() {
            return Ok(crate::fips::sql_client_auth::without_ambient_password(url));
        }
        Ok(url)
    }

    pub(crate) fn append_db_tls_params_to_url(
        &self,
        base_url: &str,
        db_type: &str,
    ) -> Result<String, String> {
        let Some(mode) = self.db_tls_mode else {
            return Ok(base_url.to_string());
        };

        if db_type == "mongodb"
            && let Some(source) = Self::mongodb_uri_tls_source(base_url)
        {
            return Err(format!(
                "FERRUM_DB_TLS_MODE conflicts with MongoDB URI TLS settings ({source}) in {}. Configure MongoDB TLS in exactly one source",
                redact_url(base_url)
            ));
        }

        Self::warn_on_existing_db_tls_url_params(base_url, db_type);

        let Some(params) = self.db_tls_params(db_type, mode)? else {
            return Ok(base_url.to_string());
        };

        if params.is_empty() {
            return Ok(base_url.to_string());
        }

        let separator = if base_url.contains('?') { "&" } else { "?" };
        Ok(format!("{}{}{}", base_url, separator, params.join("&")))
    }

    fn db_tls_params(&self, db_type: &str, mode: DbTlsMode) -> Result<Option<Vec<String>>, String> {
        let mut params = Vec::new();

        match db_type {
            "postgres" => {
                params.push(format!("sslmode={}", mode.postgres_value()));
                if mode.enables_tls() {
                    if matches!(mode, DbTlsMode::VerifyCa | DbTlsMode::VerifyFull)
                        && let Some(ref cert) = self.db_tls_ca_cert_path
                    {
                        params.push(format!(
                            "sslrootcert={}",
                            Self::db_tls_source_param_value(cert)
                        ));
                    }
                    if let Some(ref cert) = self.db_tls_client_cert_path {
                        params.push(format!("sslcert={}", Self::db_tls_source_param_value(cert)));
                    }
                    if let Some(ref key) = self.db_tls_client_key_path {
                        params.push(format!("sslkey={}", Self::db_tls_source_param_value(key)));
                    }
                }
            }
            "mysql" => {
                let mysql_mode = mode.mysql_value()?;
                params.push(format!("ssl-mode={}", mysql_mode));
                if mode.enables_tls() {
                    if matches!(mode, DbTlsMode::VerifyCa | DbTlsMode::VerifyFull)
                        && let Some(ref cert) = self.db_tls_ca_cert_path
                    {
                        params.push(format!("ssl-ca={}", Self::db_tls_source_param_value(cert)));
                    }
                    if let Some(ref cert) = self.db_tls_client_cert_path {
                        params.push(format!(
                            "ssl-cert={}",
                            Self::db_tls_source_param_value(cert)
                        ));
                    }
                    if let Some(ref key) = self.db_tls_client_key_path {
                        params.push(format!("ssl-key={}", Self::db_tls_source_param_value(key)));
                    }
                }
            }
            _ => return Ok(None),
        }

        Ok(Some(params))
    }

    /// Encode a source reference, never resolve it or create an unowned PEM.
    /// Pool construction resolves these values through `SqlTlsSnapshot`.
    fn db_tls_source_param_value(source_value: &str) -> String {
        // Query delimiters (including '+' and '%') must round-trip literally:
        // provider selectors and inline PEM must not become extra SQL options.
        // Preserve ordinary path separators for readable file-backed URLs.
        url::form_urlencoded::byte_serialize(source_value.as_bytes())
            .collect::<String>()
            .replace("%2F", "/")
            .replace("%3A", ":")
    }

    fn warn_on_existing_db_tls_url_params(base_url: &str, db_type: &str) {
        let existing = Self::existing_db_tls_url_params(base_url, db_type);
        if existing.is_empty() {
            return;
        }

        let existing_tls_params = existing.join(",");
        let redacted_url = redact_url(base_url);
        match db_type {
            "postgres" | "mysql" => tracing::warn!(
                db_type,
                url = %crate::startup::sanitize_startup_cause(format!("{redacted_url:?}"), &[]),
                existing_tls_params = %existing_tls_params,
                "FERRUM_DB_TLS_MODE is set but the database URL already contains potentially TLS-related query parameters; env-derived TLS parameters will be appended and duplicate or overlapping driver options can be ambiguous. Remove URL TLS parameters or unset FERRUM_DB_TLS_MODE"
            ),
            _ => {}
        }
    }

    fn existing_db_tls_url_params(base_url: &str, db_type: &str) -> Vec<String> {
        let tls_param_names = Self::db_tls_url_param_names(db_type);
        if tls_param_names.is_empty() {
            return Vec::new();
        }

        let Ok(parsed) = url::Url::parse(base_url) else {
            return Vec::new();
        };

        let mut existing = Vec::new();
        for (name, _) in parsed.query_pairs() {
            let name = name.to_ascii_lowercase();
            if tls_param_names.iter().any(|known| name == *known) && !existing.contains(&name) {
                existing.push(name);
            }
        }
        existing
    }

    fn mongodb_uri_tls_source(base_url: &str) -> Option<String> {
        let explicit = Self::mongodb_uri_tls_query_params(base_url);
        if !explicit.is_empty() {
            return Some(explicit.join(","));
        }
        if base_url
            .get(..14)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("mongodb+srv://"))
        {
            return Some("mongodb+srv implicit TLS".to_string());
        }
        None
    }

    /// Extract MongoDB TLS/SSL query option names from a connection string
    /// without going through `url::Url`, which rejects the common multi-host
    /// seed-list authority (`mongodb://db0:27017,db1:27017/ferrum?tls=true`) as
    /// unparseable and would silently miss the TLS option. Only the query
    /// portion is inspected, so no credential/authority material is retained.
    fn mongodb_uri_tls_query_params(base_url: &str) -> Vec<String> {
        let tls_param_names = Self::db_tls_url_param_names("mongodb");
        let Some((_, query)) = base_url.rsplit_once('?') else {
            return Vec::new();
        };
        // Strip any fragment and split on the `&`/`;` option separators that
        // MongoDB connection strings accept.
        let query = query.split('#').next().unwrap_or(query);
        let mut existing = Vec::new();
        for pair in query.split(['&', ';']) {
            let Some((name, _)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            if tls_param_names.iter().any(|known| name == *known) && !existing.contains(&name) {
                existing.push(name);
            }
        }
        existing
    }

    fn db_tls_url_param_names(db_type: &str) -> &'static [&'static str] {
        match db_type {
            "postgres" => &["sslmode", "sslrootcert", "sslcert", "sslkey", "tls", "ssl"],
            "mysql" => &[
                "ssl-mode", "ssl_mode", "ssl-ca", "ssl_ca", "ssl-cert", "ssl_cert", "ssl-key",
                "ssl_key", "tls", "ssl",
            ],
            "mongodb" => &[
                "tls",
                "ssl",
                "tlsinsecure",
                "tlsallowinvalidcertificates",
                "tlsallowinvalidhostnames",
                "tlscafile",
                "tlscertificatekeyfile",
                "tlscertificatekeyfilepassword",
                "tlsdisableocspendpointcheck",
            ],
            _ => &[],
        }
    }

    /// Mode-selecting TLS query parameter names for a SQL dialect.
    ///
    /// Subset of [`Self::db_tls_url_param_names`] that chooses the TLS
    /// verification policy (`sslmode` for PostgreSQL; `ssl-mode` / `ssl_mode`
    /// for MySQL). Kept adjacent to the full vocabulary so the FIPS gate and
    /// URL-append path agree on which keys name the mode.
    pub(crate) fn db_tls_mode_url_param_names(db_type: &str) -> &'static [&'static str] {
        match db_type {
            "postgres" => &["sslmode"],
            "mysql" => &["ssl-mode", "ssl_mode"],
            _ => &[],
        }
    }

    /// Whether `value` is a peer-authenticating TLS mode for `db_type`.
    fn sql_url_tls_mode_is_verifying(db_type: &str, value: &str) -> bool {
        match db_type {
            "postgres" => {
                value.eq_ignore_ascii_case("verify-ca") || value.eq_ignore_ascii_case("verify-full")
            }
            "mysql" => {
                value.eq_ignore_ascii_case("VERIFY_CA")
                    || value.eq_ignore_ascii_case("VERIFY_IDENTITY")
            }
            _ => false,
        }
    }

    /// Inspect a PostgreSQL/MySQL URL for a peer-authenticating TLS mode.
    ///
    /// Admits only when every recognized mode-selecting query parameter is a
    /// verifying value and at least one is present. Unparseable URLs fail
    /// closed as [`SqlUrlTlsPeerAuth::Absent`] — verification cannot be
    /// demonstrated. Never retains the URL or credentials.
    pub(crate) fn sql_url_tls_peer_auth(base_url: &str, db_type: &str) -> SqlUrlTlsPeerAuth {
        let mode_params = Self::db_tls_mode_url_param_names(db_type);
        let expected_param = mode_params.first().copied().unwrap_or("sslmode");

        let Ok(parsed) = url::Url::parse(base_url) else {
            return SqlUrlTlsPeerAuth::Absent { expected_param };
        };

        let mut found: Vec<(&'static str, String)> = Vec::new();
        for (name, value) in parsed.query_pairs() {
            let name = name.to_ascii_lowercase();
            if let Some(&canonical) = mode_params.iter().find(|known| name == **known) {
                found.push((canonical, value.into_owned()));
            }
        }

        if found.is_empty() {
            return SqlUrlTlsPeerAuth::Absent { expected_param };
        }

        for (param, value) in &found {
            if !Self::sql_url_tls_mode_is_verifying(db_type, value) {
                return SqlUrlTlsPeerAuth::Unverified { param };
            }
        }
        SqlUrlTlsPeerAuth::Verified
    }

    pub fn db_tls_enabled(&self) -> bool {
        self.db_tls_mode.is_some_and(DbTlsMode::enables_tls)
    }

    /// The setting that keeps a requested
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true` from taking
    /// effect, or `None` when it was not requested or can take effect. The
    /// opt-in needs the Node watch: without it a Node address, or the IP of a
    /// Pod outside the Pod watch scope, cannot be told from an external host.
    pub fn k8s_selectorless_external_endpoints_inactive_reason(&self) -> Option<&'static str> {
        if !self.k8s_allow_selectorless_external_endpoints {
            None
        } else if !self.k8s_controller_enabled {
            Some("FERRUM_K8S_CONTROLLER_ENABLED=false")
        } else if !self.k8s_pod_discovery_enabled {
            Some("FERRUM_K8S_POD_DISCOVERY_ENABLED=false")
        } else if !self.k8s_node_locality_enabled {
            Some("FERRUM_K8S_NODE_LOCALITY_ENABLED=false")
        } else {
            None
        }
    }

    /// Whether `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true` was
    /// requested and the Node watch it needs is configured. Each reconcile
    /// additionally requires at least one observed Node.
    pub fn k8s_selectorless_external_endpoints_active(&self) -> bool {
        self.k8s_allow_selectorless_external_endpoints
            && self
                .k8s_selectorless_external_endpoints_inactive_reason()
                .is_none()
    }

    pub fn mongodb_tls_allows_invalid_certs(&self) -> bool {
        // SECURITY: MongoDB maps `FERRUM_DB_TLS_MODE=require` to
        // `TlsOptions::allow_invalid_certificates=true`: encryption is required,
        // but server CA and hostname verification are intentionally disabled.
        self.db_tls_mode
            .is_some_and(DbTlsMode::allows_invalid_certificates)
    }

    /// Returns the database URL with canonical `FERRUM_DB_TLS_*` query
    /// parameters appended for PostgreSQL and MySQL. SQLite and MongoDB URLs are
    /// returned unchanged: SQLite has no network TLS, and MongoDB uses driver
    /// `TlsOptions` or MongoDB URI TLS options.
    ///
    /// This is an I/O-free source URL, not necessarily a native SQLx URL:
    /// TLS values retain paths, provider URIs, or inline PEM until pool creation
    /// snapshots them. It never owns or returns temporary paths. Do not log it.
    /// SQL consumers must use Ferrum's snapshot-aware pool constructors (for
    /// custom plugins, [`EffectiveSqlBackend::connect_lazy`]).
    ///
    /// The `Err` path is reachable only if `validate_db_tls_config()` was not
    /// called first (defense-in-depth for invalid backend+mode combos).
    pub fn effective_db_url(&self) -> Result<Option<String>, String> {
        let Some(base_url) = self.db_url.as_ref() else {
            return Ok(None);
        };
        let db_type = self.db_type.as_deref().unwrap_or("");
        self.config_store_url(base_url, db_type).map(Some)
    }

    /// Resolve the gateway SQL backend for secondary SQL consumers that must
    /// track the configuration database.
    ///
    /// Reads only `FERRUM_DB_TYPE`, `FERRUM_DB_URL`, and `FERRUM_DB_TLS_*`
    /// through the same environment-over-`ferrum.conf` path as
    /// [`Self::from_env`], then applies [`Self::effective_db_url`] so PostgreSQL
    /// and MySQL receive the canonical TLS query parameters. Unlike
    /// [`Self::from_env`], this does **not** require a complete gateway mode
    /// configuration (JWT secrets, file paths, CP/DP settings, etc.).
    ///
    /// MongoDB is rejected because callers need a SQL pool. Errors never include
    /// the raw database URL or credentials.
    pub fn resolve_effective_sql_backend() -> Result<EffectiveSqlBackend, String> {
        use env_config_macro::EnvValue;

        let db_tls_mode = match crate::config::conf_file::resolve_ferrum_var("FERRUM_DB_TLS_MODE") {
            Some(raw) => Some(DbTlsMode::parse_env(&raw, "FERRUM_DB_TLS_MODE")?),
            None => None,
        };

        let cfg = Self {
            db_type: crate::config::conf_file::resolve_ferrum_var("FERRUM_DB_TYPE"),
            db_url: crate::config::conf_file::resolve_ferrum_var("FERRUM_DB_URL"),
            db_tls_mode,
            db_tls_ca_cert_path: resolve_cached_tls_source_override(
                "FERRUM_DB_TLS_CA_CERT_SOURCE",
                "FERRUM_DB_TLS_CA_CERT_PATH",
            ),
            db_tls_client_cert_path: resolve_cached_tls_source_override(
                "FERRUM_DB_TLS_CLIENT_CERT_SOURCE",
                "FERRUM_DB_TLS_CLIENT_CERT_PATH",
            ),
            db_tls_client_key_path: resolve_cached_tls_source_override(
                "FERRUM_DB_TLS_CLIENT_KEY_SOURCE",
                "FERRUM_DB_TLS_CLIENT_KEY_PATH",
            ),
            ..Self::default()
        };

        cfg.effective_sql_backend()
    }

    /// Derive an [`EffectiveSqlBackend`] from an already-populated config.
    ///
    /// Prefer [`Self::resolve_effective_sql_backend`] when loading from the
    /// process environment / `ferrum.conf`. This method is useful for tests that
    /// construct a partial [`EnvConfig`] without opening a network connection.
    // Public custom-plugin API and external-test helper.
    pub fn effective_sql_backend(&self) -> Result<EffectiveSqlBackend, String> {
        let db_type = self
            .db_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                "FERRUM_DB_TYPE is required for SQL gateway database consumers".to_string()
            })?;

        if db_type == "mongodb" {
            return Err(
                "MongoDB is not supported for SQL-only gateway database consumers; \
                 use postgres, mysql, or sqlite"
                    .into(),
            );
        }

        match db_type {
            "postgres" | "mysql" | "sqlite" => {}
            other => {
                return Err(format!(
                    "unsupported FERRUM_DB_TYPE {} for SQL gateway database consumers \
                     (expected sqlite, postgres, or mysql)",
                    crate::startup::quoted_config_value("FERRUM_DB_TYPE", other)
                ));
            }
        }

        self.validate_db_tls_config()?;

        let effective_url = self.effective_db_url()?.ok_or_else(|| {
            "FERRUM_DB_URL is required for SQL gateway database consumers".to_string()
        })?;

        Ok(EffectiveSqlBackend {
            db_type: db_type.to_string(),
            effective_url,
        })
    }

    /// Returns the read replica URL with database TLS query parameters appended,
    /// using the same logic as `effective_db_url()`.
    ///
    /// `FERRUM_DB_READ_REPLICA_URL` is a SQL-only feature: the MongoDB config
    /// store always reads from the primary and never opens a replica pool, so
    /// the value is ignored for `mongodb` backends. Returning `None` here keeps
    /// it consistent with that runtime behavior and, critically, prevents the
    /// shared `append_db_tls_params_to_url()` MongoDB URI-TLS-conflict check
    /// from failing startup over a stale/unused replica URI (e.g. one carrying
    /// `?tls=true`) that would never actually be used.
    pub fn effective_db_read_replica_url(&self) -> Result<Option<String>, String> {
        let db_type = self.db_type.as_deref().unwrap_or("");
        if db_type == "mongodb" {
            return Ok(None);
        }
        let Some(base_url) = self.db_read_replica_url.as_ref() else {
            return Ok(None);
        };
        self.config_store_url(base_url, db_type).map(Some)
    }

    /// Returns the failover database URLs with database TLS query parameters appended,
    /// using the same logic as `effective_db_url()`.
    pub fn effective_db_failover_urls(&self) -> Result<Vec<String>, String> {
        let db_type = self.db_type.as_deref().unwrap_or("");

        self.db_failover_urls
            .iter()
            .map(|base_url| self.config_store_url(base_url, db_type))
            .collect()
    }

    fn validate_db_tls_config(&self) -> Result<(), String> {
        const DEPRECATED_DB_TLS_ENV_VARS: [&str; 6] = [
            "FERRUM_DB_TLS_ENABLED",
            "FERRUM_DB_TLS_INSECURE",
            "FERRUM_DB_SSL_MODE",
            "FERRUM_DB_SSL_ROOT_CERT",
            "FERRUM_DB_SSL_CLIENT_CERT",
            "FERRUM_DB_SSL_CLIENT_KEY",
        ];

        let deprecated_tls_vars: Vec<&str> = DEPRECATED_DB_TLS_ENV_VARS
            .into_iter()
            .filter(|name| std::env::var_os(name).is_some())
            .collect();
        if !deprecated_tls_vars.is_empty() {
            return Err(format!(
                "Deprecated database TLS environment variables are no longer supported: {}. Use FERRUM_DB_TLS_MODE and FERRUM_DB_TLS_{{CA_CERT_PATH,CLIENT_CERT_PATH,CLIENT_KEY_PATH}} instead.",
                deprecated_tls_vars.join(", ")
            ));
        }

        let Some(db_type) = self.db_type.as_deref() else {
            return Ok(());
        };

        let has_tls_material = self.db_tls_ca_cert_path.is_some()
            || self.db_tls_client_cert_path.is_some()
            || self.db_tls_client_key_path.is_some();

        let Some(mode) = self.db_tls_mode else {
            if has_tls_material {
                return Err(
                    "FERRUM_DB_TLS_MODE is required when database TLS certificate paths are set"
                        .into(),
                );
            }
            return Ok(());
        };

        if matches!(mode, DbTlsMode::Disable) && has_tls_material {
            return Err(
                "FERRUM_DB_TLS_* certificate paths cannot be set when FERRUM_DB_TLS_MODE=disable"
                    .into(),
            );
        }

        match (&self.db_tls_client_cert_path, &self.db_tls_client_key_path) {
            (Some(_), None) if db_type != "mongodb" => {
                return Err(
                    "FERRUM_DB_TLS_CLIENT_CERT_PATH is set but FERRUM_DB_TLS_CLIENT_KEY_PATH is missing: SQL database mTLS requires both client cert and key"
                        .into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "FERRUM_DB_TLS_CLIENT_KEY_PATH is set but FERRUM_DB_TLS_CLIENT_CERT_PATH is missing: database mTLS requires a client cert when a client key is set"
                        .into(),
                );
            }
            _ => {}
        }

        match db_type {
            "postgres" => {}
            "mysql" => {
                if matches!(mode, DbTlsMode::Allow) {
                    return Err(
                        "FERRUM_DB_TLS_MODE=allow is PostgreSQL-only; MySQL supports disable, prefer, require, verify-ca, verify-full"
                            .into(),
                    );
                }
            }
            "mongodb" => {
                if matches!(
                    mode,
                    DbTlsMode::Allow | DbTlsMode::Prefer | DbTlsMode::VerifyCa
                ) {
                    return Err(
                        "MongoDB supports FERRUM_DB_TLS_MODE values: disable, require, verify-full. Use MongoDB URI TLS options for more specialized policies"
                            .into(),
                    );
                }
                for url in self.db_url.iter().chain(self.db_failover_urls.iter()) {
                    if let Some(source) = Self::mongodb_uri_tls_source(url) {
                        return Err(format!(
                            "FERRUM_DB_TLS_MODE conflicts with MongoDB URI TLS settings ({source}) in {}. Configure MongoDB TLS in exactly one source",
                            redact_url(url)
                        ));
                    }
                }
            }
            "sqlite" => {
                if matches!(mode, DbTlsMode::Disable) {
                    tracing::debug!(
                        "FERRUM_DB_TLS_MODE=disable is a no-op when FERRUM_DB_TYPE=sqlite"
                    );
                } else {
                    return Err("Database TLS settings are not valid when FERRUM_DB_TYPE=sqlite; SQLite has no network TLS. Use FERRUM_DB_TLS_MODE=disable only as a no-op, or remove database TLS settings.".into());
                }
            }
            _ => {}
        }

        if self.db_tls_ca_cert_path.is_some()
            && !matches!(mode, DbTlsMode::VerifyCa | DbTlsMode::VerifyFull)
        {
            return Err(
                "FERRUM_DB_TLS_CA_CERT_PATH requires FERRUM_DB_TLS_MODE=verify-ca or verify-full"
                    .into(),
            );
        }

        // `verify-ca` waives the hostname check, so the configured CA is the
        // ONLY thing that authenticates the server. A configured CA is also
        // exclusive — it replaces the bundled public roots — so verify-ca with
        // no CA would verify against an unrelated public root store and pin
        // nothing at all, which is strictly weaker than `require`. libpq fails
        // the same way when `sslrootcert` is missing. `verify-full` without a
        // CA stays valid: the public roots plus the hostname check still bind
        // the certificate to the database host.
        if matches!(mode, DbTlsMode::VerifyCa)
            && matches!(db_type, "postgres" | "mysql")
            && self.db_tls_ca_cert_path.is_none()
        {
            return Err(
                "FERRUM_DB_TLS_MODE=verify-ca requires FERRUM_DB_TLS_CA_CERT_PATH (or FERRUM_DB_TLS_CA_CERT_SOURCE): verify-ca does not check the database hostname, so without a configured CA nothing authenticates the server. Use verify-full to rely on public roots plus the hostname check."
                    .into(),
            );
        }

        Ok(())
    }

    /// Publish the process-wide settings that serving paths read without an
    /// `EnvConfig` reference, from the ACCEPTED startup configuration.
    ///
    /// Called exactly once from `main.rs`, immediately after
    /// `EnvConfig::from_env()` succeeds and before any serving mode, listener,
    /// or accept loop can start — the same seam the discovery body ceilings and
    /// staleness policy already use. It is deliberately not reachable from
    /// `validate`: a configuration that passes one field's range check can
    /// still be rejected by a later check, and the non-serving
    /// `ferrum-edge validate` command must not touch the live process at all.
    ///
    /// Two settings:
    ///
    /// * the finite authenticated-stream maximum that bounds every admitted
    ///   authenticated non-WebSocket stream
    ///   (`FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS`). `validate` has
    ///   already constrained it to `1..=86400`.
    /// * the frontend HTTP/2 initial stream window
    ///   (`FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE`, already clamped at
    ///   parse), which sizes the upload pump's post-cancel reset probe.
    pub(crate) fn publish_process_wide_stream_settings(&self) {
        crate::proxy::auth_lifetime::publish_authenticated_stream_max_lifetime_seconds(
            self.authenticated_stream_max_lifetime_seconds,
        );
        crate::proxy::upload_pump::publish_frontend_h2_stream_window(
            self.frontend_h2_initial_stream_window_size,
        );
    }

    fn validate(&mut self) -> Result<(), String> {
        // The identity guardrail flags are read from the process environment
        // only (never `EnvConfig`), but a typo must still fail loudly — e.g.
        // `FERRUM_MESH_PRODUCTION_MODE=yes` must not fall through to the
        // non-production posture and let a dev opt-out re-open a gate
        // (issue #7237). One strict parser covers all five flags.
        crate::identity::validate_guardrail_env()?;
        if !(1..=86_400).contains(&self.websocket_max_lifetime_seconds) {
            return Err(
                "FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS must be between 1 and 86400 seconds".into(),
            );
        }
        // A credential accepted without an authoritative expiry must still get a
        // finite authorization lifetime, so `0`/unbounded is deliberately not a
        // representable value in any mode.
        if !(1..=86_400).contains(&self.authenticated_stream_max_lifetime_seconds) {
            return Err(
                "FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS must be between 1 and 86400 \
                 seconds"
                    .into(),
            );
        }
        // NOTE: the validated value is NOT published to the process-wide
        // stream-lifetime cell here. `validate` runs on candidate
        // configurations — many later checks in this function can still return
        // `Err`, and the non-serving `ferrum-edge validate` command runs it too
        // — so publishing from validation let a REJECTED configuration mutate
        // the live scalar that bounds admitted authenticated streams.
        // Publication happens exactly once from the ACCEPTED startup
        // configuration; see `publish_process_wide_stream_settings`.
        if let Some(gateway_ref) = self.stream_gateway_ref.as_deref() {
            crate::proxy::stream_match::validate_canonical_gateway_ref(gateway_ref)
                .map_err(|e| format!("FERRUM_STREAM_GATEWAY_REF: {e}"))?;
        }
        // The pseudonym is written verbatim as the `received-by` element of
        // every `Via` header the gateway emits (`1.1 <pseudonym>`). Accept only
        // RFC 9110 §7.6.3 `received-by` syntax (`pseudonym [":" port]`,
        // pseudonym a token): anything else is malformed `Via` on the wire, and
        // control characters are not representable as a header value at all,
        // which made the response builder reject every response carrying it
        // (#6775). Fail at startup instead.
        if !is_valid_via_received_by(&self.via_pseudonym) {
            return Err(
                "FERRUM_VIA_PSEUDONYM must be an RFC 9110 token, optionally followed by \
                 ':' and optional digits (letters, digits and !#$%&'*+-.^_`|~ only; no spaces)"
                    .into(),
            );
        }
        // Sidecar-ingress Unix transport capacity (issue #3731). `0` is the
        // explicit "no bound" opt-out; anything above the ceiling could not be
        // reached before the process file-descriptor limit anyway, so accepting
        // it would advertise a bound that is not one. Rejected at the config
        // boundary rather than clamped, so an operator typo is visible.
        if self.mesh_unix_ingress_max_connections
            > crate::proxy::unix_backend_pool::MAX_UNIX_INGRESS_MAX_CONNECTIONS
        {
            return Err(format!(
                "FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS must be 0 (no bound) or at most {}",
                crate::proxy::unix_backend_pool::MAX_UNIX_INGRESS_MAX_CONNECTIONS
            ));
        }

        // A value too large to add to an `Instant` would silently never fire,
        // leaving slow-read exhaustion unbounded while claiming a bound.
        if self.http_client_write_timeout_seconds > MAX_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS {
            return Err(format!(
                "FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS must be at most \
                 {MAX_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS} seconds (0 disables the bound)"
            ));
        }

        // Graceful-shutdown budgets (issue #4829). Both knobs are refused at
        // the configuration boundary rather than clamped: a value large enough
        // to matter is always a typo, and discovering it during an incident —
        // as a process that only SIGKILL can stop — is exactly the outcome
        // `ferrum-edge validate` exists to prevent. `0` stays meaningful for
        // both (skip the drain wait / no pre-drain window).
        if self.shutdown_drain_seconds > crate::overload::MAX_SHUTDOWN_DRAIN_SECONDS {
            return Err(format!(
                "FERRUM_SHUTDOWN_DRAIN_SECONDS must be at most {} seconds (0 skips the drain \
                 wait)",
                crate::overload::MAX_SHUTDOWN_DRAIN_SECONDS
            ));
        }
        if self.shutdown_predrain_seconds > crate::overload::MAX_SHUTDOWN_PREDRAIN_SECONDS {
            return Err(format!(
                "FERRUM_SHUTDOWN_PREDRAIN_SECONDS must be at most {} seconds (0 disables the \
                 pre-drain window)",
                crate::overload::MAX_SHUTDOWN_PREDRAIN_SECONDS
            ));
        }

        self.validate_h3_connect_udp_limits()?;
        self.validate_per_ip_ipv6_prefix()?;
        self.validate_h3_flow_control_windows()?;
        self.validate_mesh_app_probe_limits()?;

        // Issue #4261: the HTTP/3 frontend derives BOTH its advertised
        // SETTINGS_MAX_FIELD_SECTION_SIZE and its receive-side buffered
        // non-DATA frame ceiling from FERRUM_MAX_HEADER_SIZE_BYTES. Both
        // travel the wire as QUIC variable-length integers, so a header
        // policy that cannot be represented as one is refused here rather
        // than clamped into a limit the operator never configured.
        crate::http3::config::validate_h3_field_section_limits(self.max_header_size_bytes)?;

        // Mesh config ordering domains (issues #2473 / #3611). Both are
        // validated here, at the single configuration boundary, and neither
        // error echoes the operator-supplied value: an authority that reaches
        // the accepted watermark is rendered into the reset audit log and the
        // `/mesh/config-drift` diagnostics, so refusing an ill-formed one
        // without repeating it keeps those records unshapeable from config.
        if matches!(&self.mode, OperatingMode::ControlPlane) {
            let malformed_authority = || {
                format!(
                    "must be empty or a printable, control-character-free value with no \
                     surrounding whitespace, and the effective authority must be no longer \
                     than {} bytes",
                    crate::modes::mesh::revision::MAX_AUTHORITY_LEN
                )
            };
            // The Kubernetes qualifier is validated whenever this CP runs the
            // CRD controller, INDEPENDENTLY of the disable switch. It is a
            // separate variable from the one that disables publication, so
            // gating it on `FERRUM_MESH_CONFIG_AUTHORITY_ID` would silently
            // accept an ill-formed ordering-domain name and defer the startup
            // failure to whenever an operator re-enables publication — usually
            // during the incident that made them disable it.
            if self.k8s_controller_enabled {
                // The Kubernetes domain is COMPOSED, so both halves are
                // checked. The composed value is what a data plane orders
                // against and what the bounded diagnostics render, so it must
                // be well formed; but the qualifier is also checked for
                // surrounding whitespace on its own, because the `k8s:` prefix
                // would otherwise turn a leading space into a merely interior
                // one and let `k8s: east-2` through.
                let qualifier = self.mesh_config_k8s_authority_id.as_str();
                let trimmed = qualifier.trim() == qualifier;
                let printable = !qualifier.chars().any(char::is_control);
                let qualifier_ok = qualifier.is_empty() || (trimmed && printable);
                let authority = crate::modes::mesh::revision::kubernetes_authority(qualifier);
                let composed = crate::modes::mesh::revision::MeshConfigRevision::new(authority, 0);
                if !qualifier_ok || !composed.is_well_formed() {
                    return Err(format!(
                        "FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID {}",
                        malformed_authority()
                    ));
                }
            } else if !self.mesh_config_authority_id.is_empty() {
                // Empty is the explicit disable switch, so there is no
                // change-log authority to check.
                let authority = crate::modes::mesh::revision::MeshConfigRevision::new(
                    self.mesh_config_authority_id.as_str(),
                    0,
                );
                if !authority.is_well_formed() {
                    return Err(format!(
                        "FERRUM_MESH_CONFIG_AUTHORITY_ID {}",
                        malformed_authority()
                    ));
                }
                // `k8s` is reserved for the Kubernetes `resourceVersion`
                // ordering domain. A change-log control plane that claimed it
                // would advertise sequences from an unrelated number space
                // under a name a Kubernetes control plane's data planes treat
                // as comparable — a silent cross-domain ordering claim the gate
                // could not detect, because comparability is exactly what an
                // equal authority asserts.
                if crate::modes::mesh::revision::is_kubernetes_authority(
                    self.mesh_config_authority_id.as_str(),
                ) {
                    return Err(format!(
                        "FERRUM_MESH_CONFIG_AUTHORITY_ID must not use the reserved `{}` \
                         ordering domain (that domain sequences from Kubernetes \
                         resourceVersion, not from the config change log); choose another \
                         authority id",
                        crate::modes::mesh::revision::KUBERNETES_AUTHORITY_DOMAIN
                    ));
                }
            }
        }

        if !(crate::grpc::auth::MIN_GRPC_MAX_STREAM_LIFETIME_SECONDS
            ..=crate::grpc::auth::MAX_GRPC_MAX_STREAM_LIFETIME_SECONDS)
            .contains(&self.cp_grpc_max_stream_lifetime_seconds)
        {
            return Err(format!(
                "FERRUM_CP_GRPC_MAX_STREAM_LIFETIME_SECONDS must be between {} and {} seconds; 0/unbounded is not permitted",
                crate::grpc::auth::MIN_GRPC_MAX_STREAM_LIFETIME_SECONDS,
                crate::grpc::auth::MAX_GRPC_MAX_STREAM_LIFETIME_SECONDS,
            ));
        }

        // CP/DP gRPC credential presence (advisory GHSA-3f2j-wwqw-grmg).
        //
        // The shared secret is no longer the only credential shape, so
        // "required" now depends on what else is configured:
        //
        // - CP with `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH`: the bundle carries
        //   the verification credentials, so the shared secret is optional.
        // - Mesh with `FERRUM_DP_CP_GRPC_TOKEN_FILE`: the node presents an
        //   externally issued token and never mints one, so it needs no secret.
        // - A stock DP cannot use a token file at all (issue #7273): it sends a
        //   random per-process `node_id`, and `ConfigSync.Subscribe` requires
        //   the token's `sub` to equal it, so the CP refuses every subscription.
        //   Refuse the setting here instead of starting a DP that loops on
        //   `PERMISSION_DENIED` and never receives config.
        //
        // Whenever a secret *is* configured it still has to clear the minimum
        // length, on every mode — the macro used to enforce that only where it
        // was required.
        if let Some(secret) = self
            .cp_dp_grpc_jwt_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            && secret.len() < crate::config::types::MIN_JWT_SECRET_LENGTH
        {
            return Err(format!(
                "FERRUM_CP_DP_GRPC_JWT_SECRET must be at least {} characters (got {})",
                crate::config::types::MIN_JWT_SECRET_LENGTH,
                secret.len()
            ));
        }
        let has_cp_dp_secret = self
            .cp_dp_grpc_jwt_secret
            .as_deref()
            .is_some_and(|secret| !secret.is_empty());
        match &self.mode {
            OperatingMode::ControlPlane => {
                if !has_cp_dp_secret && self.cp_dp_grpc_trust_bundle_path.is_none() {
                    return Err(
                        "FERRUM_CP_DP_GRPC_JWT_SECRET is required in cp mode unless \
                                FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH is configured"
                            .into(),
                    );
                }
            }
            OperatingMode::DataPlane => {
                if self.dp_cp_grpc_token_file.is_some() {
                    return Err(
                        "FERRUM_DP_CP_GRPC_TOKEN_FILE is not supported in dp mode: a DP \
                         sends a random per-process node_id and ConfigSync.Subscribe requires \
                         the `sub` claim of the token to equal it, so the CP would refuse the token. Use \
                         FERRUM_CP_DP_GRPC_JWT_SECRET (plus FERRUM_CP_DP_GRPC_JWT_KEY_ID \
                         against a trust-bundle CP) instead"
                            .into(),
                    );
                }
                if !has_cp_dp_secret {
                    return Err("FERRUM_CP_DP_GRPC_JWT_SECRET is required in dp mode".into());
                }
                // The DP admin secret is optional: when unset the read-only
                // DP admin plane generates a random primary key, so a data
                // plane never has to hold a key that can mint control-plane
                // admin tokens. When one *is* configured it must still clear
                // the minimum length, as startup enforces.
                if let Some(secret) = self.admin_jwt_secret.as_deref()
                    && secret.len() < crate::config::types::MIN_JWT_SECRET_LENGTH
                {
                    return Err(format!(
                        "FERRUM_ADMIN_JWT_SECRET must be at least {} characters (got {})",
                        crate::config::types::MIN_JWT_SECRET_LENGTH,
                        secret.len()
                    ));
                }
            }
            _ => {}
        }

        match &self.mode {
            OperatingMode::Database | OperatingMode::ControlPlane => {
                if self.db_type.is_none() {
                    return Err("FERRUM_DB_TYPE is required in database/cp mode".into());
                }
                if self.db_url.is_none() {
                    return Err("FERRUM_DB_URL is required in database/cp mode".into());
                }
                if self.mode == OperatingMode::ControlPlane {
                    // Fail closed on a stale-trust policy that would either
                    // retain an unrevalidatable verifier forever or latch on a
                    // healthy CP (#3813).
                    self.validate_cp_trust_stale_policy()?;
                }
            }
            OperatingMode::File => {
                if self.file_config_path.is_none() {
                    return Err("FERRUM_FILE_CONFIG_PATH is required in file mode".into());
                }
            }
            OperatingMode::DataPlane => {
                if self.dp_cp_grpc_urls.is_empty() {
                    return Err("FERRUM_DP_CP_GRPC_URLS is required in dp mode".into());
                }
                // Fail closed on a typo'd stale action rather than silently
                // falling back to the weaker readiness-only behavior (#3726).
                self.dp_config_stale_action_parsed()?;
            }
            OperatingMode::Mesh => {
                // Validate the protocol value before the per-protocol CP
                // requirements so a typo'd FERRUM_MESH_CONFIG_PROTOCOL fails
                // with the protocol error, not a misleading missing-CP-URL one.
                let normalized_mesh_protocol =
                    self.mesh_config_protocol.trim().to_ascii_lowercase();
                match normalized_mesh_protocol.as_str() {
                    "native" | "xds" | "file" | "stock_xds" | "stock-xds" => {}
                    other => {
                        return Err(format!(
                            "Invalid FERRUM_MESH_CONFIG_PROTOCOL {}. \
                             Expected: native, xds, file, or stock_xds",
                            crate::startup::quoted_config_value(
                                "FERRUM_MESH_CONFIG_PROTOCOL",
                                other,
                            )
                        ));
                    }
                }
                // The localized `file` protocol has no control plane, and
                // `stock_xds` dials a THIRD-PARTY ADS server named by
                // `FERRUM_MESH_STOCK_XDS_URLS` — neither consumes the Ferrum
                // CP URL or the CP/DP JWT secret, and `stock_xds` must never
                // present a Ferrum-minted CP/DP JWT to a stock control plane.
                // Both require the local mesh document instead (`file` for the
                // whole slice, `stock_xds` for the mandatory policy half).
                // Native/xDS keep both hard requirements, including the
                // minimum secret length the env macro used to enforce when
                // `required_for` still listed "mesh".
                let local_document_protocol = matches!(
                    normalized_mesh_protocol.as_str(),
                    "file" | "stock_xds" | "stock-xds"
                );
                if local_document_protocol {
                    if self.mesh_file_config_path.is_none() {
                        return Err(format!(
                            "FERRUM_MESH_FILE_CONFIG_PATH is required when \
                             FERRUM_MESH_CONFIG_PROTOCOL={normalized_mesh_protocol}"
                        ));
                    }
                } else {
                    if self.dp_cp_grpc_urls.is_empty() {
                        return Err("FERRUM_DP_CP_GRPC_URLS is required in mesh mode".into());
                    }
                    // A mesh node presenting an externally issued token
                    // (`FERRUM_DP_CP_GRPC_TOKEN_FILE`) mints nothing and
                    // therefore holds no signing secret — the preferred posture
                    // under advisory GHSA-3f2j-wwqw-grmg.
                    if self.dp_cp_grpc_token_file.is_none() {
                        crate::config::env_config::env_config_macro::validate_required_string_in_modes(
                            "FERRUM_CP_DP_GRPC_JWT_SECRET",
                            self.cp_dp_grpc_jwt_secret.as_deref(),
                            &OperatingMode::Mesh,
                            &["mesh"],
                            crate::config::types::MIN_JWT_SECRET_LENGTH,
                        )?;
                    }
                }
                // Validate the mesh CA backend value (reject unknown strings).
                let mesh_ca_backend =
                    crate::identity::ca::CaBackend::from_str_lossy(&self.mesh_ca_backend)
                        .map_err(|e| format!("Invalid FERRUM_MESH_CA_BACKEND: {e}"))?;
                // File-based SVID material is the explicit identity override.
                // Blank paths were normalized to `None` at parse, so a presence
                // check is exact.
                let any_file_workload_identity = self.gateway_svid_cert_path.is_some()
                    || self.gateway_svid_key_path.is_some()
                    || self.gateway_svid_trust_bundle_path.is_some();
                let has_file_workload_identity = self.gateway_svid_cert_path.is_some()
                    && self.gateway_svid_key_path.is_some()
                    && self.gateway_svid_trust_bundle_path.is_some();
                // File SVIDs deliberately override the CA-backed runtime
                // identity source, and therefore leave no issuer for this
                // server. Refuse the combination before validating the
                // otherwise-suppressed backend so partial and complete file
                // tuples receive the same decisive diagnostic.
                if self.mesh_workload_api_enabled && any_file_workload_identity {
                    return Err(Self::WORKLOAD_API_FILE_SVID_UNSUPPORTED.to_string());
                }
                // A PARTIAL file-SVID tuple is a misconfiguration, not a
                // fallback (issue #3927). `load_gateway_svid_bundle` already
                // refuses it at `ProxyState` construction, but without this
                // gate `validate` either reports the generic no-identity error
                // (which sends the operator to add a CA backend they did not
                // want) or — with `FERRUM_MESH_ALLOW_NO_CA=true` — reports OK
                // for a mesh that cannot start. Fail here with the same
                // together-or-not-at-all diagnostic run uses, so validate and
                // startup agree and no partial tuple can be read as "identity
                // is configured".
                if any_file_workload_identity && !has_file_workload_identity {
                    return Err(Self::FILE_SVID_TUPLE_INCOMPLETE.to_string());
                }
                let workload_spiffe_id = if mesh_ca_backend != crate::identity::ca::CaBackend::None
                    && !has_file_workload_identity
                {
                    let workload_spiffe_id = crate::config::conf_file::resolve_ferrum_var(
                        "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                    )
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        "FERRUM_MESH_CA_BACKEND requires FERRUM_MESH_WORKLOAD_SPIFFE_ID so \
                         the issued runtime SVID matches the local mesh workload identity"
                            .to_string()
                    })?;
                    // Parse it exactly like startup's
                    // `configured_mesh_workload_spiffe_id` so `validate` and
                    // mesh startup agree: a non-SPIFFE value must fail here,
                    // not silently pass settings validation then abort at boot.
                    let workload_spiffe_id = crate::identity::SpiffeId::new(workload_spiffe_id)
                        .map_err(|e| {
                            format!(
                                "FERRUM_MESH_WORKLOAD_SPIFFE_ID must be a valid SPIFFE URI when \
                                 FERRUM_MESH_CA_BACKEND is enabled: {e}"
                            )
                        })?;
                    // Mirror `bootstrap_dev_root`'s refusal so `validate` agrees
                    // with startup: the internal self-signed CA only bootstraps in
                    // non-production with FERRUM_MESH_CA_BOOTSTRAP_DEV=true. Without
                    // this, `validate` reports OK for an internal-CA mesh that
                    // cannot actually start.
                    if mesh_ca_backend == crate::identity::ca::CaBackend::Internal {
                        if crate::identity::production_mode() {
                            return Err(
                                "FERRUM_MESH_CA_BACKEND=internal cannot bootstrap a self-signed root \
                                 under FERRUM_MESH_PRODUCTION_MODE=true; use file-based \
                                 FERRUM_GATEWAY_SVID_* material or FERRUM_MESH_CA_BACKEND=spire"
                                    .into(),
                            );
                        }
                        if !crate::identity::ca::bootstrap::dev_bootstrap_opted_in() {
                            return Err(
                                "FERRUM_MESH_CA_BACKEND=internal requires FERRUM_MESH_CA_BOOTSTRAP_DEV=true \
                                 (dev/test only) to bootstrap its self-signed root"
                                    .into(),
                            );
                        }
                    }
                    Some(workload_spiffe_id)
                } else {
                    None
                };
                if self.mesh_workload_api_enabled {
                    // The backend gate runs FIRST. A backend that cannot serve
                    // this surface at all is the decisive diagnostic; reporting
                    // a socket-path problem ahead of it would send the operator
                    // to fix the wrong thing.
                    match mesh_ca_backend {
                        crate::identity::ca::CaBackend::None => {
                            return Err(Self::WORKLOAD_API_REQUIRES_CA_BACKEND.to_string());
                        }
                        // The SPIRE backend cannot serve this surface, and the
                        // failure would otherwise be silent-at-runtime rather
                        // than loud-at-startup. `SpireAgentCa` fetches Ferrum's
                        // OWN agent SVID; it has no way to issue for the
                        // downstream identity `FetchX509SVID` attests, and
                        // SPIRE authorizes `FetchJWTSVID` by the calling
                        // process, so proxying it would substitute Ferrum's
                        // SPIFFE ID. Both are terminal without SPIRE's
                        // delegated-identity API. Refuse the combination
                        // outright rather than bind a Workload API that can
                        // only mis-issue or refuse.
                        crate::identity::ca::CaBackend::SpireAgent => {
                            return Err(Self::WORKLOAD_API_SPIRE_UNSUPPORTED.to_string());
                        }
                        crate::identity::ca::CaBackend::Internal => {}
                    }
                }
                // JWT-SVID signing material and the Workload API socket
                // contract are validated here so `validate` and mesh startup
                // agree: an operator must not get a clean `validate` for a
                // Workload API surface that cannot bind, or for a JWT authority
                // whose keys vanish on restart.
                self.validate_mesh_jwt_svid_settings(&mesh_ca_backend)?;
                if self.mesh_workload_api_enabled {
                    let socket =
                        crate::identity::workload_api::WorkloadApiSocketConfig::from_parts(
                            self.mesh_workload_api_socket_path.as_str(),
                            self.mesh_workload_api_socket_mode.as_str(),
                        )
                        .map_err(|e| format!("Invalid FERRUM_MESH_WORKLOAD_API_* settings: {e}"))?;
                    // The path/ownership/mode checks touch the filesystem, so
                    // they are validated too: `validate` runs on the host that
                    // will serve, and a missing or unsafe parent directory is
                    // exactly the misconfiguration worth catching before boot.
                    socket.validate().map_err(|e| {
                        format!("Invalid FERRUM_MESH_WORKLOAD_API_SOCKET_PATH: {e}")
                    })?;

                    // Transport admission limits (issue #3758). Validated
                    // through the same policy the listener enforces, so
                    // `validate` and mesh startup cannot disagree about what a
                    // bounded Workload API transport is. Refused rather than
                    // clamped: a limit the operator set and a limit the process
                    // enforces must be the same number.
                    self.mesh_workload_api_admission_config()
                        .validate()
                        .map_err(|e| e.to_string())?;

                    // Parse the attestor configuration through the same
                    // identity-layer parser startup uses. This stays after the
                    // backend and socket gates so their decisive diagnostics
                    // retain priority over a malformed mapping rule.
                    let trust_domain = workload_spiffe_id
                        .as_ref()
                        .ok_or_else(|| {
                            "internal: enabled Workload API has no parsed workload SPIFFE ID"
                                .to_string()
                        })?
                        .trust_domain();
                    let mut has_unix_attestor = false;
                    for raw in &self.mesh_workload_api_unix_identity_rules {
                        let entry = raw.trim();
                        if entry.is_empty() {
                            continue;
                        }
                        crate::identity::attestation::unix::parse_identity_rule(
                            entry,
                            trust_domain,
                        )
                        .map_err(|error| {
                            format!("Invalid FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES: {error}")
                        })?;
                        has_unix_attestor = true;
                    }
                    if !has_unix_attestor && !crate::identity::allow_static_id() {
                        return Err(
                            "FERRUM_MESH_WORKLOAD_API_ENABLED=true requires at least one attestor: \
                             set FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES to map peer \
                             credentials to SPIFFE IDs. For dev/test only, \
                             FERRUM_MESH_ALLOW_STATIC_ID=true enables the proof-free static fallback"
                                .into(),
                        );
                    }
                }
                if crate::identity::production_mode() {
                    // Refuse gateway-wide TLS verification bypasses under
                    // production mesh posture before any listener, service-
                    // discovery poller, health check, plugin client, or admin
                    // client can start. This is topology-independent (sidecar,
                    // ambient, waypoints, east-west, egress) and lives in the
                    // shared EnvConfig path used by both `validate` and runtime
                    // startup. FIPS independently refuses the same switches;
                    // keep that defense intact. Outside production the explicit
                    // development opt-in still only warns (below).
                    //
                    // Offenders are collected in fixed name order so dual-flag
                    // misconfigurations yield a deterministic diagnostic that
                    // names every offending variable without echoing values.
                    {
                        let mut offenders: Vec<&'static str> = Vec::new();
                        if self.tls_no_verify {
                            offenders.push("FERRUM_TLS_NO_VERIFY");
                        }
                        if self.admin_tls_no_verify {
                            offenders.push("FERRUM_ADMIN_TLS_NO_VERIFY");
                        }
                        if !offenders.is_empty() {
                            return Err(format!(
                                "FERRUM_MESH_PRODUCTION_MODE=true refuses TLS verification \
                                 bypasses: {}. Disable the listed variable(s) and use verified \
                                 TLS (system roots or FERRUM_TLS_CA_BUNDLE_PATH); these switches \
                                 are development-only",
                                offenders.join(", ")
                            ));
                        }
                    }
                    if self.mesh_federation_poll_interval_seconds > 0
                        && self.mesh_federation_max_stale_seconds == 0
                    {
                        return Err(
                            "FERRUM_MESH_PRODUCTION_MODE=true requires \
                             FERRUM_MESH_FEDERATION_MAX_STALE_SECONDS > 0 when federation \
                             polling is enabled; unbounded last-good trust bundles are dev/test only"
                                .into(),
                        );
                    }
                    // (FERRUM_DP_GRPC_TLS_NO_VERIFY is rejected unconditionally by
                    // validate_cp_dp_grpc_transport_security() — it is intentionally
                    // not honored, so it can never silently disable verification
                    // under remote discovery either.)
                    if self.mesh_remote_discovery_poll_interval_seconds > 0
                        && self.mesh_remote_discovery_max_stale_seconds == 0
                    {
                        return Err("FERRUM_MESH_PRODUCTION_MODE=true requires \
                             FERRUM_MESH_REMOTE_DISCOVERY_MAX_STALE_SECONDS > 0 when remote \
                             discovery is enabled; unbounded last-good endpoints are dev/test only"
                            .into());
                    }
                }
                // Advisory (any mode, never an error): with cross-cluster
                // remote endpoint discovery enabled and non-strict locality
                // LB, an ABSENT source locality makes the locality-aware LB
                // return mixed local + remote candidates even while local
                // endpoints are healthy (see the strict-mode doc on
                // `LoadBalancer` in src/load_balancer.rs). Cross-cluster
                // east-west GATEWAY failover targets are unaffected (always
                // local-first regardless of the flag); this only affects
                // plain remote workload endpoints from the Beta
                // remote-discovery path.
                if self.mesh_remote_discovery_poll_interval_seconds > 0
                    && !self.mesh_locality_lb_strict
                {
                    tracing::warn!(
                        "FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS > 0 with \
                         FERRUM_MESH_LOCALITY_LB_STRICT=false: if the local workload's source \
                         locality cannot be resolved, the locality-aware load balancer will mix \
                         remote-cluster endpoints into selection even while local endpoints are \
                         healthy. Recommend FERRUM_MESH_LOCALITY_LB_STRICT=true so an absent \
                         source locality fails closed to local endpoints (east-west gateway \
                         failover targets are already local-first and unaffected)."
                    );
                }
                // The running mesh's workload identity comes either from
                // file-based gateway SVID material (all three
                // FERRUM_GATEWAY_SVID_* paths, loaded together by
                // `load_gateway_svid_bundle`) or an automatic CA backend wired
                // at mesh startup (`FERRUM_MESH_CA_BACKEND=spire|internal`).
                let has_workload_identity = has_file_workload_identity
                    || mesh_ca_backend != crate::identity::ca::CaBackend::None;
                // Security gate: without a workload identity the mesh can neither
                // establish nor verify mTLS, so PeerAuthentication's PERMISSIVE
                // default would silently accept unauthenticated plaintext. Same
                // class of insecure dev posture as the self-signed CA bootstrap
                // and the static attestor, so it joins that guardrail family
                // (see .claude/rules/tls-security.md). The production guard and
                // the opt-out are BOTH read directly from the environment (not
                // ferrum.conf / EnvConfig) so a config-file-only value can never
                // make them disagree and silently re-open the posture.
                //
                // This stays the fast early *presence* check for the obvious
                // misconfig (no identity material named at all). It cannot see
                // whether the SVID files actually load, nor whether the resolved
                // PeerAuthentication mode would still leave the inbound listener
                // serving plaintext. The robust runtime complement (#1523) closes
                // those escapes at the mesh TLS-setup path where the listener's
                // real posture is known, at startup and on PeerAuthentication
                // live reload (`enforce_mesh_inbound_fail_closed` /
                // `plan_mesh_inbound_tls_reload` in `src/modes/mesh`): an inbound
                // termination listener that would come up plaintext is fatal in
                // production (dev warns — an explicit DISABLE, or the no-identity
                // posture this gate already acknowledges, is intentional), while a
                // configured-but-unloadable SVID verifier or unavailable CA-backed
                // initial SVID is fatal (a real fault, like a broken cert/key).
                if !has_workload_identity {
                    if crate::identity::production_mode() {
                        // Master prod guardrail: like bootstrap_dev_root and
                        // StaticAttestor, refuse unconditionally — the
                        // FERRUM_MESH_ALLOW_NO_CA dev opt-out does not apply.
                        return Err(
                            "FERRUM_MESH_PRODUCTION_MODE=true but the mesh has no workload \
                             identity: set FERRUM_GATEWAY_SVID_CERT_PATH, \
                             FERRUM_GATEWAY_SVID_KEY_PATH, and FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH \
                             to file-based SVID material, or configure FERRUM_MESH_CA_BACKEND with \
                             FERRUM_MESH_WORKLOAD_SPIFFE_ID. Without identity the mesh cannot \
                             establish or verify mTLS."
                                .into(),
                        );
                    }
                    // Canonical env-only read (shared with the runtime
                    // inbound-TLS fail-closed gate so the two can never disagree),
                    // matching the rest of the guardrail family.
                    let allow_no_ca = crate::identity::allow_no_ca();
                    if allow_no_ca {
                        tracing::warn!(
                            "FERRUM_MESH_ALLOW_NO_CA=true: mesh is starting with NO workload \
                             identity (no file-based gateway SVID material). It cannot establish \
                             or verify mTLS and will accept unauthenticated plaintext traffic. \
                             Dev/test only — set FERRUM_MESH_PRODUCTION_MODE=true (with gateway \
                             SVID material) for production."
                        );
                    } else {
                        return Err(
                            "mesh mode has no workload identity: no file-based gateway SVID \
                             material (FERRUM_GATEWAY_SVID_CERT_PATH / KEY_PATH / \
                             TRUST_BUNDLE_PATH). Without identity the mesh cannot establish or \
                             verify mTLS, so it would accept unauthenticated plaintext traffic \
                             (PeerAuthentication defaults to PERMISSIVE). Supply gateway SVID \
                             material, configure FERRUM_MESH_CA_BACKEND with \
                             FERRUM_MESH_WORKLOAD_SPIFFE_ID, or — for dev/test only — set the \
                             FERRUM_MESH_ALLOW_NO_CA=true environment variable (not honored from \
                             ferrum.conf)."
                                .into(),
                        );
                    }
                }
            }
            OperatingMode::Injector | OperatingMode::NodeAgent => {}
            OperatingMode::Migrate => {
                // Migrate mode: validation depends on FERRUM_MIGRATE_ACTION.
                // For "config", FERRUM_FILE_CONFIG_PATH is required.
                // For "up" and "status", FERRUM_DB_TYPE and FERRUM_DB_URL are required.
                match self.migrate_action.as_str() {
                    "config" => {
                        if self.file_config_path.is_none() {
                            return Err(
                                "FERRUM_FILE_CONFIG_PATH is required for migrate config action"
                                    .into(),
                            );
                        }
                    }
                    "up" | "status" => {
                        if self.db_type.is_none() {
                            return Err(
                                "FERRUM_DB_TYPE is required for migrate up/status action".into()
                            );
                        }
                        if self.db_url.is_none() {
                            return Err(
                                "FERRUM_DB_URL is required for migrate up/status action".into()
                            );
                        }
                    }
                    other => {
                        // `migrate_action` is declared `lowercase()`, so this
                        // echoes a case-folded form the textual redactor cannot
                        // admit at one or two bytes. Withhold by key.
                        return Err(format!(
                            "Invalid FERRUM_MIGRATE_ACTION {}. Expected: up, status, config",
                            crate::startup::quoted_config_value("FERRUM_MIGRATE_ACTION", other)
                        ));
                    }
                }
            }
        }

        if matches!(self.mode, OperatingMode::NodeAgent) {
            if self.node_agent_hbone_redirect_port == 0 {
                return Err("FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT must be non-zero".into());
            }
            if self.node_agent_hbone_redirect_port == ferrum_ebpf_common::OUTBOUND_CAPTURE_PORT {
                return Err(
                    "FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT must differ from the outbound capture port"
                        .into(),
                );
            }
            if self.node_agent_cni_enabled && self.node_agent_cni_socket_path.trim().is_empty() {
                return Err("FERRUM_NODE_AGENT_CNI_SOCKET_PATH must not be empty when \
                     FERRUM_NODE_AGENT_CNI_ENABLED is true"
                    .into());
            }
            if self.node_agent_cni_enabled
                && self.node_agent_cni_socket_path != self.node_agent_cni_socket_path.trim()
            {
                return Err(
                    "FERRUM_NODE_AGENT_CNI_SOCKET_PATH must not contain surrounding \
                     whitespace"
                        .into(),
                );
            }
            if self.node_agent_cni_enabled
                && !std::path::Path::new(self.node_agent_cni_socket_path.trim()).is_absolute()
            {
                return Err("FERRUM_NODE_AGENT_CNI_SOCKET_PATH must be absolute when \
                     FERRUM_NODE_AGENT_CNI_ENABLED is true"
                    .into());
            }
        }

        self.validate_db_tls_config()?;

        // Validate namespace
        crate::config::types::validate_namespace(&self.namespace)
            .map_err(|e| format!("Invalid FERRUM_NAMESPACE: {}", e))?;
        validate_k8s_namespace(&self.k8s_istio_root_namespace)
            .map_err(|e| format!("Invalid FERRUM_K8S_ISTIO_ROOT_NAMESPACE: {}", e))?;
        validate_k8s_namespace(&self.k8s_controller_namespace)
            .map_err(|e| format!("Invalid FERRUM_K8S_CONTROLLER_NAMESPACE: {}", e))?;

        // Validate FERRUM_CP_NAMESPACES entries. Special token `"*"` means
        // "all namespaces" — any other value must be a valid namespace label.
        // Whitespace-only entries are rejected so a typo like `"ns-a, "` is
        // caught early rather than producing an unreachable subscriber.
        for raw in &self.cp_namespaces {
            let entry = raw.trim();
            if entry.is_empty() {
                return Err(
                    "FERRUM_CP_NAMESPACES contains an empty / whitespace-only entry; \
                     use `*` for cluster-wide or remove the extra comma"
                        .to_string(),
                );
            }
            if entry == "*" {
                continue;
            }
            // `entry` is the *trimmed* segment, so a padded one- or two-byte
            // entry renders as a form below the derived-candidate minimum.
            crate::config::types::validate_namespace(entry).map_err(|e| {
                format!(
                    "Invalid FERRUM_CP_NAMESPACES entry {}: {}",
                    crate::startup::quoted_config_value("FERRUM_CP_NAMESPACES", entry),
                    e
                )
            })?;
        }
        // `*` must stand alone. A mixed set like `"*,prod"` is ambiguous: it
        // implies "everything plus an extra one" or "wildcard subset of one".
        // Reject so operators choose a single semantics.
        if self.cp_namespaces.iter().any(|raw| raw.trim() == "*") && self.cp_namespaces.len() > 1 {
            return Err(
                "FERRUM_CP_NAMESPACES: `*` (all namespaces) cannot be combined with \
                 explicit namespace entries; use either `*` alone or a comma-separated list"
                    .to_string(),
            );
        }

        // ── FIPS deployment mode ────────────────────────────────────────
        //
        // Two steps, in this order:
        //
        // 1. Parse the request. A malformed value is a configuration error, not
        //    a silent downgrade to non-FIPS.
        // 2. Reconcile it with the provider bootstrap already installed. The
        //    process-default crypto provider is chosen before `ferrum.conf` can
        //    be read, so a request that reaches Ferrum only through the
        //    settings file arrives too late to select the AWS-LC FIPS provider
        //    profile;
        //    `verify_resolved_mode` fails closed rather than serving under a
        //    provider chosen from a stale view of the request.
        //
        // The FIPS policy checks themselves then run against the fully resolved
        // configuration, so `validate` and startup reach the same verdict.
        let fips_mode = crate::fips::FipsMode::parse(&self.fips_mode)?;
        crate::fips::verify_resolved_mode(fips_mode)?;
        crate::fips::policy::check_env_config(self)?;

        // ── TLS record-layer backend ────────────────────────────────────
        //
        // Same two steps as the FIPS request above, for the same reason: the
        // backend is fixed when the provider is installed, before `ferrum.conf`
        // is readable. A malformed value is a configuration error; a value
        // this build cannot honour (`ring` on the FIPS profile), or one that
        // arrived after bootstrap and differs from what bootstrap selected,
        // is refused rather than ignored.
        let tls_aead_backend =
            crate::fips::aead_backend::AeadBackendRequest::parse(&self.tls_aead_backend)?;
        crate::fips::aead_backend::verify_resolved_request(tls_aead_backend)?;

        // Validate TLS version settings
        match self.tls_min_version.as_str() {
            "1.2" | "1.3" => {}
            other => {
                return Err(format!(
                    "Invalid FERRUM_TLS_MIN_VERSION {:?}. Expected: 1.2, 1.3",
                    other
                ));
            }
        }
        match self.tls_max_version.as_str() {
            "1.2" | "1.3" => {}
            other => {
                return Err(format!(
                    "Invalid FERRUM_TLS_MAX_VERSION {:?}. Expected: 1.2, 1.3",
                    other
                ));
            }
        }
        if self.tls_min_version == "1.3" && self.tls_max_version == "1.2" {
            return Err(
                "FERRUM_TLS_MIN_VERSION (1.3) cannot be greater than FERRUM_TLS_MAX_VERSION (1.2)"
                    .into(),
            );
        }

        if self.mode == OperatingMode::ControlPlane {
            assert!(
                self.cp_grpc_listen_addr.is_some(),
                "cp_grpc_listen_addr is populated during from_env_with_conf()"
            );
        }

        // Validate bind addresses are valid IP addresses
        if self.proxy_bind_address.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "Invalid FERRUM_PROXY_BIND_ADDRESS {}. Expected a valid IP address (e.g., 0.0.0.0 or ::)",
                crate::startup::quoted_config_value(
                    "FERRUM_PROXY_BIND_ADDRESS",
                    &self.proxy_bind_address
                )
            ));
        }
        if self.admin_bind_address.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "Invalid FERRUM_ADMIN_BIND_ADDRESS {}. Expected a valid IP address (e.g., 0.0.0.0 or ::)",
                crate::startup::quoted_config_value(
                    "FERRUM_ADMIN_BIND_ADDRESS",
                    &self.admin_bind_address
                )
            ));
        }
        // Stream listeners must never fall back to another bind address: a
        // typo meant to keep TCP/UDP/DTLS listeners on loopback would
        // otherwise expose them on the proxy bind address (0.0.0.0).
        if self
            .stream_proxy_bind_address
            .parse::<std::net::IpAddr>()
            .is_err()
        {
            return Err(format!(
                "Invalid FERRUM_STREAM_PROXY_BIND_ADDRESS {}. Expected a valid IP address (e.g., 0.0.0.0 or ::)",
                crate::startup::quoted_config_value(
                    "FERRUM_STREAM_PROXY_BIND_ADDRESS",
                    &self.stream_proxy_bind_address
                )
            ));
        }

        self.validate_gateway_listener_bindings()?;

        // Safe-by-default management plane. The admin bind defaults to loopback,
        // so a fresh startup is never exposed. This guard catches the case where
        // an operator has EXPLICITLY moved the writable (`database`/`cp`) admin
        // API to a publicly reachable plaintext bind with no IP allowlist:
        // refuse to start unless they opt in via FERRUM_ALLOW_INSECURE_ADMIN_HTTP,
        // because the writable admin API and operator bearer tokens would be
        // served in cleartext on all matching interfaces. Read-only modes
        // (file/dp/mesh) are warned (not failed) in main.rs; node-agent has its
        // own loopback fallback.
        if let Some(err) = self.admin_insecure_plaintext_startup_error() {
            return Err(err);
        }

        // Validate global backend TLS cert/key files exist and are parseable
        match (
            &self.backend_tls_client_cert_path,
            &self.backend_tls_client_key_path,
        ) {
            (Some(_), None) => {
                return Err(
                    "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH is set but FERRUM_BACKEND_TLS_CLIENT_KEY_PATH is missing — both must be configured together".into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "FERRUM_BACKEND_TLS_CLIENT_KEY_PATH is set but FERRUM_BACKEND_TLS_CLIENT_CERT_PATH is missing — both must be configured together".into(),
                );
            }
            _ => {}
        }
        if let Some(ref path) = self.backend_tls_client_cert_path {
            crate::config::types::validate_pem_cert_file(
                "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH",
                path,
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(ref path) = self.backend_tls_client_key_path {
            crate::config::types::validate_pem_key_file("FERRUM_BACKEND_TLS_CLIENT_KEY_PATH", path)
                .map_err(|e| e.to_string())?;
        }
        if let Some(ref path) = self.tls_ca_bundle_path {
            crate::config::types::validate_pem_ca_file("FERRUM_TLS_CA_BUNDLE_PATH", path)
                .map_err(|e| e.to_string())?;
        }

        // The admin JWT lifetime cap is a security control: `0` is the only
        // documented way to disable it, so a value that cannot be represented
        // as a JWT `NumericDate` bound (i64 seconds) is a misconfiguration
        // and must not silently degrade into an effectively unlimited cap.
        // `JwtManager::verify_token()` fails closed on the same condition.
        if i64::try_from(self.admin_jwt_max_ttl).is_err() {
            return Err(format!(
                "FERRUM_ADMIN_JWT_MAX_TTL ({}) exceeds the maximum supported value ({}); \
                 use 0 to disable the lifetime cap",
                crate::startup::quoted_config_value(
                    "FERRUM_ADMIN_JWT_MAX_TTL",
                    &self.admin_jwt_max_ttl.to_string()
                ),
                i64::MAX
            ));
        }

        // Admin and CP/DP gRPC JWTs are separate trust domains. Distinct
        // issuer defaults do not domain-separate identical HMAC keys: a
        // holder of a shared secret can mint a fresh admin-shaped token.
        // Reject equality whenever both secrets are configured (CP always
        // requires both; DP/mesh/database may also carry both).
        if let (Some(admin_secret), Some(cp_dp_secret)) = (
            self.admin_jwt_secret.as_deref(),
            self.cp_dp_grpc_jwt_secret.as_deref(),
        ) && admin_secret == cp_dp_secret
        {
            return Err(
                "FERRUM_ADMIN_JWT_SECRET and FERRUM_CP_DP_GRPC_JWT_SECRET must be distinct \
                 secrets when both are configured; identical HMAC keys are rejected because \
                 issuer claims do not domain-separate shared signing material"
                    .into(),
            );
        }

        // The role-ceiling viewer secret must be strong and must not equal any
        // other admin-plane or CP/DP signing key: an identical HMAC key would
        // let its holder mint tokens another verifier accepts without the
        // viewer ceiling. Diagnostics name the settings, never the values.
        if let Some(viewer_secret) = self
            .admin_jwt_viewer_secret
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            if viewer_secret.len() < crate::config::types::MIN_JWT_SECRET_LENGTH {
                return Err(format!(
                    "FERRUM_ADMIN_JWT_VIEWER_SECRET must be at least {} characters (got {})",
                    crate::config::types::MIN_JWT_SECRET_LENGTH,
                    viewer_secret.len()
                ));
            }
            if self.admin_jwt_secret.as_deref() == Some(viewer_secret) {
                return Err(
                    crate::admin::jwt_auth::ADMIN_JWT_VIEWER_SECRET_EQUALS_PRIMARY_ERROR.into(),
                );
            }
            if self.cp_dp_grpc_jwt_secret.as_deref() == Some(viewer_secret) {
                return Err(
                    "FERRUM_ADMIN_JWT_VIEWER_SECRET and FERRUM_CP_DP_GRPC_JWT_SECRET must be \
                     distinct secrets; identical HMAC keys are rejected because issuer claims \
                     do not domain-separate shared signing material"
                        .into(),
                );
            }
        }

        // The configuration-export fingerprint secret keys MACs that every
        // export reader (viewer-key tokens included) receives, so it must be
        // strong and must not reuse any JWT signing secret: reuse would hand
        // readers an offline verifier for guesses of that signing secret
        // (GHSA-crqx-mp2f-v8c8). Diagnostics name settings, never values.
        if let Some(fingerprint_secret) = self
            .admin_config_export_fingerprint_secret
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            if fingerprint_secret.len() < crate::config::types::MIN_JWT_SECRET_LENGTH {
                return Err(format!(
                    "FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET must be at least {} characters (got {})",
                    crate::config::types::MIN_JWT_SECRET_LENGTH,
                    fingerprint_secret.len()
                ));
            }
            let signing_secrets = [
                self.admin_jwt_secret.as_deref(),
                self.admin_jwt_viewer_secret.as_deref(),
                self.cp_dp_grpc_jwt_secret.as_deref(),
            ];
            if signing_secrets.contains(&Some(fingerprint_secret)) {
                return Err(
                    crate::admin::jwt_auth::ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET_REUSED_ERROR
                        .into(),
                );
            }
        }

        // The viewer-key namespace ceiling bounds a security boundary, so a
        // malformed list fails startup instead of dropping entries. The parser
        // is the one the admin plane uses, so `validate` and `run` agree.
        if let Some(raw) = self.admin_jwt_viewer_namespaces.as_deref() {
            crate::admin::jwt_auth::ViewerNamespaceCeiling::parse(raw)?;
        }

        if self.http3_initial_mtu < crate::http3::config::QUIC_INITIAL_MTU_MIN
            || self.http3_initial_mtu > crate::http3::config::QUIC_INITIAL_MTU_MAX
        {
            // Key-tied for the same reason as the overload thresholds below: the
            // rejected MTU is re-rendered as its canonical `u16` `Display`, so a
            // secret-backed `071` surfaces as `71` — two bytes, below
            // `MIN_DERIVED_CANDIDATE_LEN`, which the textual pass may not admit.
            // Only values under `QUIC_INITIAL_MTU_MIN` (1200) can reach here in
            // practice, so the leaked rendering is always 1-4 digits.
            return Err(format!(
                "FERRUM_HTTP3_INITIAL_MTU ({}) is outside the legal QUIC range [{}, {}]",
                crate::startup::quoted_config_value(
                    "FERRUM_HTTP3_INITIAL_MTU",
                    &self.http3_initial_mtu.to_string()
                ),
                crate::http3::config::QUIC_INITIAL_MTU_MIN,
                crate::http3::config::QUIC_INITIAL_MTU_MAX,
            ));
        }

        // Overload threshold ordering: critical > pressure for each pair.
        //
        // The RED probabilistic shedding ramp in src/overload.rs computes
        //   probability = (ratio - pressure) / (critical - pressure) * SCALE
        // When critical == pressure the divisor is 0 → 0/0 = NaN, and
        // (NaN as u32) saturates to 0 in Rust — so the binary
        // disable_keepalive flag fires at the pressure threshold while the
        // RED ramp silently produces 0% drop probability. critical < pressure
        // is even worse: a negative range yields a negative ratio that also
        // saturates to 0 on the u32 cast. Auto-correct strictly inverted
        // thresholds by swapping; reject equal thresholds because swapping
        // equal values cannot create the positive RED ramp width the hot path
        // requires.
        if self.overload_fd_pressure_threshold == self.overload_fd_critical_threshold {
            return Err(format!(
                "FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD ({}) must be less than FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD ({})",
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD",
                    &self.overload_fd_pressure_threshold.to_string()
                ),
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD",
                    &self.overload_fd_critical_threshold.to_string()
                )
            ));
        }
        if self.overload_fd_pressure_threshold > self.overload_fd_critical_threshold {
            // Key-tied: `1.0` renders as `1`, below the derived-candidate minimum.
            tracing::warn!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD ({}) is greater than \
                         FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD ({}); swapping to correct ordering",
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD",
                            &self.overload_fd_pressure_threshold.to_string()
                        ),
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD",
                            &self.overload_fd_critical_threshold.to_string()
                        )
                    ),
                    &[]
                )
            );
            std::mem::swap(
                &mut self.overload_fd_pressure_threshold,
                &mut self.overload_fd_critical_threshold,
            );
        }
        if self.overload_conn_pressure_threshold == self.overload_conn_critical_threshold {
            return Err(format!(
                "FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD ({}) must be less than FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD ({})",
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD",
                    &self.overload_conn_pressure_threshold.to_string()
                ),
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD",
                    &self.overload_conn_critical_threshold.to_string()
                )
            ));
        }
        if self.overload_conn_pressure_threshold > self.overload_conn_critical_threshold {
            tracing::warn!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD ({}) is greater than \
                         FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD ({}); swapping to correct \
                         ordering",
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD",
                            &self.overload_conn_pressure_threshold.to_string()
                        ),
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD",
                            &self.overload_conn_critical_threshold.to_string()
                        )
                    ),
                    &[]
                )
            );
            std::mem::swap(
                &mut self.overload_conn_pressure_threshold,
                &mut self.overload_conn_critical_threshold,
            );
        }
        if self.overload_req_pressure_threshold == self.overload_req_critical_threshold {
            return Err(format!(
                "FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD ({}) must be less than FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD ({})",
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD",
                    &self.overload_req_pressure_threshold.to_string()
                ),
                crate::startup::quoted_config_value(
                    "FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD",
                    &self.overload_req_critical_threshold.to_string()
                )
            ));
        }
        if self.overload_req_pressure_threshold > self.overload_req_critical_threshold {
            tracing::warn!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD ({}) is greater than \
                         FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD ({}); swapping to correct ordering",
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD",
                            &self.overload_req_pressure_threshold.to_string()
                        ),
                        crate::startup::quoted_config_value(
                            "FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD",
                            &self.overload_req_critical_threshold.to_string()
                        )
                    ),
                    &[]
                )
            );
            std::mem::swap(
                &mut self.overload_req_pressure_threshold,
                &mut self.overload_req_critical_threshold,
            );
        }

        // Non-fatal configuration warnings
        if self.db_pool_min_connections > self.db_pool_max_connections {
            tracing::warn!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "WARNING: FERRUM_DB_POOL_MIN_CONNECTIONS ({}) exceeds \
                         FERRUM_DB_POOL_MAX_CONNECTIONS ({}). \
                         The pool will clamp min to max, wasting the higher setting.",
                        crate::startup::quoted_config_value(
                            "FERRUM_DB_POOL_MIN_CONNECTIONS",
                            &self.db_pool_min_connections.to_string()
                        ),
                        crate::startup::quoted_config_value(
                            "FERRUM_DB_POOL_MAX_CONNECTIONS",
                            &self.db_pool_max_connections.to_string()
                        )
                    ),
                    &[]
                )
            );
        }

        if let Some(error) = crate::config::types::validate_admin_tls_no_verify_client_ca_pairing(
            "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH",
            "FERRUM_ADMIN_TLS_NO_VERIFY",
            self.admin_tls_client_ca_bundle_path.as_deref(),
            self.admin_tls_no_verify,
        ) {
            return Err(error);
        }

        // Non-fatal security warnings
        if self.tls_no_verify {
            tracing::warn!(
                "WARNING: FERRUM_TLS_NO_VERIFY=true — outbound TLS certificate verification is DISABLED. Do not use in production."
            );
        }
        if self.admin_tls_no_verify {
            tracing::warn!(
                "WARNING: FERRUM_ADMIN_TLS_NO_VERIFY=true — the admin listener does not require or verify client certificates. Do not use in production."
            );
        }

        // Secure-by-default CP/DP gRPC transport: refuse non-loopback plaintext
        // config sync (and reject the non-functional no-verify flag) unless the
        // operator made an explicit, auditable choice to permit it.
        self.validate_cp_dp_grpc_transport_security()?;

        // Bounded pre-authentication admission on the CP gRPC listener.
        self.validate_cp_grpc_connection_limits()?;

        // Bounded post-authentication ADS admission (issue #3741).
        self.validate_xds_admission_limits()?;

        // The forwarding trust boundary is parsed strictly here so a typo fails
        // `ferrum-edge validate` and fails startup before any listener binds,
        // rather than quietly shrinking the trust set at runtime.
        self.validate_trusted_proxies()?;

        // Inbound PROXY protocol on the global HTTP/HTTPS listeners (#5768).
        self.validate_frontend_proxy_protocol()?;

        // The datagram client-address envelope's MAC key (issue #3289).
        self.validate_datagram_proxy_protocol_secret()?;

        // `0` is not "unlimited": every credential array must be non-empty and
        // at most this long, so 0 would reject every consumer credential.
        if self.max_credentials_per_type == 0 {
            return Err(
                "FERRUM_MAX_CREDENTIALS_PER_TYPE must be at least 1; 0 would reject \
                 every consumer credential"
                    .to_string(),
            );
        }

        // A TLS source must not select material of another kind (issue #5959).
        self.validate_tls_source_field_kinds()?;

        // ACME auto-renewal on a build without the `acme` feature (#7705).
        self.validate_acme_renewal_feature()?;

        // ACME auto-renewal in a mode that never runs the scheduler (#7251).
        self.validate_acme_renewal_mode()?;

        // ACME auto-renewal that can never reach the listener (issue #4506).
        self.validate_acme_renewal_reachability()?;

        // ACME auto-renewal with a challenge type it cannot prepare (#7194).
        self.validate_acme_renewal_challenge_type()?;

        Ok(())
    }

    /// Refuse `FERRUM_ACME_AUTO_RENEW_ENABLED=true` on a binary built without
    /// the `acme` Cargo feature (issue #7705).
    ///
    /// Such a binary has no renewal scheduler: it used to log one warning and
    /// start healthy, so certificates expired while `ferrum-edge validate`
    /// reported success. Like the mode and challenge-type checks, automation
    /// that cannot renew must not start silently.
    pub fn validate_acme_renewal_feature(&self) -> Result<(), String> {
        Self::acme_renewal_feature_check(self.acme_auto_renew_enabled, cfg!(feature = "acme"))
    }

    /// Feature-independent core of [`Self::validate_acme_renewal_feature`], so
    /// both outcomes are testable from either build.
    pub fn acme_renewal_feature_check(
        auto_renew_enabled: bool,
        acme_feature_compiled: bool,
    ) -> Result<(), String> {
        if !auto_renew_enabled || acme_feature_compiled {
            return Ok(());
        }
        Err(
            "FERRUM_ACME_AUTO_RENEW_ENABLED=true requires a build with the `acme` Cargo feature; \
             this binary was built without it, so it has no renewal scheduler and certificates \
             would silently stop renewing"
                .to_string(),
        )
    }

    /// Refuse `FERRUM_ACME_AUTO_RENEW_ENABLED=true` in a mode that never runs
    /// the ACME renewal scheduler (issue #7251).
    ///
    /// Only database, file and dp modes start the scheduler. Everywhere else the
    /// flag used to validate clean and then never renew, so an `acme://`
    /// certificate expired with no warning. Mesh mode in particular treats
    /// operator frontend TLS (`FERRUM_FRONTEND_TLS_CERT_PATH` / `KEY_PATH`) as
    /// static input with no live reload, so a renewal there could never reach
    /// its listener even if a scheduler ran. The mode itself is not echoed:
    /// `FERRUM_MODE` may be an externally resolved secret.
    pub fn validate_acme_renewal_mode(&self) -> Result<(), String> {
        if !self.acme_auto_renew_enabled
            || matches!(
                self.mode,
                OperatingMode::Database | OperatingMode::File | OperatingMode::DataPlane
            )
        {
            return Ok(());
        }
        Err(
            "FERRUM_ACME_AUTO_RENEW_ENABLED=true is supported only in `database`, `file`, and \
             `dp` modes; this mode never runs the ACME renewal scheduler, so certificates would \
             silently stop renewing"
                .to_string(),
        )
    }

    /// Reject `FERRUM_ACME_RENEW_CHALLENGE_TYPE` values the renewal scheduler
    /// cannot parse while `FERRUM_ACME_AUTO_RENEW_ENABLED=true` (issue #7194).
    ///
    /// The scheduler used to log one warning and not start, so a typo passed
    /// `ferrum-edge validate` and renewal silently stopped until the
    /// certificate expired. Like [`Self::validate_acme_renewal_reachability`],
    /// automation that cannot renew must not start silently. The configured
    /// value is withheld from the message.
    pub fn validate_acme_renewal_challenge_type(&self) -> Result<(), String> {
        if !self.acme_auto_renew_enabled {
            return Ok(());
        }
        if crate::tls::acme::AcmeRenewalChallengeType::parse(&self.acme_renew_challenge_type)
            .is_none()
        {
            return Err(
                "FERRUM_ACME_RENEW_CHALLENGE_TYPE must be one of `http01`, `tls_alpn01`, or \
                 `dns01` when FERRUM_ACME_AUTO_RENEW_ENABLED=true"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Reject a TLS material setting whose source reference selects material
    /// of a different kind than the setting expects (issue #5959).
    ///
    /// A `?kind=` hint, a fragment or Kubernetes data key, or a
    /// `managed://`/`acme://` collection can each name the material a source
    /// resolves to. They must agree with the setting: a CA setting accepts only
    /// CA selectors, so `managed://certificates/<id>#cert` can no longer load a
    /// leaf certificate as trust anchors. Checked here, without loading, so the
    /// error surfaces from `ferrum-edge validate` and before any listener,
    /// client, or reload watcher resolves the source. Loads enforce the same
    /// rule through [`crate::tls::source::validate_source_field_kind`].
    fn validate_tls_source_field_kinds(&self) -> Result<(), String> {
        use crate::tls::source::MaterialKind;

        let fields: [(&str, Option<&String>, MaterialKind); 27] = [
            (
                "FERRUM_FRONTEND_TLS_CERT_PATH",
                self.frontend_tls_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_FRONTEND_TLS_KEY_PATH",
                self.frontend_tls_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH",
                self.frontend_tls_client_ca_bundle_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE",
                self.frontend_tls_ocsp_response_source.as_ref(),
                MaterialKind::Ocsp,
            ),
            (
                "FERRUM_ADMIN_TLS_CERT_PATH",
                self.admin_tls_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_ADMIN_TLS_KEY_PATH",
                self.admin_tls_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH",
                self.admin_tls_client_ca_bundle_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE",
                self.admin_tls_ocsp_response_source.as_ref(),
                MaterialKind::Ocsp,
            ),
            (
                "FERRUM_DB_TLS_CA_CERT_PATH",
                self.db_tls_ca_cert_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_DB_TLS_CLIENT_CERT_PATH",
                self.db_tls_client_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_DB_TLS_CLIENT_KEY_PATH",
                self.db_tls_client_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_CP_GRPC_TLS_CERT_PATH",
                self.cp_grpc_tls_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_CP_GRPC_TLS_KEY_PATH",
                self.cp_grpc_tls_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH",
                self.cp_grpc_tls_client_ca_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_DP_GRPC_TLS_CA_CERT_PATH",
                self.dp_grpc_tls_ca_cert_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH",
                self.dp_grpc_tls_client_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH",
                self.dp_grpc_tls_client_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_TLS_CA_BUNDLE_PATH",
                self.tls_ca_bundle_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_BACKEND_TLS_CLIENT_CERT_PATH",
                self.backend_tls_client_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_BACKEND_TLS_CLIENT_KEY_PATH",
                self.backend_tls_client_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_GATEWAY_SVID_CERT_PATH",
                self.gateway_svid_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_GATEWAY_SVID_KEY_PATH",
                self.gateway_svid_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                self.gateway_svid_trust_bundle_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_DTLS_CERT_PATH",
                self.dtls_cert_path.as_ref(),
                MaterialKind::Cert,
            ),
            (
                "FERRUM_DTLS_KEY_PATH",
                self.dtls_key_path.as_ref(),
                MaterialKind::Key,
            ),
            (
                "FERRUM_DTLS_CLIENT_CA_CERT_PATH",
                self.dtls_client_ca_cert_path.as_ref(),
                MaterialKind::CaBundle,
            ),
            (
                "FERRUM_TLS_CRL_FILE_PATH",
                self.tls_crl_file_path.as_ref(),
                MaterialKind::Crl,
            ),
        ];
        for (variable, configured, kind) in fields {
            let Some(configured) = configured else {
                continue;
            };
            crate::config::types::validate_tls_source_field_kind(variable, configured, kind)?;
        }
        Ok(())
    }

    /// Refuse an ACME auto-renewal configuration whose renewed material can
    /// never reach the serving listener.
    ///
    /// A successful renewal publishes new material into the ACME certificate
    /// store and then calls
    /// [`crate::tls::source::subscription::request_all_material_set_reloads`],
    /// which notifies only the surfaces that registered a force-reload sender.
    /// The frontend and admin HTTPS surfaces register theirs exclusively from
    /// inside the live-reload watcher, and
    /// [`crate::modes::tls_reload::prepare_proxy_frontend_tls`] does not build
    /// that watcher when `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` is `false`
    /// (its default). With auto-renew on and live reload off, renewals
    /// therefore succeed in the store while every client keeps receiving the
    /// previous leaf until it expires — HTTPS then fails with the correct
    /// certificate already on disk.
    ///
    /// Fail closed rather than warn, consistent with the rest of the TLS
    /// surface: automation that does not renew what clients see removes the
    /// operator's reason to monitor expiry, so it must not start silently. The
    /// condition is deliberately narrow — it fires only when auto-renew is on
    /// **and** a served frontend/admin certificate or key source is actually an
    /// `acme://` URI **and** the reload path for that surface is off. A
    /// file-backed or externally-managed source is untouched, and so is a
    /// deployment that simply leaves `FERRUM_ACME_AUTO_RENEW_ENABLED=false`.
    ///
    /// The admin HTTPS listener has no live-reload flag of its own: it shares
    /// `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED`
    /// (`crate::modes::tls_reload::admin_frontend_live_reload_can_arm`), so
    /// both surfaces are tested against the same flag.
    ///
    /// Gateway-API multi-certificate sources (`crate::tls::multi_cert`) are out
    /// of scope here: they arrive in the CP config snapshot rather than in
    /// `EnvConfig`, and the DP rebuilds the whole resolver on each delivery, so
    /// they do not depend on the force-reload registry at all.
    ///
    /// The offending source is named in its redacted form
    /// ([`crate::tls::source::CertSource::redacted_source_id`]); the raw
    /// configured value never reaches the message.
    pub fn validate_acme_renewal_reachability(&self) -> Result<(), String> {
        use crate::tls::source::{CertSource, MaterialKind, SourceScheme};

        if !self.acme_auto_renew_enabled {
            return Ok(());
        }
        // Both surfaces gate on the same flag today. Kept as a per-surface
        // tuple so a future admin-specific flag has one place to land.
        let candidates: [(&str, Option<&String>, MaterialKind, bool); 4] = [
            (
                "FERRUM_FRONTEND_TLS_CERT_SOURCE",
                self.frontend_tls_cert_path.as_ref(),
                MaterialKind::Cert,
                self.frontend_tls_live_reload_enabled,
            ),
            (
                "FERRUM_FRONTEND_TLS_KEY_SOURCE",
                self.frontend_tls_key_path.as_ref(),
                MaterialKind::Key,
                self.frontend_tls_live_reload_enabled,
            ),
            (
                "FERRUM_ADMIN_TLS_CERT_SOURCE",
                self.admin_tls_cert_path.as_ref(),
                MaterialKind::Cert,
                self.frontend_tls_live_reload_enabled,
            ),
            (
                "FERRUM_ADMIN_TLS_KEY_SOURCE",
                self.admin_tls_key_path.as_ref(),
                MaterialKind::Key,
                self.frontend_tls_live_reload_enabled,
            ),
        ];
        for (variable, configured, kind, reload_enabled) in candidates {
            if reload_enabled {
                continue;
            }
            let Some(configured) = configured else {
                continue;
            };
            let source = CertSource::parse(configured.as_str(), kind);
            let is_acme =
                matches!(&source, CertSource::Uri(uri) if uri.scheme == SourceScheme::Acme);
            if !is_acme {
                continue;
            }
            return Err(format!(
                "FERRUM_ACME_AUTO_RENEW_ENABLED=true with {variable}={} requires \
                 FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true. Renewed ACME material is \
                 published into the certificate store and then offered to the TLS surfaces \
                 that registered a force-reload sender; only the live-reload watcher \
                 registers one, so with live reload disabled the listener would keep serving \
                 the previous certificate until it expires. Set \
                 FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true, or disable \
                 FERRUM_ACME_AUTO_RENEW_ENABLED and renew out of band.",
                source.redacted_source_id()
            ));
        }
        Ok(())
    }

    /// Reject a `FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET` that is too short to be
    /// an HMAC-SHA-256 key. See
    /// [`validate_datagram_proxy_protocol_secret_value`].
    fn validate_datagram_proxy_protocol_secret(&self) -> Result<(), String> {
        let secret = self.datagram_proxy_protocol_secret.as_deref();
        validate_datagram_proxy_protocol_secret_value(secret)
    }

    /// Reject a `FERRUM_TRUSTED_PROXIES` list that is not entirely valid.
    ///
    /// This list decides whose `X-Forwarded-For`, `X-Forwarded-Proto`,
    /// configured real-IP header, and inbound PROXY-protocol header Ferrum
    /// believes. Retaining only the parseable entries after a typo is not a
    /// smaller trust set in any useful sense — it silently moves an
    /// authorization and abuse-control identity boundary: the mistyped hop stops
    /// being trusted, so every client behind it collapses onto that hop's socket
    /// address for `ip_restriction`, GeoIP, bot/client attribution, per-IP rate
    /// and concurrency keys, and logs. Every entry must therefore parse, and
    /// empty/trailing/doubled comma segments are typos, not empty configuration.
    /// A wholly empty value stays valid: it is the secure default in which
    /// forwarded metadata is ignored altogether.
    ///
    /// Parses through the shared `CidrSet` so validation and the runtime filter
    /// agree on canonical IPv4/IPv6/mapped forms; the set is discarded here
    /// because `ProxyState` builds the enforcing one (strictly, again) at
    /// construction.
    fn validate_trusted_proxies(&self) -> Result<(), String> {
        crate::util::cidr::CidrSet::parse_strict(&self.trusted_proxies).map_err(|e| {
            format!(
                "Invalid FERRUM_TRUSTED_PROXIES {}: {e}. Every entry must be a valid IP or CIDR \
                 and empty comma segments are rejected — a partially parsed forwarding trust \
                 boundary would silently change which peers may assert a client identity.",
                crate::startup::quoted_config_value(
                    "FERRUM_TRUSTED_PROXIES",
                    &self.trusted_proxies
                )
            )
        })?;
        Ok(())
    }

    /// Validate inbound PROXY protocol on the process-global HTTP/HTTPS proxy
    /// listeners (issue #5768).
    ///
    /// `FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS` is parsed strictly
    /// whenever it is set, for the same reason as `FERRUM_TRUSTED_PROXIES`: a
    /// typo must not silently move a trust boundary. When either listener
    /// enables PROXY protocol the list must also be non-empty and must not
    /// admit every source of an address family — a trusted PROXY header lets
    /// its sender choose the client address outright, so a catch-all list
    /// would let any direct client spoof any source IP. The setting only
    /// exists on the global proxy listeners, which run in database, file, and
    /// dp modes; enabling it anywhere else is refused rather than silently
    /// ignored.
    fn validate_frontend_proxy_protocol(&self) -> Result<(), String> {
        const TRUSTED_KEY: &str = "FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS";
        let raw = &self.frontend_proxy_protocol_trusted_cidrs;
        let trusted = crate::util::cidr::CidrSet::parse_strict(raw).map_err(|e| {
            format!(
                "Invalid {TRUSTED_KEY} {}: {e}. Every entry must be a valid IP or CIDR and \
                 empty comma segments are rejected.",
                crate::startup::quoted_config_value(TRUSTED_KEY, raw)
            )
        })?;
        let mut enabled = Vec::with_capacity(2);
        if self.frontend_proxy_protocol_http.is_enabled() {
            enabled.push("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP");
        }
        if self.frontend_proxy_protocol_https.is_enabled() {
            enabled.push("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS");
        }
        if enabled.is_empty() {
            return Ok(());
        }
        let keys = enabled.join(" / ");
        if !matches!(
            self.mode,
            OperatingMode::Database | OperatingMode::File | OperatingMode::DataPlane
        ) {
            return Err(format!(
                "{keys} enables inbound PROXY protocol, which only applies to the global \
                 HTTP/HTTPS proxy listeners of database, file, and dp modes; unset it for \
                 this mode"
            ));
        }
        if trusted.is_empty() {
            return Err(format!(
                "{keys} enables inbound PROXY protocol but {TRUSTED_KEY} is empty; list the \
                 load balancer source CIDRs allowed to send the PROXY header"
            ));
        }
        if trusted.permits_all_family() {
            return Err(format!(
                "{TRUSTED_KEY} admits every source address of an address family; a trusted \
                 PROXY header chooses the client address, so a catch-all list would let any \
                 direct client spoof its source IP. List only the load balancer ranges"
            ));
        }
        Ok(())
    }

    /// Validate the CP gRPC pre-authentication admission caps
    /// (`FERRUM_CP_GRPC_MAX_CONNECTIONS` / `..._PER_IP`, advisory
    /// GHSA-2xqr-7j7p-77qp). Scoped to CP mode — no other mode builds the
    /// limiter, so a stray variable elsewhere must not fail startup.
    ///
    /// Two rules, both fail-closed rather than silently degrading:
    ///
    /// 1. Neither value may exceed the tokio semaphore ceiling. `ConnLimiter`
    ///    clamps, and a silent clamp hides that the configured number is not
    ///    the enforced number.
    /// 2. A per-IP cap larger than the global cap can never fire, so one host
    ///    could still consume the entire global budget. That is exactly the
    ///    condition the per-IP cap exists to prevent, so it is a configuration
    ///    error rather than a no-op.
    pub fn validate_cp_grpc_connection_limits(&self) -> Result<(), String> {
        if !matches!(self.mode, OperatingMode::ControlPlane) {
            return Ok(());
        }
        let max_conn_limit = crate::util::conn_limit::MAX_CONN_LIMIT;
        if self.cp_grpc_max_connections > max_conn_limit {
            return Err(format!(
                "FERRUM_CP_GRPC_MAX_CONNECTIONS ({}) exceeds the maximum supported value \
                 {max_conn_limit}. Use 0 to disable the cap entirely.",
                self.cp_grpc_max_connections
            ));
        }
        if self.cp_grpc_max_connections_per_ip > max_conn_limit {
            return Err(format!(
                "FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP ({}) exceeds the maximum supported value \
                 {max_conn_limit}. Use 0 to disable the per-IP cap.",
                self.cp_grpc_max_connections_per_ip
            ));
        }
        if self.cp_grpc_max_connections > 0
            && self.cp_grpc_max_connections_per_ip > self.cp_grpc_max_connections
        {
            return Err(format!(
                "FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP ({}) is greater than \
                 FERRUM_CP_GRPC_MAX_CONNECTIONS ({}), so the per-IP cap can never be reached and \
                 a single source IP could consume the entire CP gRPC connection budget. Lower the \
                 per-IP cap, raise the global cap, or set the per-IP cap to 0 to disable it \
                 deliberately.",
                self.cp_grpc_max_connections_per_ip, self.cp_grpc_max_connections
            ));
        }
        Ok(())
    }

    /// Validate the IPv6 grouping prefix used by gateway-wide per-IP caps.
    pub fn validate_per_ip_ipv6_prefix(&self) -> Result<(), String> {
        if !(1..=128).contains(&self.per_ip_ipv6_prefix) {
            return Err(
                "FERRUM_PER_IP_IPV6_PREFIX must be between 1 and 128 (inclusive)".to_string(),
            );
        }
        Ok(())
    }

    /// Refuse an application-probe admission budget that cannot be enforced
    /// (issue #4625).
    ///
    /// The connection cap becomes the permit count of a `tokio::sync::Semaphore`
    /// inside [`crate::util::conn_limit::ConnLimiter`], and the active-probe
    /// budget is a second semaphore, so both share the CP gRPC / CONNECT-UDP
    /// ceiling rather than being clamped silently. The per-IP rule matches
    /// `validate_cp_grpc_connection_limits`: a per-IP cap above the global cap
    /// can never fire, which is exactly the condition it exists to prevent.
    ///
    /// Mode-independent on purpose — the probe listener is started from
    /// `FERRUM_MESH_APP_PROBE_PORT` in the injected sidecar, and `validate`
    /// should refuse a bad value wherever an operator writes it.
    pub fn validate_mesh_app_probe_limits(&self) -> Result<(), String> {
        let max_conn_limit = crate::util::conn_limit::MAX_CONN_LIMIT;
        if self.mesh_app_probe_max_connections > max_conn_limit {
            return Err(format!(
                "FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS ({}) exceeds the maximum supported value \
                 {max_conn_limit}. Use 0 to disable the cap entirely.",
                self.mesh_app_probe_max_connections
            ));
        }
        if self.mesh_app_probe_max_connections_per_ip > max_conn_limit {
            return Err(format!(
                "FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS_PER_IP ({}) exceeds the maximum supported \
                 value {max_conn_limit}. Use 0 to disable the per-IP cap.",
                self.mesh_app_probe_max_connections_per_ip
            ));
        }
        if self.mesh_app_probe_max_active_probes > max_conn_limit {
            return Err(format!(
                "FERRUM_MESH_APP_PROBE_MAX_ACTIVE_PROBES ({}) exceeds the maximum supported value \
                 {max_conn_limit}. Use 0 to disable the active-probe budget entirely.",
                self.mesh_app_probe_max_active_probes
            ));
        }
        if self.mesh_app_probe_max_connections > 0
            && self.mesh_app_probe_max_connections_per_ip > self.mesh_app_probe_max_connections
        {
            return Err(format!(
                "FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS_PER_IP ({}) is greater than \
                 FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS ({}), so the per-IP cap can never be \
                 reached and a single source could consume the entire application-probe \
                 connection budget. Lower the per-IP cap, raise the global cap, or set the \
                 per-IP cap to 0 to disable it deliberately.",
                self.mesh_app_probe_max_connections_per_ip, self.mesh_app_probe_max_connections
            ));
        }
        Ok(())
    }

    /// Refuse an RFC 9298 CONNECT-UDP session cap that cannot be enforced.
    ///
    /// The value becomes the permit count of a `tokio::sync::Semaphore`, whose
    /// constructor **panics** above `Semaphore::MAX_PERMITS`, so an
    /// out-of-range value has to be refused at the configuration boundary
    /// rather than reaching `ProxyState::new`. It is deliberately neither
    /// clamped nor folded into the `0` ("no limit") sentinel: silently turning
    /// an operator's typo into "unlimited concurrent UDP tunnels" is the
    /// opposite of what they asked for, and a silent clamp would advertise a
    /// bound that is not the configured one.
    ///
    /// Shares [`crate::util::conn_limit::MAX_CONN_LIMIT`] with the CP gRPC
    /// listener so the two admission surfaces cannot disagree about the ceiling.
    pub fn validate_h3_connect_udp_limits(&self) -> Result<(), String> {
        if self.http3_connect_udp_max_sessions > crate::util::conn_limit::MAX_CONN_LIMIT {
            return Err(format!(
                "FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS ({}) exceeds the maximum supported value \
                 {}. Use 0 to disable the limit entirely.",
                self.http3_connect_udp_max_sessions,
                crate::util::conn_limit::MAX_CONN_LIMIT
            ));
        }
        // RFC 9298 §3.1 requires that a UDP proxy not introduce IP
        // fragmentation. Where the build target exposes no do-not-fragment
        // socket option the gateway cannot honour that, so the profile is
        // refused at configuration time rather than served best effort. See
        // `crate::socket_opts::UDP_DONT_FRAGMENT_SUPPORTED`.
        if self.http3_connect_udp_enabled
            && !crate::http3::connect_udp::CONNECT_UDP_NON_FRAGMENTATION_ENFORCEABLE
        {
            const UNSUPPORTED_TARGET: &str = "FERRUM_HTTP3_CONNECT_UDP_ENABLED=true is not supported on this build \
                 target: no do-not-fragment socket option is available, so RFC 9298 §3.1 \
                 (\"the proxy MUST NOT introduce IP fragmentation\") cannot be enforced. \
                 Disable the profile or run on Linux or macOS.";
            return Err(UNSUPPORTED_TARGET.to_string());
        }
        Ok(())
    }

    /// Refuse HTTP/3 QUIC flow-control windows that cannot govern a
    /// connection (issue #4755).
    ///
    /// Both trust planes are held to the SAME bounds: the frontend triple
    /// (`FERRUM_HTTP3_STREAM_RECEIVE_WINDOW`, `FERRUM_HTTP3_RECEIVE_WINDOW`,
    /// `FERRUM_HTTP3_SEND_WINDOW`) and the backend triple
    /// (`FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW`,
    /// `FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW`, `FERRUM_HTTP3_BACKEND_SEND_WINDOW`).
    ///
    /// `0` is refused because a zero credit budget deadlocks the connection in
    /// that direction rather than "disabling" anything, and the four receive
    /// windows are refused above [`crate::http3::config::QUIC_VARINT_MAX_U64`]
    /// because they travel the wire as QUIC variable-length integers. Without
    /// this the unrepresentable value was silently replaced at connection-setup
    /// time by the compiled default, so the transport ran a budget the operator
    /// never configured.
    pub fn validate_h3_flow_control_windows(&self) -> Result<(), String> {
        fn nonzero(key: &str, value: u64) -> Result<(), String> {
            if value == 0 {
                return Err(format!(
                    "{key} must be greater than 0: a zero QUIC flow-control window grants no \
                     credit and stalls the connection in that direction"
                ));
            }
            Ok(())
        }

        fn varint(key: &str, value: u64) -> Result<(), String> {
            nonzero(key, value)?;
            if value > crate::http3::config::QUIC_VARINT_MAX_U64 {
                // Key-tied for the same reason as `FERRUM_HTTP3_INITIAL_MTU`
                // above: the rejected value is re-rendered from its parsed
                // `u64`, so a secret-backed literal is not echoed verbatim.
                return Err(format!(
                    "{} ({}) exceeds the largest QUIC variable-length integer {}",
                    key,
                    crate::startup::quoted_config_value(key, &value.to_string()),
                    crate::http3::config::QUIC_VARINT_MAX_U64,
                ));
            }
            Ok(())
        }

        varint(
            "FERRUM_HTTP3_STREAM_RECEIVE_WINDOW",
            self.http3_stream_receive_window,
        )?;
        varint("FERRUM_HTTP3_RECEIVE_WINDOW", self.http3_receive_window)?;
        nonzero("FERRUM_HTTP3_SEND_WINDOW", self.http3_send_window)?;
        varint(
            "FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW",
            self.http3_backend_stream_receive_window,
        )?;
        varint(
            "FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW",
            self.http3_backend_receive_window,
        )?;
        nonzero(
            "FERRUM_HTTP3_BACKEND_SEND_WINDOW",
            self.http3_backend_send_window,
        )?;
        Ok(())
    }

    /// The QUIC `max_idle_timeout` the HTTP/3 **frontend** listener installs,
    /// in seconds.
    ///
    /// `FERRUM_HTTP3_IDLE_TIMEOUT` bounds the whole QUIC connection, and a
    /// CONNECT-UDP tunnel lives on a stream of exactly one such connection. A
    /// tunnel that carries no datagram also generates no QUIC activity, so a
    /// connection idle limit below
    /// `FERRUM_HTTP3_CONNECT_UDP_IDLE_TIMEOUT_SECONDS` closes the tunnel first
    /// and makes the advertised RFC 9298 §3.2 idle posture unreachable — with
    /// the shipped defaults, a 120-second tunnel bound that another
    /// gateway-owned timer terminates at 30.
    ///
    /// So when the profile is enabled the connection idle limit is raised to
    /// the tunnel's, never lowered: a larger operator-configured
    /// `FERRUM_HTTP3_IDLE_TIMEOUT` still wins, and `0` — which DISABLES the
    /// QUIC idle timer entirely (RFC 9000 §10.1) and therefore already cannot
    /// undercut anything — is left alone rather than being shortened to 120.
    /// The raise is reported at listener construction rather than applied
    /// silently.
    pub fn effective_http3_idle_timeout_seconds(&self) -> u64 {
        if !self.http3_connect_udp_enabled || self.http3_idle_timeout == 0 {
            return self.http3_idle_timeout;
        }
        let tunnel_idle = self.http3_connect_udp_idle_timeout_seconds;
        std::cmp::max(self.http3_idle_timeout, tunnel_idle)
    }

    /// The shared CP configuration-stream admission budgets this configuration
    /// resolves to (issues #3741 and #4432). Shared by `ferrum-edge validate` and CP startup so the
    /// two can never disagree about what the CP will actually enforce.
    pub fn xds_admission_limits(&self) -> crate::xds::admission::XdsAdmissionLimits {
        crate::xds::admission::XdsAdmissionLimits {
            max_total_streams: self.xds_max_total_streams,
            max_streams_per_namespace: self.xds_max_streams_per_namespace,
            max_streams_per_principal: self.xds_max_streams_per_principal,
            max_streams_per_node: self.xds_max_streams_per_node,
            max_active_nodes: self.xds_max_active_nodes,
            max_node_id_bytes: self.xds_max_node_id_bytes,
            first_request_timeout: std::time::Duration::from_secs(
                self.xds_first_request_timeout_seconds,
            ),
        }
    }

    /// Refuse silently unbounded CP configuration-stream admission budgets
    /// under production mesh posture (issues #3741 and #4432).
    ///
    /// `0` on any shared budget means "unbounded", which is exactly the
    /// posture that let one authenticated bearer exhaust CP tasks, channels,
    /// snapshot memory, and broadcast subscribers by cycling node ids. Under
    /// `FERRUM_MESH_PRODUCTION_MODE=true` that requires the visibly unsafe
    /// `FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS=true` acknowledgement; outside
    /// production it is permitted and warned about at startup.
    ///
    /// Native ConfigSync and MeshSubscribe draw from these budgets even when
    /// `FERRUM_XDS_ENABLED=false`, so a production control plane validates
    /// them regardless of whether ADS is mounted. The ADS-only first-request
    /// deadline is ignored while xDS is disabled.
    pub fn validate_xds_admission_limits(&self) -> Result<(), String> {
        if !self.xds_enabled && !matches!(self.mode, OperatingMode::ControlPlane) {
            return Ok(());
        }
        let limits = self.xds_admission_limits();
        let mut unbounded = limits.unbounded_scope_names();
        if !self.xds_enabled {
            unbounded.retain(|name| *name != "FERRUM_XDS_FIRST_REQUEST_TIMEOUT_SECONDS");
        }
        if unbounded.is_empty() {
            return Ok(());
        }
        if !crate::identity::production_mode() || self.xds_allow_unbounded_stream_limits {
            return Ok(());
        }
        Err(format!(
            "FERRUM_MESH_PRODUCTION_MODE=true refuses unbounded CP gRPC configuration-stream \
             admission budgets, but these are set to 0 (unbounded): {}. A 0 value removes an \
             aggregate DoS boundary: one authenticated bearer can then exhaust control-plane \
             tasks, response channels, filtered config snapshots, and broadcast subscribers by \
             cycling arbitrary Node.id values. Set finite values, or set \
             FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS=true to accept the risk explicitly.",
            unbounded.join(", ")
        ))
    }

    /// Resolve the CP gRPC listen address: an explicit
    /// `FERRUM_CP_GRPC_LISTEN_ADDR`, else the hardcoded `0.0.0.0:50051` default.
    /// The default is deliberately NOT derived from `admin_bind_address` (which
    /// defaults to loopback) — a Data Plane in another pod/host must be able to
    /// reach the CP gRPC listener. `from_env_with_conf` already populates this
    /// to `Some("0.0.0.0:50051")` for CP mode; the fallback keeps hand-built
    /// configs (tests) consistent with that default. Returns `Err` for a
    /// malformed explicit address so startup (and `ferrum-edge validate`) fail
    /// with a clear message instead of an `expect()` panic at bind time.
    pub fn cp_grpc_socket_addr(&self) -> Result<std::net::SocketAddr, String> {
        if let Some(addr) = &self.cp_grpc_listen_addr {
            addr.parse().map_err(|e| {
                format!("FERRUM_CP_GRPC_LISTEN_ADDR {addr:?} is not a valid socket address: {e}")
            })
        } else {
            Ok(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                50051,
            ))
        }
    }

    /// Enabling the Workload API surface with no CA backend at all.
    const WORKLOAD_API_REQUIRES_CA_BACKEND: &str = "FERRUM_MESH_WORKLOAD_API_ENABLED=true requires FERRUM_MESH_CA_BACKEND so the Workload \
         API has an authority to mint SVIDs from";

    /// A partially configured file-based gateway SVID tuple in `mesh` mode.
    /// The three sources are loaded together by `load_gateway_svid_bundle`, so
    /// naming some of them is never a usable identity (issue #3927).
    const FILE_SVID_TUPLE_INCOMPLETE: &str = "file-based gateway SVID material is incomplete: FERRUM_GATEWAY_SVID_CERT_PATH, \
         FERRUM_GATEWAY_SVID_KEY_PATH, and FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH must be set \
         together (a leaf without its key or trust bundle cannot present or verify an mTLS peer \
         certificate). Set all three, or unset them all and configure \
         FERRUM_MESH_CA_BACKEND with FERRUM_MESH_WORKLOAD_SPIFFE_ID";

    /// Enabling the Workload API while explicit file identity suppresses the
    /// automatic CA-backed issuer at mesh startup.
    const WORKLOAD_API_FILE_SVID_UNSUPPORTED: &str = "FERRUM_MESH_WORKLOAD_API_ENABLED=true cannot be combined with \
         FERRUM_GATEWAY_SVID_CERT_PATH, FERRUM_GATEWAY_SVID_KEY_PATH, or \
         FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH. File-based gateway SVID material overrides \
         automatic CA-backed issuance, so Ferrum would have no certificate authority to issue \
         SVIDs for attested downstream workloads. Remove the FERRUM_GATEWAY_SVID_* override and \
         use FERRUM_MESH_CA_BACKEND=internal, or disable the Ferrum Workload API";

    /// Enabling the Workload API surface on the SPIRE backend, which can only
    /// ever issue Ferrum's own identity (issue #3617).
    const WORKLOAD_API_SPIRE_UNSUPPORTED: &str = "FERRUM_MESH_WORKLOAD_API_ENABLED=true is not supported with \
         FERRUM_MESH_CA_BACKEND=spire. A SPIRE agent issues only the identity of the calling \
         process, so Ferrum cannot mint an X.509-SVID or a JWT-SVID for an attested downstream \
         workload through it — serving the surface would either fail every request or substitute \
         the Ferrum SPIFFE ID. Point workloads at their local SPIRE agent socket \
         (FERRUM_MESH_SPIRE_AGENT_SOCKET) instead, or use FERRUM_MESH_CA_BACKEND=internal with \
         FERRUM_MESH_JWT_SIGNING_KEY_PEM. Ferrum still consumes the SPIRE X.509 SVID and trust \
         bundles for peer verification under FERRUM_MESH_CA_BACKEND=spire; only serving a \
         Workload API is refused";

    /// Configured JWT signing material rotates externally, so an in-process
    /// cadence alongside it is refused rather than silently normalized away.
    const JWT_KEY_LIFETIME_MUST_BE_ZERO_WHEN_CONFIGURED: &str = "FERRUM_MESH_JWT_KEY_LIFETIME_SECONDS must be 0 when FERRUM_MESH_JWT_SIGNING_KEY_PEM is \
         configured. Configured JWT signing material is rotated EXTERNALLY: set the new key in \
         FERRUM_MESH_JWT_SIGNING_KEY_PEM and the outgoing one in \
         FERRUM_MESH_JWT_PREVIOUS_SIGNING_KEY_PEM, roll the fleet, then drop the previous key \
         once the verification overlap has elapsed. Generating a replacement in process would \
         give every replica a different key and lose the signer of every still-live token on \
         restart";

    /// The Workload API transport-admission limits these settings describe
    /// (issue #3758).
    ///
    /// One projection shared by `validate` and mesh startup, so the limits an
    /// operator is told are acceptable are exactly the limits the listener
    /// enforces. Ceilings are applied inside the admission layer as well, so a
    /// caller that reaches it another way still cannot exceed one.
    pub fn mesh_workload_api_admission_config(
        &self,
    ) -> crate::identity::workload_api::WorkloadApiAdmissionConfig {
        crate::identity::workload_api::WorkloadApiAdmissionConfig::from_settings(
            self.mesh_workload_api_max_connections,
            self.mesh_workload_api_max_connections_per_uid,
            self.mesh_workload_api_max_concurrent_streams,
            self.mesh_workload_api_max_concurrent_rpcs,
            self.mesh_workload_api_max_concurrent_rpcs_per_uid,
            self.mesh_workload_api_initial_connection_timeout_seconds,
            self.mesh_workload_api_idle_timeout_seconds,
            self.mesh_workload_api_shutdown_grace_seconds,
        )
    }

    /// Enforce the JWT-SVID signing-material and rotation contract (issue #3617).
    ///
    /// The JWT authority of a trust domain is only meaningful if it is *stable*:
    /// an ephemeral key makes every token unverifiable after a restart and makes
    /// two replicas of one trust domain publish different JWKS. So:
    ///
    /// 1. Configured signing material is parsed here — not merely at first use —
    ///    so unusable or wrong-key-type material fails `validate` and startup
    ///    rather than the first mint. The diagnostic is `JwtSvidError`'s fixed
    ///    string; it names no part of the key and no source reference.
    /// 2. A **previous** key may only be configured alongside a primary. On its
    ///    own it would mean "publish a key nothing signs with", which is an
    ///    operator mistake worth reporting, not a posture to honour.
    /// 3. With no material configured, the dev opt-in
    ///    `FERRUM_MESH_ALLOW_EPHEMERAL_JWT_KEY` is required — and, like the other
    ///    identity dev shortcuts, is refused unconditionally under
    ///    `FERRUM_MESH_PRODUCTION_MODE=true`. Absent both, the Workload API's JWT
    ///    surface is refused rather than started with disappearing keys.
    /// 4. Configured material rotates **externally**, so an explicit nonzero
    ///    `FERRUM_MESH_JWT_KEY_LIFETIME_SECONDS` alongside it is refused rather
    ///    than silently normalized: an in-process replacement would be a random
    ///    key per replica, lost on restart. For the ephemeral dev key — which
    ///    has no continuity to lose — an in-process cadence is allowed, and must
    ///    be one whose overlap guarantee is provable: a lifetime shorter than
    ///    the overlap divided by the published-authority budget could not retain
    ///    every still-verifiable key, so it is refused here with the exact
    ///    minimum.
    ///
    /// The gate is scoped to **the backend that consumes the material**:
    /// JWT-SVIDs are minted only by the Workload API surface, and only the
    /// `internal` CA backend owns a JWT signing authority. A mesh that does not
    /// serve the surface — or that serves it from a backend which never reads a
    /// local JWT key — is not made to carry signing material it never uses.
    fn validate_mesh_jwt_svid_settings(
        &self,
        mesh_ca_backend: &crate::identity::ca::CaBackend,
    ) -> Result<(), String> {
        if !self.mesh_workload_api_enabled
            || *mesh_ca_backend != crate::identity::ca::CaBackend::Internal
        {
            return Ok(());
        }
        let signing_key = crate::identity::jwt_signing_key_pem();
        let previous_key = crate::identity::jwt_previous_signing_key_pem();

        if signing_key.is_none() && previous_key.is_some() {
            return Err("FERRUM_MESH_JWT_PREVIOUS_SIGNING_KEY_PEM is set without \
                 FERRUM_MESH_JWT_SIGNING_KEY_PEM: a retired key is published for verification \
                 only, so there would be no key to mint with"
                .into());
        }
        if signing_key.is_none() {
            if crate::identity::production_mode() {
                return Err(
                    "FERRUM_MESH_PRODUCTION_MODE=true with FERRUM_MESH_WORKLOAD_API_ENABLED=true \
                     requires FERRUM_MESH_JWT_SIGNING_KEY_PEM (an ES256 / P-256 private key, \
                     resolvable through the _VAULT / _AWS / _AZURE / _GCP / _FILE suffixes). \
                     Without stable signing material the trust domain's JWT authority changes on \
                     every restart and differs on every replica, so already-issued JWT-SVIDs stop \
                     validating"
                        .into(),
                );
            }
            if !crate::identity::allow_ephemeral_jwt_key() {
                return Err("FERRUM_MESH_WORKLOAD_API_ENABLED=true requires \
                     FERRUM_MESH_JWT_SIGNING_KEY_PEM so the trust domain's JWT authority survives \
                     restart and matches every replica. For dev/test only, set \
                     FERRUM_MESH_ALLOW_EPHEMERAL_JWT_KEY=true to accept a process-local key whose \
                     tokens become unverifiable on restart"
                    .into());
            }
        }

        // Parse the material through exactly the constructor mesh startup will
        // use, so `validate` cannot pass on a key startup would reject.
        let mut jwt_config = crate::identity::jwt_svid::LocalJwtAuthorityConfig::new(
            // The trust domain does not affect signing-material or cadence
            // validation; a placeholder keeps this check independent of whether
            // FERRUM_MESH_WORKLOAD_SPIFFE_ID has been resolved yet.
            crate::identity::TrustDomain::new("validate.invalid".to_string())
                .map_err(|e| format!("internal: placeholder trust domain rejected: {e}"))?,
        );
        let configured_material = signing_key.is_some();
        jwt_config.signing_key_pem = signing_key;
        jwt_config.retired_key_pems = previous_key.into_iter().collect();
        jwt_config.key_lifetime_secs = self.mesh_jwt_key_lifetime_seconds;
        jwt_config.allow_ephemeral_key = crate::identity::allow_ephemeral_jwt_key();
        if self.mesh_jwt_key_lifetime_seconds > 0 {
            if configured_material {
                // Refused, not normalized: an operator who set a cadence
                // believes a rotation is scheduled. It is not, and it cannot
                // be — a process-local replacement for configured material
                // would publish a different key on every replica and be lost
                // on restart, stranding every token it had signed.
                return Err(Self::JWT_KEY_LIFETIME_MUST_BE_ZERO_WHEN_CONFIGURED.to_string());
            }
            let minimum = crate::identity::jwt_svid::min_key_lifetime_secs(
                crate::identity::jwt_svid::MAX_JWT_SVID_TTL_SECS,
            );
            if self.mesh_jwt_key_lifetime_seconds < minimum {
                return Err(format!(
                    "FERRUM_MESH_JWT_KEY_LIFETIME_SECONDS must be 0 (rotation disabled) or at \
                     least {minimum}: a shorter cadence would retire keys faster than the \
                     rotation verification overlap releases them, so a JWT-SVID inside its \
                     permitted lifetime could stop validating"
                ));
            }
        }
        crate::identity::jwt_svid::LocalJwtAuthority::new(jwt_config)
            .map(|_| ())
            .map_err(|e| format!("Invalid JWT-SVID signing configuration: {e}"))
    }

    /// Enforce the secure-by-default CP/DP gRPC transport policy.
    ///
    /// 1. `FERRUM_DP_GRPC_TLS_NO_VERIFY=true` is rejected outright because
    ///    disabling server certificate verification is an unsafe transport mode
    ///    that Ferrum Edge does not support. Pin the CP CA via
    ///    `FERRUM_DP_GRPC_TLS_CA_CERT_PATH` for self-signed test certs instead.
    /// 2. In CP mode, a plaintext gRPC listener bound to a non-loopback address
    ///    is refused unless `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true`.
    /// 3. In DP mode, a non-loopback `http://` CP URL is refused unless the same
    ///    escape hatch is set. (Mesh mode reaches a CP over the same URLs but has
    ///    its own `FERRUM_MESH_PRODUCTION_MODE` TLS posture, so it is not gated
    ///    here.)
    ///
    /// Loopback (`127.0.0.1`/`::1`/`localhost`) plaintext is always permitted so
    /// the local-dev quickstart keeps working without the flag.
    fn validate_cp_dp_grpc_transport_security(&self) -> Result<(), String> {
        if self.dp_grpc_tls_no_verify {
            return Err(
                "FERRUM_DP_GRPC_TLS_NO_VERIFY=true is not supported: disabling server certificate \
                 verification is unsafe. \
                 To connect to a CP with a self-signed certificate, pin its CA via \
                 FERRUM_DP_GRPC_TLS_CA_CERT_PATH (one-way TLS) or supply the full \
                 FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH/KEY_PATH (mTLS)."
                    .into(),
            );
        }

        // CP server side: a plaintext listener on a non-loopback address leaks
        // DP JWTs and the full gateway config to anyone on the network.
        if matches!(self.mode, OperatingMode::ControlPlane) {
            let grpc_addr = self.cp_grpc_socket_addr()?;
            // Port 0 disables the plaintext listener entirely (TLS-only or off),
            // so there is no plaintext surface to guard.
            let tls_configured =
                self.cp_grpc_tls_cert_path.is_some() && self.cp_grpc_tls_key_path.is_some();
            if grpc_addr.port() != 0
                && !tls_configured
                && !grpc_addr.ip().is_loopback()
                && !self.cp_dp_grpc_allow_plaintext
            {
                return Err(format!(
                    "CP gRPC config sync would bind PLAINTEXT on non-loopback address {grpc_addr} \
                     with no TLS configured — DP authentication JWTs and the full gateway \
                     configuration would be exposed to the network. Configure \
                     FERRUM_CP_GRPC_TLS_CERT_PATH + FERRUM_CP_GRPC_TLS_KEY_PATH, bind a loopback \
                     address (e.g. 127.0.0.1:50051), or set FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true \
                     to explicitly permit plaintext config sync."
                ));
            }
        }

        // DP client side: each CP URL must be https:// (TLS) or loopback http://.
        // Scoped to DP mode — mesh mode dials a CP over the same URLs but governs
        // plaintext through FERRUM_MESH_PRODUCTION_MODE instead.
        if matches!(self.mode, OperatingMode::DataPlane) {
            for url in &self.dp_cp_grpc_urls {
                if cp_dp_grpc_url_is_nonloopback_plaintext(url)? && !self.cp_dp_grpc_allow_plaintext
                {
                    return Err(format!(
                        "DP CP URL {url:?} is PLAINTEXT to a non-loopback host — the DP \
                         authentication JWT and config data would be exposed to the network. Use \
                         an https:// URL with FERRUM_DP_GRPC_TLS_CA_CERT_PATH, target a loopback \
                         host, or set FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true to explicitly permit \
                         plaintext config sync."
                    ));
                }
            }
        }

        Ok(())
    }
}

/// RFC 9110 §7.6.3 `received-by` as Ferrum emits it from
/// `FERRUM_VIA_PSEUDONYM`: a non-empty `token`, optionally followed by
/// `:<port>` where `port = *DIGIT` (RFC 3986 §3.2.3), which admits an empty
/// port.
fn is_valid_via_received_by(value: &str) -> bool {
    fn is_tchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    }
    let (pseudonym, port) = match value.split_once(':') {
        Some((pseudonym, port)) => (pseudonym, Some(port)),
        None => (value, None),
    };
    !pseudonym.is_empty()
        && pseudonym.bytes().all(is_tchar)
        && port.is_none_or(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Resolve the effective authoritative client-IP header for cold paths that
/// do not own an `EnvConfig` (notably CP snapshot and admin admission). This
/// uses the same env-over-conf precedence as startup and matches the lowercase
/// normalization stored in `EnvConfig::real_ip_header`. CP config sync rejects
/// DPs that do not explicitly advertise this same cluster ownership value.
pub(crate) fn resolve_real_ip_header() -> Option<String> {
    crate::config::conf_file::resolve_ferrum_var("FERRUM_REAL_IP_HEADER")
        .map(|header| header.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_db_tls_url_params_detects_sql_tls_options_case_insensitively() {
        assert_eq!(
            EnvConfig::existing_db_tls_url_params(
                "postgres://localhost/ferrum?connect_timeout=10&SSLMode=verify-full&TLS=true",
                "postgres",
            ),
            vec!["sslmode".to_string(), "tls".to_string()]
        );

        assert_eq!(
            EnvConfig::existing_db_tls_url_params(
                "mysql://localhost/ferrum?ssl_mode=VERIFY_IDENTITY&ssl-ca=/certs/ca.pem",
                "mysql",
            ),
            vec!["ssl_mode".to_string(), "ssl-ca".to_string()]
        );
    }

    #[test]
    fn existing_db_tls_url_params_detects_mongodb_uri_tls_options() {
        assert_eq!(
            EnvConfig::existing_db_tls_url_params(
                "mongodb://localhost/ferrum?tls=true&tlsAllowInvalidCertificates=true",
                "mongodb",
            ),
            vec!["tls".to_string(), "tlsallowinvalidcertificates".to_string()]
        );
    }

    #[test]
    fn existing_db_tls_url_params_ignores_unparseable_urls() {
        assert!(
            EnvConfig::existing_db_tls_url_params(
                "mysql://user:pass@[::1/ferrum?ssl-mode=VERIFY_IDENTITY",
                "mysql",
            )
            .is_empty()
        );
    }

    fn file_mode_config() -> EnvConfig {
        EnvConfig {
            mode: OperatingMode::File,
            file_config_path: Some("/tmp/dummy.yaml".into()),
            ..Default::default()
        }
    }

    fn cp_mode_config() -> EnvConfig {
        EnvConfig {
            mode: OperatingMode::ControlPlane,
            ..Default::default()
        }
    }

    fn dp_mode_config() -> EnvConfig {
        EnvConfig {
            mode: OperatingMode::DataPlane,
            ..Default::default()
        }
    }

    // --- CP/DP gRPC transport security (secure-by-default plaintext gate) ---

    #[test]
    fn cp_default_bind_plaintext_is_rejected_without_allow_flag() {
        // Default CP gRPC bind resolves to 0.0.0.0:50051 (hardcoded, NOT derived
        // from admin_bind_address) — non-loopback + no TLS, so it must be refused.
        let config = cp_mode_config();
        let err = config
            .validate_cp_dp_grpc_transport_security()
            .expect_err("non-loopback plaintext CP must be rejected by default");
        assert!(err.contains("PLAINTEXT"), "unexpected error: {err}");
        assert!(err.contains("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT"));
    }

    #[test]
    fn cp_explicit_nonloopback_plaintext_is_rejected_without_allow_flag() {
        let config = EnvConfig {
            cp_grpc_listen_addr: Some("0.0.0.0:50051".into()),
            ..cp_mode_config()
        };
        assert!(config.validate_cp_dp_grpc_transport_security().is_err());
    }

    #[test]
    fn cp_nonloopback_plaintext_allowed_with_explicit_flag() {
        let config = EnvConfig {
            cp_grpc_listen_addr: Some("0.0.0.0:50051".into()),
            cp_dp_grpc_allow_plaintext: true,
            ..cp_mode_config()
        };
        config
            .validate_cp_dp_grpc_transport_security()
            .expect("explicit opt-in must permit non-loopback plaintext CP");
    }

    #[test]
    fn cp_nonloopback_with_tls_is_allowed() {
        let config = EnvConfig {
            cp_grpc_listen_addr: Some("0.0.0.0:50051".into()),
            cp_grpc_tls_cert_path: Some("/certs/server.pem".into()),
            cp_grpc_tls_key_path: Some("/certs/server-key.pem".into()),
            ..cp_mode_config()
        };
        config
            .validate_cp_dp_grpc_transport_security()
            .expect("TLS-configured CP must be allowed on any address");
    }

    #[test]
    fn cp_loopback_plaintext_is_allowed_for_dev() {
        for addr in ["127.0.0.1:50051", "[::1]:50051"] {
            let config = EnvConfig {
                cp_grpc_listen_addr: Some(addr.into()),
                ..cp_mode_config()
            };
            config
                .validate_cp_dp_grpc_transport_security()
                .unwrap_or_else(|e| panic!("loopback plaintext CP {addr} must be allowed: {e}"));
        }
    }

    #[test]
    fn cp_disabled_listener_port_zero_skips_plaintext_gate() {
        // Port 0 disables the plaintext listener, so there is no surface to guard
        // even on a non-loopback bind address.
        let config = EnvConfig {
            cp_grpc_listen_addr: Some("0.0.0.0:0".into()),
            ..cp_mode_config()
        };
        config
            .validate_cp_dp_grpc_transport_security()
            .expect("port 0 disables the plaintext listener");
    }

    #[test]
    fn dp_nonloopback_http_url_is_rejected_without_allow_flag() {
        let config = EnvConfig {
            dp_cp_grpc_urls: vec!["http://cp-host:50051".into()],
            ..dp_mode_config()
        };
        let err = config
            .validate_cp_dp_grpc_transport_security()
            .expect_err("non-loopback http:// CP URL must be rejected by default");
        assert!(err.contains("PLAINTEXT"), "unexpected error: {err}");
        assert!(err.contains("cp-host"));
    }

    #[test]
    fn dp_nonloopback_http_url_allowed_with_explicit_flag() {
        let config = EnvConfig {
            dp_cp_grpc_urls: vec!["http://cp-host:50051".into()],
            cp_dp_grpc_allow_plaintext: true,
            ..dp_mode_config()
        };
        config
            .validate_cp_dp_grpc_transport_security()
            .expect("explicit opt-in must permit non-loopback http:// CP URL");
    }

    #[test]
    fn dp_https_url_is_allowed() {
        let config = EnvConfig {
            dp_cp_grpc_urls: vec!["https://cp-host:50051".into()],
            ..dp_mode_config()
        };
        config
            .validate_cp_dp_grpc_transport_security()
            .expect("https:// CP URL must always be allowed");
    }

    #[test]
    fn dp_loopback_http_urls_are_allowed_for_dev() {
        for url in [
            "http://localhost:50051",
            "http://127.0.0.1:50051",
            "http://[::1]:50051",
        ] {
            let config = EnvConfig {
                dp_cp_grpc_urls: vec![url.into()],
                ..dp_mode_config()
            };
            config
                .validate_cp_dp_grpc_transport_security()
                .unwrap_or_else(|e| panic!("loopback dev URL {url} must be allowed: {e}"));
        }
    }

    #[test]
    fn dp_mixed_url_list_rejects_the_nonloopback_plaintext_entry() {
        // One secure + one loopback-plaintext + one non-loopback-plaintext: the
        // last must trip the gate even though the list is partly safe.
        let config = EnvConfig {
            dp_cp_grpc_urls: vec![
                "https://cp1:50051".into(),
                "http://localhost:50051".into(),
                "http://cp3:50051".into(),
            ],
            ..dp_mode_config()
        };
        assert!(config.validate_cp_dp_grpc_transport_security().is_err());
    }

    #[test]
    fn dp_grpc_tls_no_verify_is_rejected() {
        // The unsafe flag is intentionally not honored, so it must fail closed
        // rather than disable server identity verification — in any mode.
        let config = EnvConfig {
            dp_grpc_tls_no_verify: true,
            ..file_mode_config()
        };
        let err = config
            .validate_cp_dp_grpc_transport_security()
            .expect_err("FERRUM_DP_GRPC_TLS_NO_VERIFY=true must be rejected");
        assert!(err.contains("FERRUM_DP_GRPC_TLS_NO_VERIFY"));
        assert!(err.contains("FERRUM_DP_GRPC_TLS_CA_CERT_PATH"));
    }

    #[test]
    fn cp_dp_grpc_url_classifier_distinguishes_secure_loopback_and_exposed() {
        // Non-loopback plaintext → blocked (true).
        assert!(cp_dp_grpc_url_is_nonloopback_plaintext("http://cp-host:50051").unwrap());
        assert!(cp_dp_grpc_url_is_nonloopback_plaintext("http://10.0.0.5:50051").unwrap());
        // TLS → not blocked (false).
        assert!(!cp_dp_grpc_url_is_nonloopback_plaintext("https://cp-host:50051").unwrap());
        assert!(!cp_dp_grpc_url_is_nonloopback_plaintext("grpcs://cp-host:50051").unwrap());
        // Loopback plaintext → not blocked (false).
        assert!(!cp_dp_grpc_url_is_nonloopback_plaintext("http://localhost:50051").unwrap());
        assert!(!cp_dp_grpc_url_is_nonloopback_plaintext("http://127.0.0.1:50051").unwrap());
        assert!(!cp_dp_grpc_url_is_nonloopback_plaintext("http://[::1]:50051").unwrap());
        // Malformed / unsupported → error.
        assert!(cp_dp_grpc_url_is_nonloopback_plaintext("not a url").is_err());
        assert!(cp_dp_grpc_url_is_nonloopback_plaintext("ftp://cp-host:50051").is_err());
    }

    #[test]
    fn validate_accepts_default_overload_thresholds() {
        let mut config = file_mode_config();
        // Defaults: pressure 0.80/0.85/0.85 < critical 0.95/0.95/0.95.
        config.validate().expect("default thresholds must validate");
    }

    #[test]
    fn validate_swaps_overload_fd_pressure_above_critical() {
        let mut config = file_mode_config();
        config.overload_fd_pressure_threshold = 0.85;
        config.overload_fd_critical_threshold = 0.80;
        config
            .validate()
            .expect("inverted FD thresholds should be auto-corrected");
        assert!(
            config.overload_fd_pressure_threshold < config.overload_fd_critical_threshold,
            "pressure ({}) must be less than critical ({}) after swap",
            config.overload_fd_pressure_threshold,
            config.overload_fd_critical_threshold,
        );
        assert!(
            (config.overload_fd_pressure_threshold - 0.80).abs() < f64::EPSILON,
            "pressure should be 0.80 after swap"
        );
        assert!(
            (config.overload_fd_critical_threshold - 0.85).abs() < f64::EPSILON,
            "critical should be 0.85 after swap"
        );
    }

    #[test]
    fn validate_rejects_overload_fd_pressure_equals_critical() {
        let mut config = file_mode_config();
        config.overload_fd_pressure_threshold = 0.90;
        config.overload_fd_critical_threshold = 0.90;
        let err = config
            .validate()
            .expect_err("equal FD thresholds create a zero-width RED ramp");
        assert!(err.contains("FERRUM_OVERLOAD_FD_PRESSURE_THRESHOLD"));
    }

    #[test]
    fn validate_rejects_overload_conn_pressure_equals_critical() {
        let mut config = file_mode_config();
        config.overload_conn_pressure_threshold = 0.90;
        config.overload_conn_critical_threshold = 0.90;
        let err = config
            .validate()
            .expect_err("equal connection thresholds create a zero-width RED ramp");
        assert!(err.contains("FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD"));
    }

    #[test]
    fn validate_rejects_overload_req_pressure_equals_critical() {
        let mut config = file_mode_config();
        config.overload_req_pressure_threshold = 0.90;
        config.overload_req_critical_threshold = 0.90;
        let err = config
            .validate()
            .expect_err("equal request thresholds create a zero-width RED ramp");
        assert!(err.contains("FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD"));
    }

    #[test]
    fn validate_swaps_overload_conn_pressure_above_critical() {
        let mut config = file_mode_config();
        config.overload_conn_pressure_threshold = 0.95;
        config.overload_conn_critical_threshold = 0.85;
        config
            .validate()
            .expect("inverted connection thresholds should be auto-corrected");
        assert!(
            config.overload_conn_pressure_threshold < config.overload_conn_critical_threshold,
            "pressure ({}) must be less than critical ({}) after swap",
            config.overload_conn_pressure_threshold,
            config.overload_conn_critical_threshold,
        );
    }

    #[test]
    fn validate_swaps_overload_req_pressure_above_critical() {
        let mut config = file_mode_config();
        config.overload_req_pressure_threshold = 0.99;
        config.overload_req_critical_threshold = 0.50;
        config
            .validate()
            .expect("inverted request thresholds should be auto-corrected");
        assert!(
            config.overload_req_pressure_threshold < config.overload_req_critical_threshold,
            "pressure ({}) must be less than critical ({}) after swap",
            config.overload_req_pressure_threshold,
            config.overload_req_critical_threshold,
        );
    }

    #[test]
    fn validate_warns_db_pool_min_above_max() {
        let mut config = file_mode_config();
        config.db_pool_min_connections = 10;
        config.db_pool_max_connections = 5;
        // validate() should still succeed (warning, not error)
        config
            .validate()
            .expect("db_pool_min > max is a warning, not a fatal error");
    }

    #[test]
    fn validate_accepts_db_pool_min_equal_max() {
        let mut config = file_mode_config();
        config.db_pool_min_connections = 5;
        config.db_pool_max_connections = 5;
        config
            .validate()
            .expect("db_pool_min == max should be valid");
    }

    // ── FERRUM_CP_NAMESPACES validation ────────────────────────────────────

    #[test]
    fn validate_accepts_empty_cp_namespaces() {
        // Back-compat default: unset / empty means "single-namespace CP".
        let mut config = file_mode_config();
        config.cp_namespaces = Vec::new();
        config
            .validate()
            .expect("empty cp_namespaces must be valid");
    }

    #[test]
    fn validate_accepts_star_cp_namespaces() {
        let mut config = file_mode_config();
        config.cp_namespaces = vec!["*".to_string()];
        config.validate().expect("`*` cp_namespaces must be valid");
    }

    #[test]
    fn validate_accepts_csv_cp_namespaces() {
        let mut config = file_mode_config();
        config.cp_namespaces = vec!["prod".to_string(), "staging".to_string()];
        config.validate().expect("CSV cp_namespaces must be valid");
    }

    #[test]
    fn validate_rejects_empty_entry_in_cp_namespaces() {
        let mut config = file_mode_config();
        // Simulates `FERRUM_CP_NAMESPACES="ns-a, ,ns-c"`.
        config.cp_namespaces = vec!["ns-a".to_string(), " ".to_string(), "ns-c".to_string()];
        let err = config
            .validate()
            .expect_err("whitespace-only entry must be rejected");
        assert!(
            err.contains("empty"),
            "error should mention empty entry, got: {err}"
        );
    }

    #[test]
    fn validate_rejects_invalid_namespace_in_cp_namespaces() {
        let mut config = file_mode_config();
        config.cp_namespaces = vec!["Bad Namespace!".to_string()];
        let err = config
            .validate()
            .expect_err("invalid namespace label must be rejected");
        assert!(
            err.contains("FERRUM_CP_NAMESPACES"),
            "error should mention FERRUM_CP_NAMESPACES, got: {err}"
        );
    }

    #[test]
    fn validate_rejects_star_combined_with_explicit_namespace() {
        // `*` plus an explicit entry is ambiguous — reject.
        let mut config = file_mode_config();
        config.cp_namespaces = vec!["*".to_string(), "prod".to_string()];
        let err = config
            .validate()
            .expect_err("`*` cannot be combined with explicit entries");
        assert!(
            err.contains("`*`"),
            "error should explain the `*` constraint, got: {err}"
        );
    }

    // ── T2-B: in-cluster default for K8s controller / pod discovery ────────
    //
    // These tests mutate process-global env vars so they hold the global
    // ENV_LOCK to prevent races with sibling tests.

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env_lock<F: FnOnce()>(vars: &[(&str, Option<&str>)], f: F) {
        let _guard = ENV_LOCK.lock().unwrap();
        for (key, value) in vars {
            // SAFETY: ENV_LOCK serialises test access to the process-global env.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
        f();
        for (key, _) in vars {
            // SAFETY: ENV_LOCK still held; restore to "unset" state.
            unsafe {
                std::env::remove_var(key);
            }
        }
    }

    #[test]
    fn in_cluster_default_returns_true_inside_pod_when_unset() {
        // KUBERNETES_SERVICE_HOST is the standard injected marker for "this
        // process is running inside a pod". When the operator hasn't set the
        // K8s switch explicitly, default it to on.
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", Some("10.96.0.1")),
                ("FERRUM_K8S_CONTROLLER_ENABLED", None),
            ],
            || {
                let conf = ConfFile::default();
                let resolved =
                    resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                        .expect("in-cluster default must resolve");
                assert!(resolved, "in-cluster + unset should default to true");
            },
        );
    }

    #[test]
    fn in_cluster_default_returns_false_outside_pod_when_unset() {
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", None),
                ("FERRUM_K8S_CONTROLLER_ENABLED", None),
            ],
            || {
                let conf = ConfFile::default();
                let resolved =
                    resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                        .expect("outside-cluster default must resolve");
                assert!(
                    !resolved,
                    "outside-cluster + unset should default to false (back-compat)"
                );
            },
        );
    }

    #[test]
    fn in_cluster_default_explicit_false_wins_over_pod_default() {
        // Explicit operator opt-out: pod is in a K8s cluster but operator set
        // `=false`, so the in-cluster heuristic must be overridden. This is
        // the documented pod-side disable path.
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", Some("10.96.0.1")),
                ("FERRUM_K8S_CONTROLLER_ENABLED", Some("false")),
            ],
            || {
                let conf = ConfFile::default();
                let resolved =
                    resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                        .expect("explicit false must resolve");
                assert!(
                    !resolved,
                    "explicit operator =false must win over in-cluster auto-on"
                );
            },
        );
    }

    #[test]
    fn in_cluster_default_explicit_true_wins_outside_cluster() {
        // Operator force-on outside K8s (CLI debugging, dev container, etc.).
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", None),
                ("FERRUM_K8S_CONTROLLER_ENABLED", Some("true")),
            ],
            || {
                let conf = ConfFile::default();
                let resolved =
                    resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                        .expect("explicit true must resolve");
                assert!(
                    resolved,
                    "explicit operator =true must take effect even outside K8s"
                );
            },
        );
    }

    #[test]
    fn in_cluster_default_rejects_garbage_value() {
        // Make sure the in-cluster path still surfaces the standard bool
        // parser error so typos are caught at startup.
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", Some("10.96.0.1")),
                ("FERRUM_K8S_CONTROLLER_ENABLED", Some("yes-please")),
            ],
            || {
                let conf = ConfFile::default();
                let err = resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                    .expect_err("garbage value must be rejected");
                assert!(err.contains("FERRUM_K8S_CONTROLLER_ENABLED"));
                assert!(err.contains("yes-please"));
            },
        );
    }

    #[test]
    fn in_cluster_default_treats_empty_kubernetes_host_as_outside_cluster() {
        // Some test/CI harnesses set `KUBERNETES_SERVICE_HOST=""` explicitly
        // — that should not flip the default to true (the var would be
        // useless to kube-rs anyway).
        with_env_lock(
            &[
                ("KUBERNETES_SERVICE_HOST", Some("")),
                ("FERRUM_K8S_CONTROLLER_ENABLED", None),
            ],
            || {
                let conf = ConfFile::default();
                let resolved =
                    resolve_in_cluster_default_bool(&conf, "FERRUM_K8S_CONTROLLER_ENABLED")
                        .expect("empty K8s host must not panic");
                assert!(
                    !resolved,
                    "empty KUBERNETES_SERVICE_HOST should not flip default to true"
                );
            },
        );
    }
}
