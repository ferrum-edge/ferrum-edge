//! Core domain model types and validation for the gateway configuration.
//!
//! Key design decisions:
//! - **Regex auto-anchoring**: `anchor_regex_pattern()` adds `^`/`$` to regex
//!   listen_paths for full-path matching, preventing accidental prefix matches.
//! - **Stream proxy routing**: TCP/UDP proxies are matched by `listen_port`,
//!   not `listen_path`, so path validation and router invalidation skip them.
//! - **Validation deduplication**: TLS cert/key paths are validated via a
//!   `validated_tls_paths` cache so each unique source/role is parsed only once.
//! - **Control character rejection**: Resource IDs, hostnames, and paths reject
//!   control characters to prevent log injection attacks.

use crate::config::config_pattern;
use crate::config::plugin_trigger::PluginTrigger;
use crate::startup::sanitize_startup_cause;
use crate::time_compat::UtcTimestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::time::SystemTime;

/// Informational labels are never routing selectors or proof of ownership.
/// Bounds keep labels small enough for every supported database backend.
pub fn validate_resource_labels(labels: &BTreeMap<String, String>) -> Result<(), String> {
    if labels.len() > 64 {
        return Err("labels must not have more than 64 entries".to_string());
    }
    for (key, value) in labels {
        if key.trim().is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
            return Err("labels keys must be nonblank, at most 128 UTF-8 bytes, and contain no control characters".to_string());
        }
        if value.len() > 512 || value.chars().any(char::is_control) {
            return Err(
                "labels values must be at most 512 UTF-8 bytes and contain no control characters"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Maximum length for resource IDs.
pub(crate) const MAX_ID_LENGTH: usize = 254;

// ---- Field length limits (aligned with DB schema VARCHAR widths) ----

/// Maximum length for name fields (proxy.name, upstream.name). Matches VARCHAR(255) in DB.
pub const MAX_NAME_LENGTH: usize = 255;
/// Maximum length for backend_host. Matches VARCHAR(255) in DB.
pub const MAX_BACKEND_HOST_LENGTH: usize = 255;
/// Maximum length for backend_path.
pub const MAX_BACKEND_PATH_LENGTH: usize = 2048;
/// Maximum length for listen_path (non-regex). Matches VARCHAR(500) in DB.
pub const MAX_LISTEN_PATH_LENGTH: usize = 500;
/// Maximum length for consumer username. Matches VARCHAR(255) in DB.
pub const MAX_USERNAME_LENGTH: usize = 255;
/// Maximum length for consumer custom_id. Matches VARCHAR(255) in DB.
pub const MAX_CUSTOM_ID_LENGTH: usize = 255;
/// Maximum length for individual hostname entries (DNS spec is 253).
pub const MAX_HOST_LENGTH: usize = 253;
/// Maximum number of host entries per proxy.
pub const MAX_HOSTS_PER_PROXY: usize = 100;
/// Operator-facing guidance for the CORS-style `allowed_ws_origins: ["*"]`
/// footgun (issue #5454). Empty list is the only allow-all; entries are
/// literal origins; `*` is not a wildcard.
pub const ALLOWED_WS_ORIGINS_STAR_GUIDANCE: &str =
    "empty list = allow all origins; entries are literal origins; `*` is not a wildcard";

/// Why an `allowed_ws_origins` entry is refused at admission and warned about
/// on database/CP/DP loads (issues #5454, #7218).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyAllowedWsOrigin {
    /// CORS-style `"*"`, which is not a wildcard here.
    Star,
    /// Anything that is not a literal `scheme://host[:port]` origin.
    NotLiteralOrigin,
}
/// Maximum number of targets per upstream.
pub const MAX_TARGETS_PER_UPSTREAM: usize = 1000;
/// Maximum number of tags per upstream target.
pub const MAX_TAGS_PER_TARGET: usize = 50;
/// Maximum number of subset definitions per upstream.
pub const MAX_SUBSETS_PER_UPSTREAM: usize = 100;
/// Maximum number of backend TLS SAN allow-list entries per upstream.
pub const MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES: usize = 256;
/// Maximum length for one backend TLS SAN allow-list entry.
pub const MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH: usize = 2048;
/// Maximum length for a subset name.
pub const MAX_SUBSET_NAME_LENGTH: usize = 255;
/// Maximum length for a tag key or value.
pub const MAX_TAG_LENGTH: usize = 255;
/// Maximum length of an Istio-style `region/zone/subzone` locality string.
pub const MAX_LOCALITY_LENGTH: usize = 255;
/// Maximum size of plugin config JSON in bytes.
pub const MAX_PLUGIN_CONFIG_SIZE: usize = 1_048_576; // 1 MiB
/// Maximum size of an owned country-capable MaxMind database snapshot.
///
/// This accommodates current GeoIP2 Enterprise MMDB releases while bounding
/// admission-time allocation before any untrusted file contents are parsed.
pub const MAX_COUNTRY_MMDB_SIZE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
/// Maximum aggregate bytes admitted for country MMDB snapshots in one config
/// validation generation or plugin-cache build session, and for the global
/// peak of live plus in-flight candidate snapshot buffers.
///
/// Keeping this equal to the per-file ceiling permits one maximum-size
/// Enterprise database while preventing several individually valid files from
/// exhausting the heap before a candidate config is accepted or rejected.
pub const MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES: u64 = MAX_COUNTRY_MMDB_SIZE_BYTES;
/// Maximum OpenAPI validator config JSON size in bytes.
///
/// Generated validator configs embed resolved operation schemas, so they need
/// a larger budget than ordinary plugin configs. Keep this safely below
/// MongoDB's 16 MiB BSON document ceiling because database mode may store a
/// generated validator as one plugin row.
pub const MAX_OPENAPI_VALIDATOR_CONFIG_SIZE: usize = 14_680_064; // 14 MiB
/// Maximum OpenAPI validator config JSON nesting depth.
pub const MAX_OPENAPI_VALIDATOR_CONFIG_DEPTH: usize = 64;

/// Maximum JSON nesting depth of an ordinary plugin `config` object.
pub const MAX_PLUGIN_CONFIG_DEPTH: usize = 10;
/// Default OpenAPI validator media types for generated and direct configs.
pub const OPENAPI_VALIDATOR_DEFAULT_CONTENT_TYPES: &[&str] = &[
    "application/json",
    "application/xml",
    "text/xml",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",
    "application/octet-stream",
];
/// Maximum size of consumer credentials JSON in bytes.
pub const MAX_CREDENTIALS_SIZE: usize = 65_536; // 64 KiB
/// Maximum length for individual credential string values (API keys, secrets, identities).
pub const MAX_CREDENTIAL_VALUE_LENGTH: usize = 4096;
/// Minimum length for JWT secrets (admin API and consumer credentials).
pub const MIN_JWT_SECRET_LENGTH: usize = 32;
/// Minimum length for hmac_auth shared secrets.
pub const MIN_HMAC_SECRET_LENGTH: usize = 32;
/// Minimum non-whitespace length for keyauth API keys.
///
/// Lower than the HMAC/JWT secret floor on purpose: those secrets can be
/// brute-forced offline from one captured signature or token, while an API key
/// can only be guessed online against the gateway. Sixteen characters rules out
/// trivially guessable keys; generate keys from a CSPRNG for real entropy.
pub const MIN_KEYAUTH_KEY_LENGTH: usize = 16;
/// Placeholder substituted for secret credential values in ordinary Consumer
/// responses and audit diffs.
pub const CREDENTIAL_REDACTION_PLACEHOLDER: &str = "[REDACTED]";
/// Known credential types whose secret field the ordinary Consumer response
/// projection replaces with [`CREDENTIAL_REDACTION_PLACEHOLDER`], paired with
/// that field name.
pub const REDACTED_CREDENTIAL_SECRET_FIELDS: &[(&str, &str)] = &[
    ("keyauth", "key"),
    ("jwt", "secret"),
    ("hmac_auth", "secret"),
];

/// How a redacting projection renders a value it withholds or rewrites.
///
/// The credential-bearing projections (Consumer credentials, plugin `config`
/// blobs, and upstream service-discovery tokens) decide *which* values are
/// sensitive exactly once. At every point where a projection would replace or
/// rewrite a stored value, it computes its ordinary redacted form and hands
/// both the stored value and that redacted form to a renderer:
///
/// - [`PlaceholderRendering`] keeps the redacted form. Ordinary non-admin reads
///   and audit diffs use it.
/// - The read-only configuration export (`GET /config/export`) swaps in a keyed
///   fingerprint renderer, so a credential change is still detectable without
///   the value being disclosed.
///
/// Because the renderer never decides sensitivity, the two surfaces cannot
/// drift apart: a field the ordinary projection redacts is fingerprinted by the
/// export, and a field it leaves alone is left alone by both.
pub trait RedactionRendering {
    /// Render one withheld value. `pointer` is the RFC 6901 JSON pointer of the
    /// site within the resource's response body (for example
    /// `/credentials/keyauth/0/key` or `/config/headers/x-api-key`); `stored`
    /// is the value as persisted; `redacted` is what the ordinary projection
    /// would emit in its place.
    fn render(
        &self,
        pointer: &str,
        stored: &serde_json::Value,
        redacted: serde_json::Value,
    ) -> serde_json::Value;

    /// Whether a value this renderer withheld is fully opaque, so a later
    /// projection layer matching the same site has nothing left to hide and
    /// must not render it again. The placeholder renderer is not: a URL
    /// projection it emitted can still be narrowed to `[REDACTED]` by a
    /// later name rule.
    fn renders_opaque(&self) -> bool {
        false
    }
}

/// The ordinary rendering: emit the redacted form unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlaceholderRendering;

impl RedactionRendering for PlaceholderRendering {
    fn render(
        &self,
        _pointer: &str,
        _stored: &serde_json::Value,
        redacted: serde_json::Value,
    ) -> serde_json::Value {
        redacted
    }
}

/// Append one RFC 6901 reference token (`~` → `~0`, `/` → `~1`) to `pointer`.
pub fn push_json_pointer_segment(pointer: &mut String, segment: &str) {
    pointer.push('/');
    for ch in segment.chars() {
        match ch {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            other => pointer.push(other),
        }
    }
}
/// Maximum length of a credential type key.
pub const MAX_CREDENTIAL_TYPE_LENGTH: usize = 64;
/// Credential types whose entries must contain exactly one field, paired with
/// that field name. A row written before that contract was enforced can still
/// carry extra ignored fields, so any path that re-validates such an entry has
/// to reduce it to the canonical field first.
pub const SINGLE_FIELD_CREDENTIAL_TYPES: &[(&str, &str)] = &[
    ("jwt", "secret"),
    ("hmac_auth", "secret"),
    ("mtls_auth", "identity"),
];

/// The single canonical field of `cred_type`, when it has one.
fn single_credential_field(cred_type: &str) -> Option<&'static str> {
    SINGLE_FIELD_CREDENTIAL_TYPES
        .iter()
        .find(|(known, _)| *known == cred_type)
        .map(|(_, field)| *field)
}

/// Reduces a credential entry to its single canonical `field`.
///
/// Entries without a string at `field` are returned untouched so genuinely
/// unrepresentable data surfaces at validation instead of being silently
/// rewritten.
fn canonical_single_field_entry(entry: &serde_json::Value, field: &str) -> serde_json::Value {
    match entry.get(field).and_then(serde_json::Value::as_str) {
        Some(value) => serde_json::json!({ (field): value }),
        None => entry.clone(),
    }
}

fn is_path_safe_credential_type_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Validates a credential type key.
///
/// Credential type keys are addressable URI path segments: every stored type
/// must stay removable through
/// `DELETE /consumers/{consumer_id}/credentials/{cred_type}`, and the admin
/// router matches that route by splitting the raw request path on `/` without
/// percent-decoding. A key containing `/`, `%`, a control byte, or any other
/// reserved or non-literal URI character would therefore become unreachable
/// once stored. Restricting keys to one path-safe token at this single write
/// and restore boundary — which create, update, batch, and restore all pass
/// through — keeps that guarantee without per-route filtering. Every built-in
/// credential type already satisfies the rule.
fn validate_credential_type_name(cred_type: &str) -> Result<(), String> {
    if cred_type.is_empty() {
        return Err("credential type must not be empty".to_string());
    }
    let length = cred_type.chars().count();
    if length > MAX_CREDENTIAL_TYPE_LENGTH {
        return Err(format!(
            "credential type must not exceed {} characters (got {})",
            MAX_CREDENTIAL_TYPE_LENGTH, length
        ));
    }
    if !cred_type.chars().all(is_path_safe_credential_type_char) {
        return Err(format!(
            "credential type {:?} must be ASCII letters, digits, underscores, or hyphens",
            cred_type
        ));
    }
    Ok(())
}

// Current ISO 3166-1 alpha-2 assignments plus XK, the user-assigned Kosovo
// code emitted by MaxMind country-capable products. Keeping this list in the
// config layer lets policy admission and MMDB record validation share exactly
// one supported-code contract.
pub(crate) const SUPPORTED_GEO_COUNTRY_CODES: &[u8] = concat!(
    "ADAEAFAGAIALAMAOAQARASATAUAWAXAZ",
    "BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ",
    "CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ",
    "DEDJDKDMDODZ",
    "ECEEEGEHERESET",
    "FIFJFKFMFOFR",
    "GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY",
    "HKHMHNHRHTHU",
    "IDIEILIMINIOIQIRISIT",
    "JEJMJOJP",
    "KEKGKHKIKMKNKPKRKWKYKZ",
    "LALBLCLILKLRLSLTLULVLY",
    "MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ",
    "NANCNENFNGNINLNONPNRNUNZ",
    "OM",
    "PAPEPFPGPHPKPLPMPNPRPSPTPWPY",
    "QA",
    "RERORSRURW",
    "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ",
    "TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ",
    "UAUGUMUSUYUZ",
    "VAVCVEVGVIVNVU",
    "WFWS",
    "XK",
    "YEYT",
    "ZAZMZW",
)
.as_bytes();

/// Effective strength of an hmac_auth secret, a Consumer `jwt` secret, or a
/// keyauth key: whitespace does not count toward the type's minimum. Shared
/// by admission-time field validation, the full-load quarantines, and the
/// `jwt_auth` verifier so the policies cannot drift.
pub(crate) fn hmac_secret_strength(secret: &str) -> usize {
    secret.chars().filter(|ch| !ch.is_whitespace()).count()
}

/// Whether a Consumer `jwt` secret carries at least [`MIN_JWT_SECRET_LENGTH`]
/// non-whitespace characters. The single predicate behind JWT credential
/// admission, the full-load/swap quarantine, and the `jwt_auth` verifier's
/// refusal to sign-check against a weaker stored key.
pub(crate) fn jwt_secret_meets_minimum_strength(secret: &str) -> bool {
    hmac_secret_strength(secret) >= MIN_JWT_SECRET_LENGTH
}

/// Every `secret` string a stored Consumer `jwt` credential value carries,
/// whatever its shape: each array element's `secret` (malformed or weak
/// entries included) or a legacy single object's `secret`. Ownership checks
/// use this rather than the verifier-eligible entries, because a holder knows
/// a secret whether or not its own entry is usable.
pub(crate) fn jwt_credential_secret_values(value: &serde_json::Value) -> Vec<&str> {
    match value {
        serde_json::Value::Array(entries) => entries
            .iter()
            .filter_map(|entry| entry.get("secret").and_then(serde_json::Value::as_str))
            .collect(),
        serde_json::Value::Object(object) => object
            .get("secret")
            .and_then(serde_json::Value::as_str)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a stored Consumer `jwt` credential value is a non-empty array of
/// objects whose every `secret` is a string meeting the strength floor.
fn jwt_credential_value_is_admissible(value: &serde_json::Value) -> bool {
    match value.as_array() {
        Some(entries) if !entries.is_empty() => entries.iter().all(|entry| {
            entry
                .as_object()
                .and_then(|obj| obj.get("secret"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(jwt_secret_meets_minimum_strength)
        }),
        _ => false,
    }
}

/// Why [`GatewayConfig::quarantine_invalid_jwt_credentials_against`]
/// strips a Consumer's `jwt` credential.
enum JwtQuarantineReason {
    /// Another Consumer in the namespace holds one of its secrets.
    Shared(String),
    /// One of its secrets belonged to a credential quarantined for sharing.
    PreviouslyShared,
    /// Malformed, or a secret below the strength floor.
    Weak,
}

/// Upper bound on the shared-secret digests [`JwtSharedSecretHistory`] keeps
/// per namespace. Past it the oldest digest is evicted (and the caller warns),
/// so a config source that keeps presenting new shared secrets cannot grow the
/// process without bound.
pub const JWT_SHARED_SECRET_HISTORY_MAX_PER_NAMESPACE: usize = 4096;

/// Namespace-bound SHA-256 digest identifying a Consumer `jwt` secret without
/// retaining it.
fn jwt_shared_secret_digest(namespace: &str, secret: &str) -> [u8; 32] {
    let mut hasher = crate::fips::approved::Sha256::new();
    hasher.update(b"ferrum-edge/jwt-shared-secret/v1\0");
    hasher.update((namespace.len() as u64).to_be_bytes());
    hasher.update(namespace.as_bytes());
    hasher.update(secret.as_bytes());
    hasher.finalize()
}

/// Consumer `jwt` secrets removed from credentials quarantined for sharing,
/// including their other rotation keys, as namespace-bound digests (never the
/// secret).
///
/// The quarantine only *reports* these; the owner of a
/// [`JwtSharedSecretHistory`] merges them once the candidate they came from
/// is accepted, so a rejected candidate never records anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JwtSharedSecretRecords {
    entries: Vec<(String, [u8; 32])>,
}

impl JwtSharedSecretRecords {
    fn push(&mut self, namespace: &str, secret: &str) {
        let digest = jwt_shared_secret_digest(namespace, secret);
        if !self
            .entries
            .iter()
            .any(|(ns, existing)| ns == namespace && *existing == digest)
        {
            self.entries.push((namespace.to_string(), digest));
        }
    }

    /// Append `other`'s records, skipping duplicates.
    pub fn extend(&mut self, other: JwtSharedSecretRecords) {
        for (namespace, digest) in other.entries {
            if !self
                .entries
                .iter()
                .any(|(ns, existing)| *ns == namespace && *existing == digest)
            {
                self.entries.push((namespace, digest));
            }
        }
    }

    /// Number of distinct recorded quarantined secrets.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Result of [`GatewayConfig::quarantine_invalid_jwt_credentials_against`].
#[derive(Debug, Default)]
pub struct JwtQuarantineOutcome {
    /// One human-readable message per quarantined credential (never the
    /// secret); callers log these at `error!` severity.
    pub messages: Vec<String>,
    /// Secrets removed from credentials quarantined for sharing, for the caller
    /// to merge into its history once the snapshot is accepted.
    pub shared: JwtSharedSecretRecords,
}

#[derive(Debug, Clone, Default)]
struct NamespaceJwtSharedSecrets {
    digests: HashSet<[u8; 32]>,
    /// Insertion order, oldest first, for bounded eviction.
    order: std::collections::VecDeque<[u8; 32]>,
}

/// Process-local record of Consumer `jwt` secrets removed from credentials
/// quarantined for sharing within a namespace, including other rotation keys.
///
/// A removed key is still known to its former holder, so it must not be
/// reactivated by a later incremental swap that no longer shows that holder
/// (the live snapshot it patches is already quarantined). Entries are
/// SHA-256 digests bound to the namespace; the secret itself is never kept.
/// Each namespace keeps at most
/// [`JWT_SHARED_SECRET_HISTORY_MAX_PER_NAMESPACE`] digests, evicting the
/// oldest. The record is process-local: a restart starts empty and judges
/// only the fresh authoritative snapshot, which is why a shared secret must be
/// replaced on every Consumer that held it.
#[derive(Debug, Clone, Default)]
pub struct JwtSharedSecretHistory {
    namespaces: HashMap<String, NamespaceJwtSharedSecrets>,
}

impl JwtSharedSecretHistory {
    pub(crate) fn contains(&self, namespace: &str, secret: &str) -> bool {
        self.namespaces.get(namespace).is_some_and(|recorded| {
            recorded
                .digests
                .contains(&jwt_shared_secret_digest(namespace, secret))
        })
    }

    /// Merge `records` with the default per-namespace bound. Returns how many
    /// older digests were evicted to stay within it.
    pub fn merge(&mut self, records: &JwtSharedSecretRecords) -> usize {
        self.merge_with_limit(records, JWT_SHARED_SECRET_HISTORY_MAX_PER_NAMESPACE)
    }

    /// [`Self::merge`] with an explicit per-namespace bound (at least 1).
    pub fn merge_with_limit(&mut self, records: &JwtSharedSecretRecords, limit: usize) -> usize {
        let limit = limit.max(1);
        let mut evicted = 0;
        for (namespace, digest) in &records.entries {
            let recorded = self.namespaces.entry(namespace.clone()).or_default();
            if recorded.digests.insert(*digest) {
                recorded.order.push_back(*digest);
                while recorded.order.len() > limit {
                    if let Some(oldest) = recorded.order.pop_front() {
                        recorded.digests.remove(&oldest);
                        evicted += 1;
                    }
                }
            }
        }
        evicted
    }

    /// Number of recorded quarantined secrets across namespaces.
    pub fn len(&self) -> usize {
        self.namespaces
            .values()
            .map(|recorded| recorded.digests.len())
            .sum()
    }

    /// Whether no shared secret has been recorded.
    pub fn is_empty(&self) -> bool {
        self.namespaces
            .values()
            .all(|recorded| recorded.digests.is_empty())
    }
}
/// Minimum byte length for the server-side Basic-auth HMAC secret.
pub const MIN_BASIC_AUTH_HMAC_SECRET_LENGTH: usize = 32;
/// Default maximum number of credential entries per type (for zero-downtime rotation).
/// Overridable at runtime via `FERRUM_MAX_CREDENTIALS_PER_TYPE` env var / conf file.
pub const DEFAULT_MAX_CREDENTIALS_PER_TYPE: usize = 2;

/// Environment variable / conf-file key for the credential rotation ceiling.
pub const MAX_CREDENTIALS_PER_TYPE_ENV: &str = "FERRUM_MAX_CREDENTIALS_PER_TYPE";

/// Resolve the runtime max credentials per type from env var / conf file.
///
/// Parses through the same typed parser `EnvConfig` uses (surrounding
/// whitespace trimmed), so a value startup accepted is the value enforced
/// here. An unset value resolves to [`DEFAULT_MAX_CREDENTIALS_PER_TYPE`]; a
/// configured but unparsable or zero value is refused with an error naming the
/// variable instead of silently falling back to the default (issue #6754,
/// follow-up to #6742 / #6651 item 3).
pub fn max_credentials_per_type() -> Result<usize, String> {
    // Resolve through the cached conf snapshot directly: `ConfFile::load()`
    // would clone the whole defaults map, and this runs per consumer during
    // batch validation and per plugin construction. The checked resolver also
    // propagates a sticky conf-load failure instead of silently becoming the
    // default here while `EnvConfig::from_env` refuses the same file.
    let raw = crate::config::conf_file::resolve_ferrum_var_checked(MAX_CREDENTIALS_PER_TYPE_ENV)?;
    max_credentials_per_type_from_resolved(raw.as_deref())
}

/// Build the runtime ceiling from an already-resolved value (`None` = unset),
/// through the same `EnvValue` parser `EnvConfig` uses.
pub fn max_credentials_per_type_from_resolved(raw: Option<&str>) -> Result<usize, String> {
    use crate::config::env_config::EnvValue;

    let limit = match raw {
        Some(raw) => <usize as EnvValue>::parse_env(raw, MAX_CREDENTIALS_PER_TYPE_ENV)?,
        None => DEFAULT_MAX_CREDENTIALS_PER_TYPE,
    };
    if limit == 0 {
        return Err(format!(
            "{MAX_CREDENTIALS_PER_TYPE_ENV} must be at least 1; 0 would reject every consumer \
             credential"
        ));
    }
    Ok(limit)
}

/// Validate the shared Basic-auth HMAC secret without exposing its value.
pub fn validate_basic_auth_hmac_secret(secret: &str) -> Result<(), String> {
    if secret.len() < MIN_BASIC_AUTH_HMAC_SECRET_LENGTH {
        return Err(format!(
            "FERRUM_BASIC_AUTH_HMAC_SECRET must be at least {} bytes",
            MIN_BASIC_AUTH_HMAC_SECRET_LENGTH
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum BasicAuthCredentialPreparationError {
    InvalidCredential(String),
    ServerConfiguration(String),
}

impl std::fmt::Display for BasicAuthCredentialPreparationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredential(message) | Self::ServerConfiguration(message) => {
                formatter.write_str(message)
            }
        }
    }
}

fn basic_auth_credential_error(
    credential: &serde_json::Map<String, serde_json::Value>,
) -> Option<&'static str> {
    if credential.len() != 1 {
        return Some("must contain exactly one of `password` or `password_hash`");
    }

    if let Some(password) = credential.get("password") {
        return match password.as_str() {
            Some("") => Some("password must not be empty"),
            Some(password) if password.chars().count() > MAX_CREDENTIAL_VALUE_LENGTH => {
                Some("password must not exceed 4096 characters")
            }
            Some(password) if contains_control_chars(password) => {
                Some("password must not contain control characters")
            }
            Some(_) => None,
            None => Some("password must be a string"),
        };
    }

    if let Some(password_hash) = credential.get("password_hash") {
        let valid = password_hash.as_str().is_some_and(|password_hash| {
            password_hash
                .strip_prefix("hmac_sha256:")
                .is_some_and(|hex_hash| {
                    hex_hash.len() == 64
                        && hex_hash
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
        });
        return (!valid).then_some(
            "password_hash must be a string in 'hmac_sha256:<64 lowercase hex>' format",
        );
    }

    Some("must contain exactly one of `password` or `password_hash`")
}
/// Maximum number of ACL groups per consumer.
pub const MAX_ACL_GROUPS_PER_CONSUMER: usize = 500;
/// Maximum length for an ACL group name.
pub const MAX_ACL_GROUP_LENGTH: usize = 255;
/// Maximum length for hash_on field in upstream.
pub const MAX_HASH_ON_LENGTH: usize = 255;
/// Maximum number of status codes in circuit breaker / retry / health check lists.
/// Allows any bounded subset of the valid HTTP status-code range (100-599),
/// including translated Istio retry expressions such as `5xx` plus explicit
/// non-5xx codes.
pub const MAX_STATUS_CODES: usize = 500;
/// Maximum number of retryable methods.
pub const MAX_RETRYABLE_METHODS: usize = 9;
/// Maximum length for file path fields (TLS cert/key paths).
pub const MAX_FILE_PATH_LENGTH: usize = 4096;
/// Maximum size for inline PEM TLS material in config fields.
pub const MAX_TLS_INLINE_PEM_LENGTH: usize = 1_048_576; // 1 MiB
/// Maximum length for service discovery optional string fields.
pub const MAX_SD_STRING_LENGTH: usize = 255;

// ---- Numeric range limits ----

/// Maximum timeout value in milliseconds (24 hours).
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;
/// Maximum timeout value in seconds (24 hours).
pub const MAX_TIMEOUT_SECONDS: u64 = 86_400;
/// Maximum for threshold fields (circuit breaker, health checks).
pub const MAX_THRESHOLD: u32 = 10_000;
/// Maximum entries in the passive health recent-failures ring per target.
/// Prevents unbounded memory growth during cascading failure scenarios.
/// Also acts as the upper bound for `PassiveHealthCheck::unhealthy_threshold`
/// validation — a threshold above this cap could never trip reliably because
/// the ring is hard-capped at this size.
pub const MAX_RECENT_FAILURES_PER_TARGET: usize = 1000;
/// Maximum retry count.
pub const MAX_RETRIES: u32 = 100;
/// Maximum backoff delay in milliseconds (5 minutes).
pub const MAX_BACKOFF_MS: u64 = 300_000;
/// Maximum target weight.
pub const MAX_TARGET_WEIGHT: u32 = 65_535;
/// Maximum service discovery poll interval in seconds (1 hour).
pub const MAX_SD_POLL_INTERVAL: u64 = 3600;
/// Minimum non-zero service-discovery staleness window. `0` is the explicit
/// unbounded sentinel and is separately gated by the process unsafe opt-in.
pub const MIN_SD_MAX_STALE_SECONDS: u64 = 5;
/// Hard maximum service-discovery staleness window (24 hours).
pub const MAX_SD_MAX_STALE_SECONDS: u64 = 86_400;
/// Maximum health check interval in seconds (1 hour).
pub const MAX_HEALTH_CHECK_INTERVAL: u64 = 3600;
/// Maximum UDP idle timeout in seconds (1 hour).
pub const MAX_UDP_IDLE_TIMEOUT: u64 = 3600;
/// Maximum TCP idle timeout in seconds (24 hours).
pub const MAX_TCP_IDLE_TIMEOUT: u64 = 86_400;
/// Maximum WebSocket idle timeout in seconds (24 hours). WebSocket sessions are
/// long-lived streams, so the ceiling matches TCP rather than the 1-hour pool cap.
pub const MAX_WEBSOCKET_IDLE_TIMEOUT: u64 = 86_400;
/// Maximum pool idle timeout in seconds (1 hour).
pub const MAX_POOL_IDLE_TIMEOUT: u64 = 3600;
/// Maximum DNS cache TTL in seconds (24 hours).
pub const MAX_DNS_CACHE_TTL: u64 = 86_400;
/// Minimum HTTP/2 initial window size (RFC 9113 §6.9.2: 64 KiB default).
pub const MIN_HTTP2_WINDOW_SIZE: u32 = 65_535;
/// Maximum HTTP/2 initial window size (128 MiB practical operational limit).
pub const MAX_HTTP2_WINDOW_SIZE: u32 = 128 * 1024 * 1024;
/// Minimum HTTP/2 max frame size (RFC 9113 §6.5.2: 16 KiB).
pub const MIN_HTTP2_MAX_FRAME_SIZE: u32 = 16_384;
/// Maximum HTTP/2 max frame size (1 MiB practical operational limit).
pub const MAX_HTTP2_MAX_FRAME_SIZE: u32 = 1_048_576;
/// Maximum value for proxy pool integer fields stored in SQL INTEGER columns.
pub const MAX_POOL_SQL_INTEGER_VALUE: u64 = i32::MAX as u64;
/// Maximum HTTP/3 connections per backend (reasonable operational limit).
pub const MAX_HTTP3_CONNECTIONS_PER_BACKEND: usize = 256;
/// Inclusive ceiling for a finite UDP response-amplification factor. Values
/// above this, and any non-finite value, are rejected at admission. Protocols
/// that need a larger ratio must use an explicit unlimited override on the
/// Gateway API policy surface; hand-authored proxies omit the field.
pub const MAX_UDP_AMPLIFICATION_FACTOR: f32 =
    crate::udp_amplification::MAX_UDP_AMPLIFICATION_FACTOR;

/// Valid HTTP methods for allowed_methods and retryable_methods validation.
pub const VALID_HTTP_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
];

/// Trim surrounding whitespace and ASCII-uppercase an HTTP method token.
/// File/runtime `normalize_fields` and Admin `normalize` share this so a
/// validated `" GET "` is stored as `GET`.
pub(crate) fn normalize_http_method_token(method: &str) -> String {
    method.trim().to_ascii_uppercase()
}

/// Regex pattern for valid resource IDs.
/// Must start with alphanumeric, followed by alphanumeric, dots, underscores, or hyphens.
static ID_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$").expect("invalid ID regex"));

/// Regex for valid exact hostnames: lowercase letters, digits, dots, hyphens.
static HOST_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$").expect("invalid host regex"));

/// Regex for wildcard host patterns: *.domain.tld
static WILDCARD_HOST_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\*\.[a-z0-9]([a-z0-9.-]*[a-z0-9])?$").expect("invalid wildcard host regex")
});

/// Validate a resource ID format.
///
/// Valid IDs must:
/// - Be non-empty and at most 254 characters
/// - Start with an alphanumeric character
/// - Contain only alphanumeric characters, dots, underscores, or hyphens
///
/// Returns `Ok(())` if valid, or `Err(message)` describing the violation.
pub fn validate_resource_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("ID must not be empty".to_string());
    }
    if id.len() > MAX_ID_LENGTH {
        return Err(format!(
            "ID must be at most {} characters, got {}",
            MAX_ID_LENGTH,
            id.len()
        ));
    }
    if !ID_REGEX.is_match(id) {
        return Err(format!(
            "ID {:?} is invalid: must start with an alphanumeric character and contain only \
             alphanumeric characters, dots, underscores, or hyphens",
            id
        ));
    }
    Ok(())
}

/// Hex characters of the identity digest in a [`digest_bound_resource_id`].
/// 64 bits is far past birthday relevance for the objects of one cluster.
const RESOURCE_ID_DIGEST_HEX_LEN: usize = 16;

/// A generated id that stays unique and within [`MAX_ID_LENGTH`] whatever the
/// length of the names in it: `readable`, trimmed to fit, then `__` and a
/// digest of `identity`.
///
/// Uniqueness rests on the digest, not on the readable half, so `identity`
/// must frame every component by its length and must not be sanitized.
/// `reserved_len` keeps room for the prefixes of ids derived from this one.
pub(crate) fn digest_bound_resource_id(
    mut readable: String,
    identity: &str,
    reserved_len: usize,
) -> String {
    let digest = hex::encode(crate::fips::approved::Sha256::digest(identity.as_bytes()));
    let tail = format!("__{}", &digest[..RESOURCE_ID_DIGEST_HEX_LEN]);
    let mut end = MAX_ID_LENGTH
        .saturating_sub(tail.len())
        .saturating_sub(reserved_len)
        .min(readable.len());
    while !readable.is_char_boundary(end) {
        end -= 1;
    }
    readable.truncate(end);
    readable.push_str(&tail);
    readable
}

/// Load balancing algorithm for distributing requests across upstream targets.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancerAlgorithm {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
    LeastLatency,
    ConsistentHashing,
    Random,
    /// Istio `loadBalancer.simple=PASSTHROUGH`: dial the original destination
    /// the client addressed, bypassing load balancing. Only meaningful when a
    /// captured original-destination is available (mesh capture paths) AND it
    /// matches a target in the upstream's pool; the request path
    /// (`select_upstream_target`) intercepts this algorithm to do the orig-dst
    /// match. When orig-dst is absent or unmatched, selection falls back to
    /// round-robin, so the balancer's internal selectors treat `Passthrough`
    /// exactly like `RoundRobin` (no hash ring / WRR / latency state is built
    /// for it at construction).
    Passthrough,
}

/// Per-subset traffic policy overrides (Istio DestinationRule subset.trafficPolicy).
///
/// When a subset is selected for routing, these overrides replace the upstream's
/// default settings for the matching subset targets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SubsetTrafficPolicy {
    /// Override the upstream's load balancer algorithm for this subset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balancer_algorithm: Option<LoadBalancerAlgorithm>,
    /// Hash-key source for subset-scoped consistent hashing. Uses the same
    /// format as [`Upstream::hash_on`]: `"ip"`, `"header:<name>"`, or
    /// `"cookie:<name>"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_on: Option<String>,
    /// Override the upstream's backend TLS posture for targets selected via
    /// this subset (Istio `subsets[].trafficPolicy.tls`). The cold-path
    /// `apply_destination_rules` overlays this on the upstream-level TLS and
    /// stores the resulting `BackendTlsConfig` in
    /// [`Upstream::resolved_subset_tls`], where it is projected onto
    /// `Proxy.resolved_tls` for proxies whose `upstream_subset` selects this
    /// subset. Nested as `MeshTrafficPolicyTls` (mode / SNI / CA / mTLS
    /// material / SAN allow-list / `insecureSkipVerify`) to keep this struct
    /// small and to share the SVID/SAN/SNI projection logic with the
    /// upstream-level apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tls: Option<crate::modes::mesh::config::MeshTrafficPolicyTls>,
    /// Override the upstream's backend connect timeout (ms) for this subset
    /// (Istio `subsets[].trafficPolicy.connectionPool.tcp.connectTimeout`).
    /// `apply_destination_rules` projects this onto `backend_connect_timeout_ms`
    /// of every proxy whose `upstream_subset` selects this subset, taking
    /// precedence over the DestinationRule's top-level `connectTimeout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Plain-HTTP backend upgrade policy inherited by subset-bound proxies.
    /// An explicit `portLevelSettings.connectionPool.http.h2UpgradePolicy`
    /// remains the more-specific tier and wins for that destination port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_upgrade_policy: Option<H2UpgradePolicy>,
    /// Per-request retry-count cap for this subset. This never creates a retry
    /// policy; it only caps an existing [`RetryConfig`] after target selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// Maximum concurrent in-flight HTTP/1.1 requests admitted for this subset
    /// and destination. The limiter key includes the selected subset name so
    /// sibling subsets cannot consume one another's allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http1_max_pending_requests: Option<u32>,
    /// Subset-scoped HTTP idle timeout (ms), mapped from DestinationRule
    /// `subsets[].trafficPolicy.connectionPool.http.idleTimeout`. Overlaid onto
    /// the selected proxy's inherited dispatch fallback and projected onto
    /// `Proxy.pool_idle_timeout_seconds` like the top-level/per-port form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_idle_timeout_ms: Option<u64>,
    /// Subset-scoped destination-wide active-request cap, mapped from
    /// DestinationRule
    /// `subsets[].trafficPolicy.connectionPool.http.http2MaxRequests`. Overlaid
    /// onto the selected proxy's inherited dispatch fallback like the
    /// top-level/per-port form and enforced for HTTP/1.1 AND HTTP/2 by
    /// [`crate::backend_active_request_limit::BackendActiveRequestLimiter`]; the
    /// lane key carries the selected subset name so sibling subsets cannot
    /// consume one another's budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_requests: Option<u32>,
    /// Subset-scoped per-connection HTTP/2 stream cap, mapped from
    /// DestinationRule
    /// `subsets[].trafficPolicy.connectionPool.http.maxConcurrentStreams`.
    /// Overlaid onto the selected proxy's inherited dispatch fallback and
    /// projected onto `Proxy.pool_http2_max_concurrent_streams` like the
    /// top-level/per-port form. This is the TRANSPORT knob (one H2 connection's
    /// SETTINGS), not the destination request budget — see `http2_max_requests`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_max_concurrent_streams: Option<u32>,
    /// Per-subset passive health (Istio `subsets[].trafficPolicy.outlierDetection`),
    /// already resolved from the Istio outlier shape. The ejection *thresholds*
    /// (consecutive errors, interval, base-ejection time, min-health) are
    /// consulted per-subset by `passive_health_for_target` for proxies bound to
    /// this subset, overriding the upstream-level passive health. The
    /// `maxEjectionPercent` *cap* is also resolved per-subset, by
    /// `LoadBalancerCache::max_ejection_percent_resolved_from` with the SAME
    /// per-port > per-subset > upstream tier precedence as the thresholds, so
    /// the cap and the thresholds come from the same tier. The cap is also
    /// scoped to the subset's candidate pool (the denominator is the subset
    /// target count, not the whole upstream). The per-port cap tier applies
    /// only when a single dispatch port is resolvable pre-selection (non-subset
    /// dispatch, single-port upstreams, or port-pinned retries); for a
    /// subset-routed dispatch on a multi-port upstream the subset cap governs
    /// (see `max_ejection_percent_resolved_from`'s pre-selection-asymmetry note).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub passive_health_check: Option<PassiveHealthCheck>,
}

/// Whether plain-HTTP backend dispatch may upgrade to HTTP/2.
///
/// Mapped from Istio DestinationRule
/// `connectionPool.http.h2UpgradePolicy`. Only the plain-HTTPS h1-vs-h2
/// dispatch fork in `proxy_to_backend` consults this — it does NOT touch
/// gRPC (always H2), HBONE, or mesh-mTLS transport selection. Projected
/// onto `Proxy.h2_upgrade_policy` per target port.
///
/// All three Istio values are represented. `Default` and `None` (field
/// absent) are treated identically by dispatch — probe-driven — but they are
/// kept distinct in the typed model so an EXPLICIT port-level `DEFAULT` can
/// CLEAR an inherited top-level `UPGRADE`/`DO_NOT_UPGRADE` for that port
/// (operator explicitly chose probe-driven), whereas an OMITTED port-level
/// value leaves the inherited slot untouched. See
/// `apply_connection_pool_http_to_port_override` in `src/modes/mesh/mod.rs`.
///
/// **Serde names** match the operator-facing Istio surface, not Rust variant
/// spelling: `SCREAMING_SNAKE_CASE` (`DEFAULT` / `UPGRADE` / `DO_NOT_UPGRADE`)
/// like the sibling mesh enum `MeshSimpleLb`. This enum is serde-deserialized on
/// the native/file mesh config path (`MeshConnectionPoolHttp.h2_upgrade_policy`
/// for `FERRUM_MESH_CONFIG_PROTOCOL=file`) and round-tripped through the xDS
/// `MeshSliceCarrier`, so a slice authored with the Istio value must
/// deserialize. The lowercase/snake aliases (`do_not_upgrade`, etc.) are also
/// accepted for ergonomics. The K8s/Istio translator parses the CRD string
/// manually in `translate_h2_upgrade_policy` (not via serde), so this naming is
/// independent of that path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum H2UpgradePolicy {
    /// Istio `DEFAULT`: probe-driven. Behaves identically to "field absent"
    /// at the dispatch fork, but as an EXPLICIT port-level value it clears an
    /// inherited top-level `Upgrade`/`DoNotUpgrade` (back to probe-driven for
    /// that port). Carried (not collapsed to `None` at parse) so absent and
    /// explicit-`DEFAULT` are distinguishable in port-level merge semantics.
    #[serde(alias = "default")]
    Default,
    /// Istio `UPGRADE`: prefer HTTP/2 to the backend. Used as a hint when
    /// the capability registry has not yet classified the target
    /// (`Unknown` → try direct-H2 instead of defaulting to reqwest/H1).
    /// Stays fail-safe: a target proven `Unsupported` (e.g. ALPN
    /// negotiated H1) is NOT forced onto H2.
    #[serde(alias = "upgrade")]
    Upgrade,
    /// Istio `DO_NOT_UPGRADE`: force the HTTP/1.1 path (reqwest). Skips the
    /// direct-H2 pool even when the capability registry marks the target
    /// `h2_tls` Supported, and restricts the reqwest client's ALPN to
    /// `http/1.1` so the backend cannot ALPN-negotiate h2 either. A backend-TLS
    /// SNI override remains representable on this path: the reqwest URL uses
    /// the SNI authority while its resolver pins the socket to the selected
    /// backend target.
    #[serde(alias = "do_not_upgrade")]
    DoNotUpgrade,
}

/// Per-destination-port traffic policy overrides on an upstream.
///
/// Populated from an Istio DestinationRule's `trafficPolicy.portLevelSettings[]`
/// (see [`crate::modes::mesh::config::MeshDestinationRule::port_level_settings`]).
/// The gateway projects these into [`ResolvedPortOverride`] on each referencing
/// `Proxy` during config resolution so request dispatch can consult a
/// precomputed map instead of re-deriving DestinationRule policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPortOverride {
    /// Per-port backend connect timeout override (milliseconds). Consulted on
    /// the dispatch hot path when the resolved destination port matches a key
    /// in `Upstream.port_overrides`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Per-port load-balancing algorithm override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<LoadBalancerAlgorithm>,
    /// Per-port consistent-hash key override. Uses the same `"ip"`,
    /// `"header:<name>"`, and `"cookie:<name>"` syntax as `Upstream.hash_on`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_on: Option<String>,
    /// Per-port passive health override mapped from DestinationRule
    /// `outlierDetection`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub passive_health_check: Option<PassiveHealthCheck>,
    /// Raw per-port `outlierDetection` field overlay retained for cold-path
    /// projection onto a selected subset's inherited passive-health policy.
    /// The fully resolved `passive_health_check` above remains the serialized
    /// top-level-plus-port view; this field is mesh-derived state only.
    #[serde(skip)]
    pub outlier_detection_overlay: Option<crate::modes::mesh::config::MeshOutlierDetection>,
    /// Per-port locality LB override mapped from DestinationRule
    /// `portLevelSettings[].loadBalancer.localityLbSetting`. When present,
    /// HTTP-family / gRPC / WebSocket / HBONE dispatch consults this before
    /// the upstream-level `Upstream.locality_lb_setting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub locality_lb_setting: Option<UpstreamLocalityLbSetting>,
    /// Per-port cap on concurrent open backend connections, mapped from
    /// DestinationRule `connectionPool.tcp.maxConnections`. Enforced by
    /// stream-family (TCP / TCP+TLS) backend dispatch and by the HTTP-family
    /// **WebSocket** dispatch path (H1/H2 and H3), each of which opens one
    /// dedicated backend connection per session/relay whose lifetime an RAII
    /// guard can bound — matching Envoy `maxConnections` semantics. The cap is
    /// keyed per resolved `(host, port)` endpoint, not per logical cluster, so
    /// an upstream with N endpoint hosts on one port has an effective ceiling
    /// of N×cap (equivalent to Envoy's per-cluster total for a single-host
    /// destination).
    ///
    /// The pooled, multiplexed HTTP-family transports (direct H2, gRPC,
    /// HTTP/3, HBONE, mesh-mTLS) enforce it too: each acquires a shared RAII
    /// slot at the moment a new physical connection is constructed and hands it
    /// to that connection's driver, so the count tracks open sockets — never
    /// request concurrency — and unlimited multiplexed streams still ride one
    /// admitted connection.
    ///
    /// The reqwest transports (HTTP/1.1 **and** ALPN-negotiated HTTP/2) are
    /// admitted the same way, inside reqwest's own connector — the one place a
    /// NEW physical socket is dialed — through the vendored
    /// `ClientBuilder::connection_admission` hook
    /// (`docs/upstream-reqwest-patches/003-connection-admission-hook/`). A
    /// checkout that reuses an idle pooled socket, and an HTTP/2 stream
    /// multiplexed onto an open connection, never reach the connector and so
    /// take no slot. The admitted token is owned by the connection object, so
    /// the slot is released exactly when that socket closes — including while
    /// reqwest keeps it idle after the request that opened it has finished.
    /// This is a physical-connection bound on both reqwest protocols; it is NOT
    /// a request-lifetime slot (which would read zero while sockets stayed open)
    /// and NOT a stream counter. See `docs/mesh.md` and
    /// `src/backend_conn_limit.rs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    /// Per-port TCP keepalive overrides, mapped from DestinationRule
    /// `connectionPool.tcp.tcpKeepalive`. Currently applied only by
    /// stream-family backend dispatch on the newly connected backend socket
    /// (HTTP-family dispatch is a follow-on PR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tcp_keepalive: Option<TcpKeepaliveCfg>,
    /// Per-port bidirectional TCP idle bound, mapped from DestinationRule
    /// `connectionPool.tcp.idleTimeout` (whole seconds). `Some(0)` disables
    /// the idle watchdog for long-lived TCP (DB keepalives, SSH, IMAP).
    /// Stream-family / mesh L4 relays consult this before the proxy field
    /// and `FERRUM_TCP_IDLE_TIMEOUT_SECONDS`. Distinct from
    /// `http_idle_timeout_ms` (HTTP pool idle; 0 is rejected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_seconds: Option<u64>,
    /// Per-port HTTP idle-timeout mapped from DestinationRule
    /// `connectionPool.http.idleTimeout` (milliseconds). Projected onto the
    /// per-target effective proxy's `pool_idle_timeout_seconds` (whole
    /// seconds, with sub-second values rejected at translate time).
    ///
    /// On the reqwest pool this value is part of the client-behavior (`rcfg`)
    /// pool-key segment, so divergent per-port idle timeouts isolate distinct
    /// shared clients rather than first-creator-wins leaking. Direct-H2 / gRPC
    /// pool keys carry the selected subset and the effective H2 stream cap;
    /// request-only connect timeouts remain per-request and do not fragment
    /// any pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_idle_timeout_ms: Option<u64>,
    /// Per-port destination-wide ACTIVE-REQUEST cap mapped from DestinationRule
    /// `connectionPool.http.http2MaxRequests` ("maximum number of active
    /// requests to a destination; applicable to both HTTP1.1 and HTTP2").
    /// Enforced by
    /// [`crate::backend_active_request_limit::BackendActiveRequestLimiter`] as a
    /// shared budget for the logical destination, so it cannot be multiplied by
    /// connection count or pool shards and cannot be raised by peer SETTINGS.
    /// The permit is acquired during backend admission — before any backend
    /// dial — and held until the response exchange terminates; an over-budget
    /// request is shed with a backend-neutral 503 (gRPC `UNAVAILABLE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_requests: Option<u32>,
    /// Per-port PER-CONNECTION HTTP/2 stream cap mapped from DestinationRule
    /// `connectionPool.http.maxConcurrentStreams`. Projected onto the per-target
    /// effective proxy's `pool_http2_max_concurrent_streams` and threaded
    /// into every hyper H2 backend builder (direct H2, gRPC, mesh mTLS, and the
    /// nested-HBONE gRPC dial) via `http2::Builder::max_concurrent_streams`
    /// (peer SETTINGS) and `initial_max_send_streams` (local outbound-stream
    /// initial cap). Those pools include the effective value in their keys
    /// (`none` when unset) so update/delete cannot reuse a connection built
    /// under a prior limit. Reqwest's H2 path
    /// does not expose the same builder knob today and therefore does not
    /// key on it. This is one connection's transport state and is deliberately
    /// NOT the destination request budget (`http2_max_requests`): a peer's
    /// SETTINGS frame can replace it, and every connection carries its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_max_concurrent_streams: Option<u32>,
    /// Per-port backend TLS posture, mapped from DestinationRule
    /// `portLevelSettings[].tls`. Resolved against the upstream-level TLS at
    /// apply time and projected onto the per-target effective proxy's
    /// `resolved_tls` by `resolve_effective_proxy_for_target`, taking
    /// precedence over the upstream-/subset-level TLS for dials to this port.
    /// `resolved_tls` identity fields (CA, cert/key, SNI, SAN, verify) are part
    /// of the backend pool key, so a distinct per-port TLS posture fragments
    /// its own pool rather than sharing a connection with another port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tls: Option<BackendTlsConfig>,
    /// Per-port HTTP/2 upgrade policy, mapped from DestinationRule
    /// `connectionPool.http.h2UpgradePolicy`. Projected onto the per-target
    /// effective proxy's `h2_upgrade_policy` and consulted at the
    /// plain-HTTPS H2-vs-H1 dispatch fork. `DEFAULT`/absent leaves probe-driven
    /// behavior unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_upgrade_policy: Option<H2UpgradePolicy>,
    /// Per-port retry-count cap, mapped from DestinationRule
    /// `connectionPool.http.maxRetries`. Interpreted as an upper bound on the
    /// per-request `Proxy.retry.max_retries` (NOT Envoy's cluster-wide
    /// outstanding-retry budget — see `docs/mesh.md`). The original route
    /// ceiling is retained on `Proxy.retry`; each attempt/candidate is
    /// authorized through `retry_attempt_allowed_for_target` as
    /// `max_retries = min(original_route_ceiling, target_cap)` when
    /// load-balancer rotation can change the policy port. Never increases
    /// retries and never synthesizes a retry policy when the proxy has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// Per-port cap on concurrent in-flight HTTP/1.1 requests, mapped from
    /// DestinationRule
    /// `connectionPool.http.http1MaxPendingRequests`. Enforced on the
    /// reqwest/HTTP-1.1 backend-dispatch path by
    /// [`crate::backend_pending_limit::BackendPendingLimiter`]: a request that
    /// cannot get an in-flight slot is shed with a 503 ("upstream overflow")
    /// before backend dispatch, rather than queued unboundedly. Projected onto
    /// the per-target effective proxy's `pool_http1_max_pending_requests`. The
    /// cap is keyed per logical destination
    /// `(namespace, upstream/Service identity, policy port, selected subset)` —
    /// not per selected endpoint host (issue #3778).
    ///
    /// HTTP/1.1-scoped: the multiplexed transports (direct H2, gRPC, HTTP/3,
    /// HBONE, mesh-mTLS) do NOT consult this field. Request concurrency for
    /// EVERY HTTP-family transport is separately bounded by the
    /// destination-wide `http2_max_requests` breaker. Always
    /// positive when set (zero rejected at translate time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http1_max_pending_requests: Option<u32>,
}

/// Per-target TCP keepalive override. Mirrors Istio's
/// `ConnectionPoolSettings.TCPSettings.TcpKeepalive` (time/interval/probes)
/// but stores integer seconds so the schema round-trips through serde without
/// pulling in Istio duration parsing on the apply side. Translation from
/// `google.protobuf.Duration` happens at the K8s translator boundary.
///
/// Fields are independently optional so operators can configure only the knobs
/// they care about (e.g. just `time_seconds` to extend the idle probe delay).
/// Sub-second durations are rejected at translate time — the underlying
/// `TCP_KEEPIDLE` / `TCP_KEEPINTVL` socket options are specified in seconds on
/// every supported platform.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpKeepaliveCfg {
    /// Idle time before the first keepalive probe (`TCP_KEEPIDLE` on Linux,
    /// `TCP_KEEPALIVE` on macOS/iOS). Always positive when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_seconds: Option<u32>,
    /// Interval between successive keepalive probes (`TCP_KEEPINTVL`).
    /// Always positive when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u32>,
    /// Maximum number of unacknowledged probes before declaring the
    /// connection dead (`TCP_KEEPCNT`). Always positive when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<u32>,
}

impl TcpKeepaliveCfg {
    /// `true` when no field is set — used by translators to avoid emitting an
    /// empty override on the upstream slot.
    pub fn is_empty(&self) -> bool {
        self.time_seconds.is_none() && self.interval_seconds.is_none() && self.probes.is_none()
    }
}

/// Cold-path projection of an [`UpstreamPortOverride`] onto a `Proxy`.
///
/// This is intentionally skipped during serde because it is derived state:
/// upstreams own the mesh policy, proxies cache the small per-port view needed
/// by request dispatch.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedPortOverride {
    pub connect_timeout_ms: Option<u64>,
    pub algorithm: Option<LoadBalancerAlgorithm>,
    pub hash_on: Option<String>,
    pub passive_health_check: Option<PassiveHealthCheck>,
    pub locality_lb_setting: Option<UpstreamLocalityLbSetting>,
    pub max_connections: Option<u32>,
    pub tcp_keepalive: Option<TcpKeepaliveCfg>,
    pub tcp_idle_timeout_seconds: Option<u64>,
    pub http_idle_timeout_ms: Option<u64>,
    /// Destination-wide active-request cap (`http2MaxRequests`).
    pub http2_max_requests: Option<u32>,
    /// Per-connection HTTP/2 stream cap (`maxConcurrentStreams`).
    pub h2_max_concurrent_streams: Option<u32>,
    pub tls: Option<BackendTlsConfig>,
    pub h2_upgrade_policy: Option<H2UpgradePolicy>,
    pub max_retries: Option<u32>,
    pub http1_max_pending_requests: Option<u32>,
    /// DestinationRule policy port this entry was resolved from, recorded ONLY
    /// on the per-dispatch clone built by
    /// `resolve_backend_connection_proxy_for_target` when a Kubernetes
    /// `targetPort` remap mirrored a service-port policy onto the dial port.
    ///
    /// The socket-owning HTTP pools read `dispatch_port_overrides` by
    /// `proxy.backend_port` (the dial port), so without this they could not
    /// recover the service port the policy actually belongs to. It is the
    /// `connectionPool.tcp.maxConnections` counter-lane key, keeping a pooled
    /// socket and a WebSocket/raw-TCP session to the same destination on ONE
    /// ceiling. `None` (the common case) means the lookup port already IS the
    /// policy port. Never set by `from_upstream_override`, never serialized,
    /// and deliberately excluded from `is_empty()` because it carries no policy
    /// of its own.
    pub policy_port: Option<u16>,
}

impl ResolvedPortOverride {
    pub fn from_upstream_override(value: &UpstreamPortOverride) -> Option<Self> {
        let mut tls = value.tls.clone();
        if let Some(tls) = &mut tls {
            tls.normalize_fields();
        }
        let resolved = Self {
            connect_timeout_ms: value.connect_timeout_ms,
            algorithm: value.algorithm,
            hash_on: value.hash_on.clone(),
            passive_health_check: value.passive_health_check.clone(),
            locality_lb_setting: value.locality_lb_setting.clone(),
            max_connections: value.max_connections,
            tcp_keepalive: value.tcp_keepalive.clone(),
            tcp_idle_timeout_seconds: value.tcp_idle_timeout_seconds,
            http_idle_timeout_ms: value.http_idle_timeout_ms,
            http2_max_requests: value.http2_max_requests,
            h2_max_concurrent_streams: value.h2_max_concurrent_streams,
            tls,
            h2_upgrade_policy: value.h2_upgrade_policy,
            max_retries: value.max_retries,
            http1_max_pending_requests: value.http1_max_pending_requests,
            // Per-dispatch derived state only; a projected upstream override is
            // always keyed by the policy port it came from.
            policy_port: None,
        };
        (!resolved.is_empty()).then_some(resolved)
    }

    fn is_empty(&self) -> bool {
        self.connect_timeout_ms.is_none()
            && self.algorithm.is_none()
            && self.hash_on.is_none()
            && self.passive_health_check.is_none()
            && self.locality_lb_setting.is_none()
            && self.max_connections.is_none()
            && self.tcp_keepalive.is_none()
            && self.tcp_idle_timeout_seconds.is_none()
            && self.http_idle_timeout_ms.is_none()
            && self.http2_max_requests.is_none()
            && self.h2_max_concurrent_streams.is_none()
            && self.tls.is_none()
            && self.h2_upgrade_policy.is_none()
            && self.max_retries.is_none()
            && self.http1_max_pending_requests.is_none()
    }

    /// Overlay the subset-inheritable HTTP connection-pool fields onto this
    /// inherited fallback. This is a replacement at the subset tier: an
    /// explicitly configured subset value wins over the top-level value.
    /// Explicit per-port values are kept separately in
    /// `Proxy.dispatch_port_overrides` and are merged ahead of this fallback at
    /// dispatch, so the resulting precedence is port > subset > top-level.
    pub fn overlay_subset_connection_pool_http(&mut self, subset: &ResolvedSubsetTrafficPolicy) {
        if let Some(policy) = subset.h2_upgrade_policy {
            self.h2_upgrade_policy = Some(policy);
        }
        if let Some(max_retries) = subset.max_retries {
            self.max_retries = Some(max_retries);
        }
        if let Some(pending) = subset.http1_max_pending_requests {
            self.http1_max_pending_requests = Some(pending);
        }
        if let Some(idle_ms) = subset.http_idle_timeout_ms {
            self.http_idle_timeout_ms = Some(idle_ms);
        }
        if let Some(max_active) = subset.http2_max_requests {
            self.http2_max_requests = Some(max_active);
        }
        if let Some(max_streams) = subset.h2_max_concurrent_streams {
            self.h2_max_concurrent_streams = Some(max_streams);
        }
    }
}

/// Project an upstream's inherited TOP-LEVEL `connectionPool.http` overlay
/// (`Upstream.dispatch_port_override_fallback`) into the resolved
/// [`ResolvedPortOverride`] shape carried on a referencing `Proxy`
/// (`Proxy.dispatch_port_override_fallback`).
///
/// Returns `None` when no inherited overlay exists or it resolves empty. This is
/// the top-level tier only — callers that know the exact effective selected
/// subset must use
/// [`dispatch_port_override_fallback_for_selected_subset`] so subset HTTP fields
/// overlay with the same precedence as
/// [`GatewayConfig::resolve_dispatch_port_overrides`].
///
/// Shared by config-build projection and the route-override path
/// (`apply_route_overrides_inner` in `src/plugins/mod.rs`) so a route that swaps
/// the destination upstream recomputes (or clears) the fallback exactly like
/// `dispatch_port_overrides`, never leaking one upstream's overlay onto a
/// different destination.
pub(crate) fn dispatch_port_override_fallback_from_upstream(
    upstream: &Upstream,
) -> Option<ResolvedPortOverride> {
    // TOP-LEVEL `connectionPool.http` overlay ONLY. An explicit per-port
    // `portLevelSettings` still WINS via the dispatch-time per-port lookup in
    // `resolve_effective_proxy_for_target`: discovered mesh targets carry their
    // owning declared Service port in `UpstreamTarget.service_port_policy_key`,
    // while ordinary targets key by their resolved dial port.
    // We deliberately do NOT fold the upstream's `port_overrides` into this fallback:
    // a multi-port upstream would cross-leak one port's `connectionPool.http` onto a
    // different port (codex r3). Immediate route rebuild on a DR-only edit of this
    // `#[serde(skip)]` field (and the sibling per-port `dispatch_port_overrides`)
    // is handled by `ProxyState::projected_route_proxy_content_changed` (#3243 /
    // #1826) so route-held `Arc<Proxy>` values cannot stay stale.
    upstream
        .dispatch_port_override_fallback
        .as_ref()
        .and_then(ResolvedPortOverride::from_upstream_override)
}

/// Build the inherited dispatch-policy fallback for one exact selected subset:
/// top-level `connectionPool.http` first, then the selected subset's
/// [`ResolvedSubsetTrafficPolicy`] overlay. Precedence matches
/// [`GatewayConfig::resolve_dispatch_port_overrides`]: explicit per-port >
/// selected subset > top-level. Does not mutate the shared upstream and never
/// consults a sibling subset.
pub(crate) fn dispatch_port_override_fallback_for_selected_subset(
    upstream: &Upstream,
    selected_subset: Option<&str>,
) -> Option<ResolvedPortOverride> {
    let mut inherited = dispatch_port_override_fallback_from_upstream(upstream);
    let subset_policy = selected_subset.and_then(|subset| upstream.resolved_subset_tls.get(subset));
    if let Some(subset_policy) = subset_policy
        && (subset_policy.h2_upgrade_policy.is_some()
            || subset_policy.max_retries.is_some()
            || subset_policy.http1_max_pending_requests.is_some()
            || subset_policy.http_idle_timeout_ms.is_some()
            || subset_policy.http2_max_requests.is_some()
            || subset_policy.h2_max_concurrent_streams.is_some())
    {
        inherited
            .get_or_insert_with(ResolvedPortOverride::default)
            .overlay_subset_connection_pool_http(subset_policy);
    }
    inherited
}

/// Resolve an upstream's per-port overlays for one selected subset.
///
/// Passive health needs this subset-specific materialization because its four
/// represented Istio fields are stored as one `PassiveHealthCheck`. The raw
/// per-port field mask is therefore applied over the selected subset's fully
/// resolved passive policy (or the upstream policy when no subset applies),
/// preserving field-level port > subset > top-level precedence without any
/// request-path merging. Other per-port fields are projected unchanged.
pub(crate) fn dispatch_port_overrides_for_selected_subset(
    upstream: &Upstream,
    selected_subset: Option<&str>,
) -> Option<HashMap<u16, ResolvedPortOverride>> {
    if upstream.port_overrides.is_empty() {
        return None;
    }

    let inherited_passive = selected_subset
        .and_then(|subset| upstream.resolved_subset_tls.get(subset))
        .and_then(|resolved| resolved.passive_health_check.as_ref())
        .or_else(|| {
            upstream
                .health_checks
                .as_ref()
                .and_then(|health| health.passive.as_ref())
        });
    let resolved: HashMap<u16, ResolvedPortOverride> = upstream
        .port_overrides
        .iter()
        .filter_map(|(port, override_config)| {
            let mut resolved =
                ResolvedPortOverride::from_upstream_override(override_config).unwrap_or_default();
            if let Some(outlier) = override_config.outlier_detection_overlay.as_ref() {
                // Preserve native per-port controls which DestinationRule cannot
                // express, while rebasing the fields it can express onto the
                // selected subset (or upstream) before applying the port mask.
                let inherited = inherited_passive.cloned().unwrap_or_default();
                let mut passive = resolved
                    .passive_health_check
                    .take()
                    .unwrap_or_else(|| inherited.clone());
                passive.unhealthy_threshold = inherited.unhealthy_threshold;
                passive.unhealthy_window_seconds = inherited.unhealthy_window_seconds;
                passive.healthy_after_seconds = inherited.healthy_after_seconds;
                passive.max_ejection_percent = inherited.max_ejection_percent;
                passive.min_health_percent = inherited.min_health_percent;
                passive.consecutive_error_mode = inherited.consecutive_error_mode;
                passive.consecutive_5xx_ejection_disabled =
                    inherited.consecutive_5xx_ejection_disabled;
                passive.consecutive_gateway_errors = inherited.consecutive_gateway_errors;
                passive.consecutive_local_origin_failures =
                    inherited.consecutive_local_origin_failures;
                passive.split_external_local_origin_errors =
                    inherited.split_external_local_origin_errors;
                crate::modes::mesh::apply_outlier_detection_to_passive(&mut passive, outlier);
                resolved.passive_health_check = Some(passive);
            }
            (!resolved.is_empty()).then_some((*port, resolved))
        })
        .collect();
    (!resolved.is_empty()).then_some(resolved)
}

/// A named subset of upstream targets identified by label selectors.
///
/// Targets whose `tags` are a superset of `labels` belong to this subset.
/// Used for Istio DestinationRule subset routing: a proxy's `upstream_subset`
/// field selects a named subset, and the load balancer pre-filters targets
/// to only those matching the subset's labels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SubsetDefinition {
    pub name: String,
    pub labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub traffic_policy: Option<SubsetTrafficPolicy>,
}

/// Cold-path projection of a `SubsetTrafficPolicy` onto a resolved hot-path
/// slot.
///
/// Same pattern as [`ResolvedPortOverride`]: the upstream owns the mesh-derived
/// policy ([`SubsetTrafficPolicy`]) and the gateway pre-computes the resolved
/// view at cold-path apply so request dispatch never re-derives the
/// DestinationRule TLS or HTTP connection-pool overlay.
///
/// Stored on [`Upstream::resolved_subset_tls`] keyed by subset name. TLS is
/// projected by [`GatewayConfig::resolve_upstream_tls`]; HTTP connection-pool
/// fields are projected by [`GatewayConfig::resolve_dispatch_port_overrides`]
/// when a proxy's `upstream_subset` selects the entry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedSubsetTrafficPolicy {
    /// Subset-resolved backend TLS posture. `Some` when the subset's
    /// `trafficPolicy.tls` overlay produced a non-empty override (subset TLS
    /// is layered over the upstream-level TLS and stored fully resolved here,
    /// so the hot path can swap one `BackendTlsConfig` for another without
    /// re-running the overlay).
    pub tls: Option<BackendTlsConfig>,
    /// Subset-resolved passive health (ejection thresholds AND the
    /// `maxEjectionPercent` cap), from the subset's `outlierDetection`. `Some`
    /// when the subset configured outlier detection; consulted by
    /// `passive_health_for_target` ahead of the upstream-level passive health for
    /// proxies bound to this subset. The `maxEjectionPercent` cap is resolved
    /// per-subset by `LoadBalancerCache::max_ejection_percent_resolved_from`
    /// (reading this overlay), with the SAME per-port > per-subset > upstream
    /// tier precedence as the thresholds, and is scoped to the subset's
    /// candidate pool (denominator = subset target count). The per-port tier
    /// applies only when a single dispatch port is resolvable pre-selection;
    /// for subset dispatch on a multi-port upstream the subset cap governs.
    pub passive_health_check: Option<PassiveHealthCheck>,
    /// Subset-scoped plain-HTTP H2 upgrade posture.
    pub h2_upgrade_policy: Option<H2UpgradePolicy>,
    /// Subset-scoped per-request retry-count cap.
    pub max_retries: Option<u32>,
    /// Subset-scoped concurrent in-flight HTTP/1.1 cap.
    pub http1_max_pending_requests: Option<u32>,
    /// Subset-scoped HTTP idle timeout (milliseconds).
    pub http_idle_timeout_ms: Option<u64>,
    /// Subset-scoped destination-wide active-request cap (`http2MaxRequests`).
    pub http2_max_requests: Option<u32>,
    /// Subset-scoped per-connection HTTP/2 stream cap
    /// (`maxConcurrentStreams`).
    pub h2_max_concurrent_streams: Option<u32>,
}

impl ResolvedSubsetTrafficPolicy {
    /// Return this fully resolved subset overlay unless every carried field is
    /// absent, so callers can skip empty entries.
    pub fn into_non_empty(self) -> Option<Self> {
        (!self.is_empty()).then_some(self)
    }

    fn is_empty(&self) -> bool {
        self.tls.is_none()
            && self.passive_health_check.is_none()
            && self.h2_upgrade_policy.is_none()
            && self.max_retries.is_none()
            && self.http1_max_pending_requests.is_none()
            && self.http_idle_timeout_ms.is_none()
            && self.http2_max_requests.is_none()
            && self.h2_max_concurrent_streams.is_none()
    }
}

/// A single backend target within an upstream group.
pub const UPSTREAM_TARGET_SERVICE_NAMESPACE_TAG: &str = "_ferrum_service_namespace";
pub const UPSTREAM_TARGET_SERVICE_NAME_TAG: &str = "_ferrum_service_name";
pub const UPSTREAM_TARGET_SERVICE_PORT_TAG: &str = "_ferrum_service_port";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: u16,
    /// Internal DestinationRule policy key for discovered mesh targets whose
    /// declared Service port differs from the resolved workload dial port.
    ///
    /// `port` remains the actual connection destination. This field is derived
    /// during materialization and skipped by serde so file/admin config cannot
    /// set it.
    #[serde(default, skip)]
    pub service_port_policy_key: Option<u16>,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default)]
    pub tags: HashMap<String, String>,
    /// Optional Istio-style `region/zone/subzone` locality for this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    /// Optional path prefix that overrides the proxy's `backend_path` when this
    /// target is selected by the load balancer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl UpstreamTarget {
    /// DestinationRule `portLevelSettings` key that governs this target.
    ///
    /// Static targets and ordinary discovery targets use their dial port. Mesh
    /// Service discovery can stamp the owning declared Service port when
    /// Kubernetes `targetPort` resolves to a different workload port.
    #[inline]
    pub fn dispatch_policy_port(&self) -> u16 {
        self.service_port_policy_key.unwrap_or(self.port)
    }
}

/// Parsed locality preference used by the load balancer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalityPreference {
    pub region: String,
    pub zone: Option<String>,
    pub sub_zone: Option<String>,
}

impl LocalityPreference {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }

        let mut parts = trimmed.splitn(3, '/').map(str::trim);
        let region = parts.next()?.to_string();
        if region.is_empty() {
            return None;
        }
        let zone = parts
            .next()
            .filter(|part| !part.is_empty())
            .map(ToString::to_string);
        let sub_zone = parts
            .next()
            .filter(|part| !part.is_empty())
            .map(ToString::to_string);

        Some(Self {
            region,
            zone,
            sub_zone,
        })
    }

    #[inline]
    pub fn exact_matches(&self, target: &Self) -> bool {
        self.region == target.region && self.zone == target.zone && self.sub_zone == target.sub_zone
    }

    #[inline]
    pub fn same_zone(&self, target: &Self) -> bool {
        self.region == target.region && self.zone.is_some() && self.zone == target.zone
    }

    #[inline]
    pub fn same_region(&self, target: &Self) -> bool {
        self.region == target.region
    }
}

fn default_weight() -> u32 {
    1
}

/// Resolved projection of Istio
/// `DestinationRule.trafficPolicy.localityLbSetting` onto an `Upstream`.
///
/// `enabled` defaults to `true` (matches Istio semantics — an explicit
/// `enabled: false` disables locality preference, distribute weighting,
/// failover override, and failover-priority tiers entirely). Exactly one
/// of `distribute`, `failover`, or `failover_priority` may be set
/// (Istio mutual exclusivity). When `distribute` matches the source
/// locality the load balancer uses per-locality weights and skips the
/// priority-tier preference; otherwise `failover` (when configured)
/// supplies a fourth tier consulted after `region` and before the
/// unfiltered fallback set. When `failover_priority` is set and an effective
/// active/passive health policy enables failover, it replaces the default
/// region/zone/subzone tiers with ordered workload-label priority tiers (see
/// [`Upstream::source_labels`] and target `tags`). Without an applicable health
/// policy it is inert, matching Istio.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamLocalityLbSetting {
    #[serde(default = "default_true_locality_lb_enabled")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub distribute: Vec<LocalityDistribute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub failover: Vec<LocalityFailover>,
    /// Ordered Istio `failoverPriority` label keys (`key`) or key/value
    /// overrides containing exactly one equals sign (`key=value`). Mutually
    /// exclusive with `distribute` and `failover`; inert unless an applicable
    /// active/passive health policy enables failover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failover_priority: Vec<String>,
}

fn default_true_locality_lb_enabled() -> bool {
    true
}

impl Default for UpstreamLocalityLbSetting {
    fn default() -> Self {
        Self {
            enabled: true,
            distribute: Vec::new(),
            failover: Vec::new(),
            failover_priority: Vec::new(),
        }
    }
}

/// Well-known topology label keys honored by
/// `localityLbSetting.failoverPriority` (Istio special semantics).
pub const FAILOVER_PRIORITY_LABEL_NETWORK: &str = "topology.istio.io/network";
pub const FAILOVER_PRIORITY_LABEL_CLUSTER: &str = "topology.istio.io/cluster";
pub const FAILOVER_PRIORITY_LABEL_REGION: &str = "topology.kubernetes.io/region";
pub const FAILOVER_PRIORITY_LABEL_ZONE: &str = "topology.kubernetes.io/zone";
pub const FAILOVER_PRIORITY_LABEL_SUBZONE: &str = "topology.istio.io/subzone";
pub const FAILOVER_PRIORITY_LABEL_HOSTNAME: &str = "kubernetes.io/hostname";

/// Parse one Istio `failoverPriority` entry into `(key, optional_override_value)`.
///
/// Entries are either a bare label key (`topology.kubernetes.io/region`) or
/// `key=value`. Istio recognizes an override only when splitting on `=` yields
/// exactly two parts, so entries containing multiple `=` characters are
/// rejected rather than silently reinterpreted. Empty keys are rejected.
pub fn parse_failover_priority_entry(raw: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return None;
    }
    match trimmed.split_once('=') {
        Some((key, value)) => {
            if key.is_empty() || value.contains('=') {
                None
            } else {
                Some((key, Some(value)))
            }
        }
        None => Some((trimmed, None)),
    }
}

/// Overlay Istio well-known topology labels derived from structured
/// locality / network / cluster metadata onto a label map used by
/// `failoverPriority` matching.
///
/// Existing keys are overwritten so structured locality metadata wins over a
/// stale operator-authored topology label that disagrees with the fields.
pub fn merge_derived_topology_labels(
    labels: &mut HashMap<String, String>,
    locality: Option<&str>,
    network: Option<&str>,
    cluster: Option<&str>,
) {
    if let Some(locality) = locality.and_then(LocalityPreference::parse) {
        labels.insert(FAILOVER_PRIORITY_LABEL_REGION.to_string(), locality.region);
        if let Some(zone) = locality.zone {
            labels.insert(FAILOVER_PRIORITY_LABEL_ZONE.to_string(), zone);
        }
        if let Some(sub_zone) = locality.sub_zone {
            labels.insert(FAILOVER_PRIORITY_LABEL_SUBZONE.to_string(), sub_zone);
        }
    }
    if let Some(network) = network.filter(|value| !value.is_empty()) {
        labels.insert(
            FAILOVER_PRIORITY_LABEL_NETWORK.to_string(),
            network.to_string(),
        );
    }
    if let Some(cluster) = cluster.filter(|value| !value.is_empty()) {
        labels.insert(
            FAILOVER_PRIORITY_LABEL_CLUSTER.to_string(),
            cluster.to_string(),
        );
    }
}

/// One `localityLbSetting.distribute[]` entry. `from` is an Istio-style
/// `region/zone/subzone` locality string; `to` maps target localities
/// (same syntax) to integer weights. Istio treats the values as
/// percentages summing to 100; we propagate the integers verbatim and use
/// them as ratios so non-summing operator configs still produce a
/// deterministic split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalityDistribute {
    pub from: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub to: std::collections::BTreeMap<String, u32>,
}

/// One `localityLbSetting.failover[]` entry. `from` and `to` are Istio
/// region names (the first `region/zone/subzone` segment of a locality).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalityFailover {
    pub from: String,
    pub to: String,
}

/// Health check probe type.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HealthProbeType {
    /// HTTP GET probe (default). Sends a request to `http_path` and checks status code.
    #[default]
    Http,
    /// TCP probe. Attempts a TCP connection — success means healthy.
    Tcp,
    /// UDP probe. Sends `udp_probe_payload` and expects any response within timeout.
    Udp,
    /// gRPC health check using the standard grpc.health.v1.Health/Check RPC.
    Grpc,
}

/// Active health check configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveHealthCheck {
    #[serde(default = "default_health_path")]
    pub http_path: String,
    #[serde(default = "default_health_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_healthy_status_codes")]
    pub healthy_status_codes: Vec<u16>,
    /// Use HTTPS for health check probes instead of HTTP.
    #[serde(default)]
    pub use_tls: bool,
    /// Probe type: `http` (default), `tcp`, `udp`, or `grpc`.
    #[serde(default)]
    pub probe_type: HealthProbeType,
    /// Hex-encoded probe payload for UDP health checks.
    /// Sent to the target; any response within timeout means healthy.
    #[serde(default)]
    pub udp_probe_payload: Option<String>,
    /// Service name for gRPC health check requests (grpc.health.v1.Health/Check).
    /// Empty string (default) checks overall server health.
    #[serde(default)]
    pub grpc_service_name: Option<String>,
}

impl Default for ActiveHealthCheck {
    fn default() -> Self {
        Self {
            http_path: default_health_path(),
            interval_seconds: default_health_interval(),
            timeout_ms: default_health_timeout(),
            healthy_threshold: default_healthy_threshold(),
            unhealthy_threshold: default_unhealthy_threshold(),
            healthy_status_codes: default_healthy_status_codes(),
            use_tls: false,
            probe_type: HealthProbeType::default(),
            udp_probe_payload: None,
            grpc_service_name: None,
        }
    }
}

fn default_health_path() -> String {
    "/health".to_string()
}
fn default_health_interval() -> u64 {
    10
}
fn default_health_timeout() -> u64 {
    5000
}
fn default_healthy_threshold() -> u32 {
    3
}
fn default_unhealthy_threshold() -> u32 {
    3
}
fn default_healthy_status_codes() -> Vec<u16> {
    vec![200, 302]
}

/// Passive health check configuration.
///
/// When a target accumulates `unhealthy_threshold` failures (matching
/// `unhealthy_status_codes`) within `unhealthy_window_seconds`, it is
/// marked unhealthy and removed from the load balancer rotation.
///
/// Recovery happens via two mechanisms:
/// 1. **Automatic timer**: After `healthy_after_seconds` (default 30s),
///    the target is automatically restored to the rotation, giving it
///    a fresh chance — similar to a circuit breaker's half-open state.
/// 2. **On-success recovery**: If a request to the target succeeds
///    (e.g., via the all-unhealthy fallback path), it is immediately
///    marked healthy.
///
/// Maximum representable consecutive failure streak threshold in the packed
/// 24-bit streak field of `TargetHealth`'s lock-free `AtomicU64` state.
pub const MAX_CONSECUTIVE_OUTLIER_THRESHOLD: u32 = (1 << 24) - 1;

/// Passive health check configuration for an upstream.
/// Unknown keys are rejected (`deny_unknown_fields`) so a misspelled or
/// removed field fails admission instead of being silently ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveHealthCheck {
    #[serde(default = "default_passive_unhealthy_codes")]
    pub unhealthy_status_codes: Vec<u16>,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_passive_window")]
    pub unhealthy_window_seconds: u64,
    /// Seconds after which an unhealthy target is automatically restored
    /// to the rotation. Acts as a recovery timer / half-open circuit breaker.
    /// Default: 30 seconds. Set to 0 to disable automatic recovery (rely
    /// on active health checks or all-unhealthy fallback only).
    #[serde(default = "default_passive_healthy_after")]
    pub healthy_after_seconds: u64,
    /// Maximum percentage of targets (0-100) that can be ejected simultaneously
    /// via passive health checks. Prevents cascading failures where a transient
    /// issue ejects all backends. When the ejection count would exceed this cap,
    /// the earliest passive ejections are re-admitted first.
    /// `None` (default) = no cap (existing behavior).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ejection_percent: Option<u8>,
    /// Minimum percentage of targets (0-100) that must remain healthy for
    /// passive outlier detection to stay active (Envoy / Istio
    /// `outlierDetection.minHealthPercent`). When applying passive ejections
    /// would leave the pool's healthy percentage strictly below this floor,
    /// passive outlier ejections are disabled for that selection and all
    /// passive-only ejections are re-admitted. `None` or `Some(0)` disables
    /// the floor (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_health_percent: Option<u8>,
    /// Evaluate `unhealthy_threshold` against the target's CONSECUTIVE failure
    /// streak instead of the sliding-window failure count (issue #4292).
    ///
    /// `false` (default) keeps Ferrum's native windowed passive health: "N
    /// failures within `unhealthy_window_seconds`". `true` is Istio/Envoy
    /// `outlierDetection.consecutive5xxErrors` semantics: a single success
    /// between failures resets the streak, so a backend erroring at a low rate
    /// under high load is never ejected. The K8s DestinationRule translator
    /// sets it; hand-written configs opt in explicitly.
    ///
    /// `unhealthy_window_seconds` is not consulted in this mode — Istio's
    /// `interval` is an analysis sweep period, not a failure window.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub consecutive_error_mode: bool,
    /// When true, the Istio consecutive-5xx detector is disabled
    /// (`consecutive5xxErrors: 0`). Matching `unhealthy_status_codes` (and
    /// locally originated `connection_error` values when
    /// `split_external_local_origin_errors` is false) do not increment the 5xx
    /// bucket. Gateway-error and split local-origin detectors, if configured,
    /// remain independent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub consecutive_5xx_ejection_disabled: bool,
    /// Number of consecutive gateway errors (`502`, `503`, `504`, plus locally
    /// originated `connection_error` when `split_external_local_origin_errors`
    /// is false) before ejecting a target (Istio `consecutiveGatewayErrors`).
    /// `None` or `Some(0)` disables the gateway-error bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_gateway_errors: Option<u32>,
    /// Number of consecutive locally originated transport failures
    /// (`connection_error == true`) before ejecting a target when
    /// `split_external_local_origin_errors` is true (Istio
    /// `consecutiveLocalOriginFailures`). `None` or `Some(0)` disables the
    /// local-origin bucket; ignored when `split_external_local_origin_errors`
    /// is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_local_origin_failures: Option<u32>,
    /// When true, locally originated failures (`connection_error == true`) are
    /// tracked in the dedicated `consecutive_local_origin_failures` bucket and
    /// excluded from the external `5xx` and `gateway` buckets (Istio
    /// `splitExternalLocalOriginErrors`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_external_local_origin_errors: bool,
}

impl Default for PassiveHealthCheck {
    fn default() -> Self {
        Self {
            unhealthy_status_codes: default_passive_unhealthy_codes(),
            unhealthy_threshold: default_unhealthy_threshold(),
            unhealthy_window_seconds: default_passive_window(),
            healthy_after_seconds: default_passive_healthy_after(),
            max_ejection_percent: None,
            min_health_percent: None,
            consecutive_error_mode: false,
            consecutive_5xx_ejection_disabled: false,
            consecutive_gateway_errors: None,
            consecutive_local_origin_failures: None,
            split_external_local_origin_errors: false,
        }
    }
}

fn default_passive_healthy_after() -> u64 {
    30
}

fn default_passive_unhealthy_codes() -> Vec<u16> {
    vec![500, 502, 503, 504]
}
fn default_passive_window() -> u64 {
    30
}

/// Health check configuration for an upstream.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub active: Option<ActiveHealthCheck>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub passive: Option<PassiveHealthCheck>,
}

/// Cookie configuration for `hash_on: "cookie:<name>"` sticky sessions.
///
/// When consistent hashing uses a cookie as the hash key and the cookie is not
/// present in the request, the gateway sets a `Set-Cookie` response header so
/// subsequent requests from the same client stick to the same backend target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashOnCookieConfig {
    /// Cookie `Path` attribute. Default: `"/"`.
    #[serde(default = "default_cookie_path")]
    pub path: String,
    /// Cookie `Max-Age` in seconds. Default: 3600 (1 hour).
    /// Ignored when [`Self::session_cookie`] is true (browser session cookie).
    #[serde(default = "default_cookie_ttl")]
    pub ttl_seconds: u64,
    /// When true, omit `Max-Age` so the cookie is a browser session cookie
    /// (Gateway API `sessionPersistence.cookieConfig.lifetimeType: Session`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session_cookie: bool,
    /// Optional `Domain` attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Set `HttpOnly` flag. Default: true.
    #[serde(default = "default_true")]
    pub http_only: bool,
    /// Set `Secure` flag. Default: false.
    #[serde(default)]
    pub secure: bool,
    /// `SameSite` attribute (`"Strict"`, `"Lax"`, or `"None"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

fn default_cookie_path() -> String {
    "/".to_string()
}

fn default_cookie_ttl() -> u64 {
    3600
}

impl Default for HashOnCookieConfig {
    fn default() -> Self {
        Self {
            path: default_cookie_path(),
            ttl_seconds: default_cookie_ttl(),
            session_cookie: false,
            domain: None,
            http_only: true,
            secure: false,
            same_site: None,
        }
    }
}

/// Maximum length for cookie config path field.
pub const MAX_COOKIE_PATH_LENGTH: usize = 2048;
/// Maximum length for cookie config domain field.
pub const MAX_COOKIE_DOMAIN_LENGTH: usize = 253;

/// Resolved backend TLS configuration.
///
/// At config load time, each proxy's effective TLS config is resolved:
/// - If the proxy references an upstream, the upstream's TLS fields are used.
/// - Otherwise, the proxy's own TLS fields are used (direct-backend proxies).
///
/// All runtime code (connection pools, health checks, proxy dispatch) reads
/// from this resolved config rather than raw proxy/upstream fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendTlsConfig {
    #[serde(default)]
    pub client_cert_path: Option<String>,
    #[serde(default)]
    pub client_key_path: Option<String>,
    #[serde(default)]
    pub server_ca_cert_path: Option<String>,
    #[serde(default = "default_true")]
    pub verify_server_cert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub san_allow_list: Vec<String>,
    #[serde(skip)]
    pub san_allow_list_key_digest: Option<String>,
    /// Runtime-only refusal marker. `true` when this node refused the TLS
    /// material a namespace-authored DestinationRule named for this
    /// destination (see `modes::mesh::fail_closed_upstream_backend_tls`).
    ///
    /// Every backend TLS builder checks it FIRST and refuses to build: the
    /// shared [`crate::tls::backend::BackendTlsConfigBuilder`] (proxy pools,
    /// capability probes, stream TLS, live-reload validation), the backend
    /// DTLS builder, and the health-check probe builders. Checking it before
    /// anything else is what keeps `FERRUM_TLS_NO_VERIFY`, the global
    /// `FERRUM_TLS_CA_BUNDLE_PATH`, and the global
    /// `FERRUM_BACKEND_TLS_CLIENT_CERT_PATH` / `_KEY_PATH` pair from standing
    /// in for the refused material. It is part of every backend TLS pool and
    /// config-cache key, so a client built before the refusal is never reused.
    ///
    /// Never accepted from or emitted to config: it is stamped in-process at
    /// mesh slice apply, like `Upstream::resolved_subset_tls`.
    #[serde(skip)]
    pub tls_refused: bool,
    /// Runtime-only provider-isolation marker. `true` when this resolved
    /// configuration must NOT inherit the gateway-global backend client
    /// identity (`FERRUM_BACKEND_TLS_CLIENT_CERT_PATH` /
    /// `FERRUM_BACKEND_TLS_CLIENT_KEY_PATH`) when its own client cert/key are
    /// unset.
    ///
    /// Set only by [`Self::isolated_public_verify`], which `ai_stream_router`
    /// commits for a third-party HTTPS provider that does not opt into
    /// `inherit_backend_tls`: an unset per-route client identity must mean "no
    /// client certificate", never "present the gateway's internal backend
    /// identity to the provider". Every backend TLS builder and every pool /
    /// TLS-config-cache key resolves the effective client identity through
    /// [`Self::effective_client_cert_path`] /
    /// [`Self::effective_client_key_path`], and the pool key carries an explicit
    /// `|noglobalid` segment, so an isolated client is never shared with one
    /// built from the global pair.
    ///
    /// Never accepted from or emitted to config.
    #[serde(skip)]
    pub suppress_global_client_identity: bool,
    /// Runtime-only cache of the pool-key components of inline PEM material.
    /// It checks the material on every use, so it never needs a reset; set it
    /// to `Default::default()` in a full literal. Not part of the
    /// configuration's identity.
    #[serde(skip)]
    pub inline_key_components: crate::tls::source::InlineKeyComponents,
}

impl BackendTlsConfig {
    /// Create a config with verification enabled and no client certs.
    pub fn default_verify() -> Self {
        Self {
            client_cert_path: None,
            client_key_path: None,
            server_ca_cert_path: None,
            verify_server_cert: true,
            sni: None,
            san_allow_list: Vec::new(),
            san_allow_list_key_digest: None,
            tls_refused: false,
            suppress_global_client_identity: false,
            inline_key_components: Default::default(),
        }
    }

    /// Verification against the built-in public trust roots ONLY, isolated
    /// from every gateway-global backend TLS fallback.
    ///
    /// [`Self::default_verify`] leaves the CA and client identity unset, and
    /// the backend TLS builder fills unset fields from gateway-wide settings: a
    /// private `FERRUM_TLS_CA_BUNDLE_PATH` replaces the public roots,
    /// `FERRUM_TLS_NO_VERIFY` disables verification, and the global backend
    /// client certificate is offered to the peer. For a third-party provider
    /// none of that is acceptable, so this selects `system://` trust (which
    /// already bypasses the global bundle and `FERRUM_TLS_NO_VERIFY`) and sets
    /// [`Self::suppress_global_client_identity`] so no gateway client
    /// certificate is ever presented.
    pub fn isolated_public_verify() -> Self {
        Self {
            server_ca_cert_path: Some(crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE.to_string()),
            suppress_global_client_identity: true,
            ..Self::default_verify()
        }
    }

    /// The client certificate source a backend TLS client actually presents:
    /// this config's own, else the gateway-global one unless
    /// [`Self::suppress_global_client_identity`] is set.
    pub fn effective_client_cert_path<'a>(
        &'a self,
        global_client_cert_path: Option<&'a str>,
    ) -> Option<&'a str> {
        if self.suppress_global_client_identity {
            return self.client_cert_path.as_deref();
        }
        self.client_cert_path.as_deref().or(global_client_cert_path)
    }

    /// The client key source paired with [`Self::effective_client_cert_path`].
    pub fn effective_client_key_path<'a>(
        &'a self,
        global_client_key_path: Option<&'a str>,
    ) -> Option<&'a str> {
        if self.suppress_global_client_identity {
            return self.client_key_path.as_deref();
        }
        self.client_key_path.as_deref().or(global_client_key_path)
    }

    /// A destination whose backend TLS was refused on this node: no material,
    /// verification on, and [`Self::tls_refused`] set so every builder refuses.
    pub fn refused() -> Self {
        Self {
            tls_refused: true,
            ..Self::default_verify()
        }
    }

    /// Project an upstream's backend TLS fields into the resolved runtime form.
    pub fn from_upstream(upstream: &Upstream) -> Self {
        let digest = Self::compute_san_digest(&upstream.backend_tls_san_allow_list);
        Self {
            client_cert_path: upstream.backend_tls_client_cert_path.clone(),
            client_key_path: upstream.backend_tls_client_key_path.clone(),
            server_ca_cert_path: upstream.backend_tls_server_ca_cert_path.clone(),
            verify_server_cert: upstream.backend_tls_verify_server_cert,
            sni: upstream.backend_tls_sni.clone(),
            san_allow_list: upstream.backend_tls_san_allow_list.clone(),
            san_allow_list_key_digest: digest,
            tls_refused: upstream.backend_tls_refused,
            suppress_global_client_identity: false,
            inline_key_components: Default::default(),
        }
    }

    /// Project a direct-backend proxy's TLS fields into the resolved runtime form.
    pub fn from_proxy(proxy: &Proxy) -> Self {
        Self {
            client_cert_path: proxy.backend_tls_client_cert_path.clone(),
            client_key_path: proxy.backend_tls_client_key_path.clone(),
            server_ca_cert_path: proxy.backend_tls_server_ca_cert_path.clone(),
            verify_server_cert: proxy.backend_tls_verify_server_cert,
            sni: None,
            san_allow_list: Vec::new(),
            san_allow_list_key_digest: None,
            tls_refused: false,
            suppress_global_client_identity: false,
            inline_key_components: Default::default(),
        }
    }

    /// True when this backend explicitly selected the built-in system/webpki
    /// trust anchors (`system://`) instead of a CA bundle.
    ///
    /// This is a *stronger* statement than "no CA path configured": it pins the
    /// trust anchors to the platform roots and must bypass the cluster-global
    /// `FERRUM_TLS_CA_BUNDLE_PATH` override and `FERRUM_TLS_NO_VERIFY`.
    pub fn uses_system_trust_roots(&self) -> bool {
        self.server_ca_cert_path
            .as_deref()
            .is_some_and(crate::tls::source::is_system_trust_roots_source)
    }

    /// The CA source that should actually be loaded for this backend, applying
    /// the documented chain: backend CA, else global CA, else built-in roots.
    ///
    /// Returns `None` both when nothing is configured and when the backend
    /// selected `system://` — in the latter case the global bundle is
    /// deliberately NOT consulted, so a cluster-wide private CA cannot silently
    /// become the trust anchor for a backend that asked for system roots.
    pub fn effective_ca_source<'a>(&'a self, global_ca_path: Option<&'a str>) -> Option<&'a str> {
        if self.uses_system_trust_roots() {
            return None;
        }
        self.server_ca_cert_path.as_deref().or(global_ca_path)
    }

    /// Whether the global `FERRUM_TLS_NO_VERIFY` opt-out may apply to this
    /// backend. An explicit `system://` trust selection never inherits it.
    pub fn allows_global_no_verify(&self) -> bool {
        !self.uses_system_trust_roots()
    }

    pub fn recompute_san_digest(&mut self) {
        self.san_allow_list_key_digest = Self::compute_san_digest(&self.san_allow_list);
    }

    /// Normalize TLS identity fields and refresh derived SAN pool-key state
    /// skipped by serde.
    pub fn normalize_fields(&mut self) {
        if let Some(sni) = &mut self.sni {
            *sni = sni.to_ascii_lowercase();
        }
        for san in &mut self.san_allow_list {
            normalize_backend_tls_san_allow_list_entry(san);
        }
        self.recompute_san_digest();
    }

    pub(crate) fn compute_san_digest(sans: &[String]) -> Option<String> {
        if sans.is_empty() {
            return None;
        }
        let mut canonical_sans: Vec<&str> = sans.iter().map(String::as_str).collect();
        canonical_sans.sort_unstable();
        canonical_sans.dedup();
        // FNV-1a 64-bit: stable across Rust versions unlike DefaultHasher.
        const FNV_OFFSET: u64 = 0xcbf29ce484222325;
        const FNV_PRIME: u64 = 0x00000100000001B3;
        let mut h = FNV_OFFSET;
        for byte in (canonical_sans.len() as u64).to_le_bytes() {
            h ^= byte as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
        for san in canonical_sans {
            for byte in san.as_bytes() {
                h ^= *byte as u64;
                h = h.wrapping_mul(FNV_PRIME);
            }
            h ^= 0xFF;
            h = h.wrapping_mul(FNV_PRIME);
        }
        Some(format!("{:016x}", h))
    }
}

/// The upstream a route-scoped mesh clone is admitted as
/// ([`Upstream::admission_upstream_id`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AdmissionUpstreamRef {
    pub namespace: String,
    pub id: String,
}

/// An upstream defines a group of backend targets with load balancing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Namespace this resource belongs to. Defaults to "ferrum".
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub targets: Vec<UpstreamTarget>,
    #[serde(default)]
    pub algorithm: LoadBalancerAlgorithm,
    #[serde(default)]
    pub hash_on: Option<String>,
    /// Cookie attributes for `hash_on: "cookie:<name>"` sticky sessions.
    /// Ignored when `hash_on` is not cookie-based.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub hash_on_cookie_config: Option<HashOnCookieConfig>,
    #[serde(
        default,
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub health_checks: Option<HealthCheckConfig>,
    #[serde(
        default,
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub service_discovery: Option<ServiceDiscoveryConfig>,
    /// Named subsets of targets identified by label selectors.
    /// Used for Istio DestinationRule subset routing. Targets whose `tags`
    /// are a superset of a subset's `labels` belong to that subset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object_vec")]
    pub subsets: Option<Vec<SubsetDefinition>>,
    /// Per-destination-port traffic policy overrides populated by Istio
    /// `DestinationRule.trafficPolicy.portLevelSettings[]`. Keyed by
    /// destination port number; empty by default. Round-trips identically to
    /// the prior schema when empty (via `skip_serializing_if`).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub port_overrides: HashMap<u16, UpstreamPortOverride>,
    /// Optional source-workload locality used by mesh-mode locality-aware
    /// balancing. Projected from the selected workload at slice-apply time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locality: Option<String>,
    /// Source-workload labels used by
    /// `localityLbSetting.failoverPriority` matching. Projected at slice-apply
    /// from authoritative `MeshSlice.labels` (`FERRUM_MESH_WORKLOAD_LABELS` /
    /// CP request), optionally enriched with unambiguous same-SPIFFE /
    /// label-matched selector keys and derived topology metadata. Empty for
    /// non-mesh upstreams.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub source_labels: HashMap<String, String>,
    /// Strict local-first locality LB for this upstream. Default `false`
    /// (fail-open): when `source_locality` is absent the locality-aware LB
    /// returns mixed local + remote endpoints. When `true` (fail-closed-to-
    /// local): an absent `source_locality` restricts selection to LOCAL-locality
    /// endpoints (targets not tagged with the synthetic `remote-<cluster>`
    /// locality), widening to the full healthy pool only when there are no local
    /// endpoints. Projected from `FERRUM_MESH_LOCALITY_LB_STRICT` onto mesh
    /// upstreams at slice apply; the load balancer reads it at cache-build time.
    /// Stays `false` for non-mesh upstreams, preserving existing behavior.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locality_lb_strict: bool,
    /// Optional projection of Istio
    /// `DestinationRule.trafficPolicy.localityLbSetting`. Populated by the
    /// mesh apply layer from a matching `MeshDestinationRule`; `None` for
    /// hand-crafted upstreams. The load balancer reads this at construction
    /// time to honour weighted `distribute`, region-`failover`, and
    /// health-gated label-ordered `failover_priority` overrides on top of (or
    /// instead of) the priority-tier preference driven by `source_locality`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub locality_lb_setting: Option<UpstreamLocalityLbSetting>,
    /// Path to a PEM client certificate for mTLS with backend targets.
    #[serde(default)]
    pub backend_tls_client_cert_path: Option<String>,
    /// Path to a PEM private key for mTLS with backend targets.
    #[serde(default)]
    pub backend_tls_client_key_path: Option<String>,
    /// Whether to verify the backend server's TLS certificate.
    #[serde(default = "default_true")]
    pub backend_tls_verify_server_cert: bool,
    /// Path to a PEM CA bundle for verifying backend server certificates.
    #[serde(default)]
    pub backend_tls_server_ca_cert_path: Option<String>,
    /// Optional backend TLS SNI override, populated by mesh DestinationRule
    /// `trafficPolicy.tls.sni`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_tls_sni: Option<String>,
    /// Optional backend certificate SAN allow-list, populated by mesh
    /// DestinationRule `trafficPolicy.tls.subjectAltNames`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_tls_san_allow_list: Vec<String>,
    /// Cold-path projection of each subset's `SubsetTrafficPolicy.tls` overlay
    /// onto a fully-resolved `BackendTlsConfig`. Keyed by subset name. Built by
    /// the mesh `apply_destination_rules` final pass after upstream-level TLS
    /// has been settled; consulted by
    /// [`GatewayConfig::resolve_upstream_tls`] when projecting each proxy's
    /// effective `resolved_tls`. Not serialized — derived from
    /// `Upstream.subsets[].traffic_policy.tls`.
    #[serde(skip)]
    pub resolved_subset_tls: HashMap<String, ResolvedSubsetTrafficPolicy>,
    /// Runtime-only: this node refused the TLS material a tenant
    /// DestinationRule named for this upstream, so every backend TLS build for
    /// it must fail. Projected onto [`BackendTlsConfig::tls_refused`] by
    /// [`BackendTlsConfig::from_upstream`]; per-port and subset TLS slots carry
    /// [`BackendTlsConfig::refused`] themselves. Stamped by mesh slice apply
    /// (`fail_closed_upstream_backend_tls`); never an operator input field.
    #[serde(skip)]
    pub backend_tls_refused: bool,
    /// Inherited (non-`portLevelSettings`) DestinationRule
    /// `connectionPool.http` overlay.
    ///
    /// This carries the top-level `connectionPool.http` block for every
    /// upstream (including the six subset-inheritable fields:
    /// `h2UpgradePolicy`, `maxRetries`, `http1MaxPendingRequests`,
    /// `idleTimeout`, `http2MaxRequests`, and `maxConcurrentStreams`). During
    /// proxy projection a
    /// selected subset overlays those fields onto this base. Dispatch
    /// merges an explicit per-port entry first, then this inherited fallback,
    /// giving exact `port-level > subset-level > top-level` field precedence.
    /// Not serialized — derived from the matching DestinationRule.
    #[serde(default, skip)]
    pub dispatch_port_override_fallback: Option<UpstreamPortOverride>,
    /// ID of the `ApiSpec` that created this upstream via the spec-import admin API.
    /// `None` for hand-crafted upstreams. Used to scope cascading DELETE when a
    /// spec is removed. NOT loaded by the gateway runtime — admin-only metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    /// Kubernetes Service `metadata.uid` stamped from the owning
    /// [`crate::modes::mesh::config::MeshService`] when materializing mesh
    /// egress upstreams. Participates in the H1 pending-admission scope
    /// **alongside** the stable logical Service identity so a delete/recreate
    /// of the same Service name cannot inherit a stale lane, while a reused
    /// UID cannot collapse distinct Services (issue #3778). Absent for
    /// non-mesh / native upstreams.
    ///
    /// Runtime-only carrier: `#[serde(skip)]` so the file/admin/API/
    /// OpenAPI config surface neither accepts nor emits it (no schema
    /// migration). Stamped in-process during mesh materialization / slice
    /// apply; never an operator input field.
    #[serde(skip)]
    pub k8s_service_uid: Option<String>,
    /// Precomputed top-level (no-subset) H1 pending-admission scope for this
    /// upstream (issue #3778). Interned at config publication by
    /// [`GatewayConfig::resolve_pending_limit_scopes`] so
    /// [`crate::plugins::RequestContext::apply_route_overrides_with_upstreams`]
    /// can Arc-clone it when an upstream-id route override rebinds the
    /// effective proxy — without reconstructing namespace / upstream / UID /
    /// subset strings on the request path. Subset is always `None` here
    /// because an upstream change clears `Proxy.upstream_subset`.
    /// `#[serde(skip)]` — derived only; never an operator input field.
    #[serde(skip)]
    pub pending_limit_scope:
        Option<std::sync::Arc<crate::backend_pending_limit::BackendPendingScopeBase>>,
    /// Canonical admission identity of a route-scoped upstream clone (issue
    /// #7423): the `(namespace, id)` of the upstream it copies. A Sidecar
    /// dials carried VirtualService destinations through such clones
    /// (`modes::mesh::clone_sidecar_carried_destination_upstreams`, same
    /// namespace), and both Sidecar and NodeWaypoint dial an authorized
    /// cross-namespace destination through a route-namespace clone of the
    /// destination Service's upstream (issue #7499). Clones keep their own
    /// routing and load-balancer identity but must share the destination's
    /// admission lanes (`http2MaxRequests`, `http1MaxPendingRequests`) with
    /// the upstream they copy, in that upstream's namespace.
    /// [`GatewayConfig::resolve_pending_limit_scopes`] folds it into the
    /// precomputed scopes. `#[serde(skip)]` — set only by mesh
    /// materialization; never an operator input field.
    #[serde(skip)]
    pub admission_upstream_id: Option<AdmissionUpstreamRef>,
    #[serde(default = "UtcTimestamp::now")]
    pub created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    pub updated_at: UtcTimestamp,
}

/// Service discovery provider type.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SdProvider {
    /// DNS-based service discovery using SRV records.
    DnsSd,
    /// Kubernetes EndpointSlice-based service discovery.
    Kubernetes,
    /// HashiCorp Consul service discovery via HTTP API.
    Consul,
    /// Ferrum mesh service discovery from the CP-delivered mesh model.
    Mesh,
}

/// DNS-SD specific configuration (SRV record-based discovery).
///
/// The poller honors RFC 2782: undialable RRs (root target `.`, port 0) are
/// dropped, remaining ports use the same `1..=65535` admission as Kubernetes
/// and Consul, and every remaining priority tier is published with its priority
/// stamped in the reserved `ferrum.srv.priority` tag. The load balancer then
/// serves only from the lowest-numbered tier that still has a HEALTHY target,
/// falling over to the next tier when a tier goes fully unhealthy and returning
/// as soon as it recovers (see `docs/dns_resolver.md`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsSdConfig {
    /// The DNS name to query for SRV records (e.g., "_http._tcp.my-service.example.com").
    pub service_name: String,
    /// Poll interval in seconds for re-querying DNS records. Default: 30.
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

/// IP family selected from Kubernetes EndpointSlices.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum KubernetesAddressType {
    #[serde(rename = "IPv4")]
    Ipv4,
    #[serde(rename = "IPv6")]
    Ipv6,
}

/// Kubernetes service discovery configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KubernetesConfig {
    /// Select one address family. When omitted, prefer IPv4 if eligible IPv4
    /// targets exist in the snapshot, otherwise use IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_type: Option<KubernetesAddressType>,
    /// Kubernetes namespace. Default: "default".
    #[serde(default = "default_k8s_namespace")]
    pub namespace: String,
    /// Service name in Kubernetes.
    pub service_name: String,
    /// Port name to select from EndpointSlice. If not set, uses the first port.
    #[serde(default)]
    pub port_name: Option<String>,
    /// Label selector for filtering EndpointSlices.
    #[serde(default)]
    pub label_selector: Option<String>,
    /// Poll interval in seconds. Default: 30.
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

/// Consul service discovery configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulConfig {
    /// Consul HTTP API address (e.g., "http://consul:8500").
    pub address: String,
    /// Service name registered in Consul.
    pub service_name: String,
    /// Datacenter filter. If not set, uses the local datacenter.
    #[serde(default)]
    pub datacenter: Option<String>,
    /// Service tag filter. If not set, no tag filtering.
    #[serde(default)]
    pub tag: Option<String>,
    /// Only return healthy services. Default: true.
    #[serde(default = "default_sd_healthy_only")]
    pub healthy_only: bool,
    /// Consul ACL token for authentication.
    #[serde(default)]
    pub token: Option<String>,
    /// Poll interval in seconds for blocking query long-poll. Default: 30.
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
}

/// Ferrum mesh service discovery configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeshSdConfig {
    /// Mesh service name to resolve from the CP-delivered mesh model.
    pub service_name: String,
    /// Mesh namespace. Defaults to the upstream's namespace when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Service port to select. If omitted, uses the first service port, then
    /// falls back to the first advertised workload port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Poll interval in seconds for checking the local mesh snapshot. Default: 30.
    #[serde(default = "default_sd_poll_interval")]
    pub poll_interval_seconds: u64,
    /// Destination mesh topology. Selects which mesh transport discovered
    /// targets are tagged for: `ambient` (default) tags targets `mesh.hbone`
    /// (HTTP/2 CONNECT over SVID mTLS to the peer's `:15008` HBONE listener);
    /// `sidecar` tags targets `mesh.mtls` (plain SVID-mTLS HTTP/2 to the peer
    /// sidecar's `:15006` inbound listener — sidecars have no HBONE listener,
    /// so `ambient` targets pointed at sidecar workloads fail closed with 502).
    #[serde(default, skip_serializing_if = "MeshSdTopology::is_default")]
    pub topology: MeshSdTopology,
}

/// Destination mesh topology for gateway-to-mesh service discovery
/// ([`MeshSdConfig`]). Mesh transports are per-topology: Ambient/waypoint
/// peers accept HBONE on `:15008`, Sidecar peers accept plain SVID-mTLS HTTP/2
/// on `:15006` — a target must carry the transport tag its destination
/// actually serves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshSdTopology {
    /// Ambient/waypoint destinations: discovered targets are tagged
    /// `mesh.hbone=true` and dispatch through the HBONE outbound pool.
    #[default]
    Ambient,
    /// Sidecar destinations: discovered targets are tagged `mesh.mtls=true`
    /// and dispatch through the Sidecar SVID-mTLS pool.
    Sidecar,
}

impl MeshSdTopology {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What to do with the last-known discovered target set once it exceeds the
/// configured maximum staleness (issue #3717).
///
/// Staleness is measured from the last *successfully admitted and published*
/// snapshot (or from task start when no snapshot has ever been admitted), not
/// from the last poll attempt: a registry that answers with a payload Ferrum
/// refuses is exactly as stale as one that does not answer at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdStalePolicy {
    /// Keep routing to the expired discovered set. Coarse health reports
    /// `degraded`; readiness is unaffected. Legacy (pre-#3717) behavior — safe
    /// only where the registry is not the authority on endpoint identity.
    Retain,
    /// Withdraw the expired *discovered* targets while retaining every
    /// statically configured target for the upstream. Coarse health reports
    /// `degraded`; readiness is unaffected. Production default.
    #[default]
    Withdraw,
    /// Withdraw the expired discovered targets (as [`SdStalePolicy::Withdraw`])
    /// **and** fail gateway readiness while any task remains expired, so an
    /// orchestrator takes the instance out of rotation.
    FailReadiness,
}

impl SdStalePolicy {
    /// Fixed-cardinality label for logs, `/health`, and status output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retain => "retain",
            Self::Withdraw => "withdraw",
            Self::FailReadiness => "fail_readiness",
        }
    }

    /// Whether expiry withdraws discovered targets under this policy.
    pub fn withdraws(self) -> bool {
        matches!(self, Self::Withdraw | Self::FailReadiness)
    }

    /// Whether expiry fails gateway readiness under this policy.
    pub fn fails_readiness(self) -> bool {
        matches!(self, Self::FailReadiness)
    }

    /// Parse a policy token (env / config value). Case-insensitive.
    pub fn parse_token(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "retain" => Some(Self::Retain),
            "withdraw" => Some(Self::Withdraw),
            "fail_readiness" => Some(Self::FailReadiness),
            _ => None,
        }
    }
}

/// Service discovery configuration for an upstream.
///
/// Attaches a dynamic service discovery source to an upstream. Discovered
/// targets are merged with any statically configured targets and fed into
/// the load balancer. If the discovery source becomes unavailable, the
/// gateway continues serving with the last-known targets **up to a bounded
/// staleness window** (`max_stale_seconds` / `stale_policy`, issue #3717);
/// past that window the configured expiry policy applies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceDiscoveryConfig {
    /// The service discovery provider to use.
    pub provider: SdProvider,
    /// DNS-SD provider configuration. Required when `provider` is `dns_sd`.
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub dns_sd: Option<DnsSdConfig>,
    /// Kubernetes provider configuration. Required when `provider` is `kubernetes`.
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub kubernetes: Option<KubernetesConfig>,
    /// Consul provider configuration. Required when `provider` is `consul`.
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub consul: Option<ConsulConfig>,
    /// Ferrum mesh provider configuration. Required when `provider` is `mesh`.
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub mesh: Option<MeshSdConfig>,
    /// Default weight assigned to discovered targets. Default: 1.
    #[serde(default = "default_weight")]
    pub default_weight: u32,
    /// Per-upstream override of the maximum age of the last successfully
    /// admitted and published snapshot, in seconds (issue #3717).
    ///
    /// Omitted uses `FERRUM_SERVICE_DISCOVERY_MAX_STALE_SECONDS`. `0` means
    /// unbounded last-known retention and is admitted only when
    /// `FERRUM_SERVICE_DISCOVERY_ALLOW_UNBOUNDED_STALE=true`; otherwise the
    /// gateway warns once and falls back to the bounded process default.
    ///
    /// The effective window is never shorter than three poll intervals for the
    /// configured provider, so a long poll interval cannot make an upstream
    /// permanently stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stale_seconds: Option<u64>,
    /// Per-upstream override of the staleness expiry action. Omitted uses
    /// `FERRUM_SERVICE_DISCOVERY_STALE_POLICY` (default `withdraw`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_policy: Option<SdStalePolicy>,
}

fn default_sd_poll_interval() -> u64 {
    30
}

fn default_k8s_namespace() -> String {
    "default".to_string()
}

fn default_sd_healthy_only() -> bool {
    true
}

/// Circuit breaker configuration for a proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_success_threshold")]
    pub success_threshold: u32,
    /// Seconds the circuit stays open before transitioning to half-open.
    ///
    /// `cooldown_seconds` is accepted as a serde input alias (Admin API, file
    /// config, database rows, and batch/restore payloads). Serialization always
    /// emits `timeout_seconds`. Supplying both spellings in one object is a
    /// duplicate-field error.
    #[serde(default = "default_circuit_timeout", alias = "cooldown_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_failure_status_codes")]
    pub failure_status_codes: Vec<u16>,
    #[serde(default = "default_half_open_max")]
    pub half_open_max_requests: u32,
    #[serde(default = "default_trip_on_connection_errors")]
    pub trip_on_connection_errors: bool,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_failure_threshold(),
            success_threshold: default_success_threshold(),
            timeout_seconds: default_circuit_timeout(),
            failure_status_codes: default_failure_status_codes(),
            half_open_max_requests: default_half_open_max(),
            trip_on_connection_errors: default_trip_on_connection_errors(),
        }
    }
}

fn default_failure_threshold() -> u32 {
    5
}
fn default_success_threshold() -> u32 {
    3
}
fn default_circuit_timeout() -> u64 {
    30
}
fn default_failure_status_codes() -> Vec<u16> {
    vec![500, 502, 503, 504]
}
fn default_half_open_max() -> u32 {
    1
}
fn default_trip_on_connection_errors() -> bool {
    true
}

/// Retry backoff strategy.
///
/// `deny_unknown_fields` on the enum closes each struct variant's body: a
/// container attribute on [`RetryConfig`] does not reach into the variant
/// payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BackoffStrategy {
    Fixed { delay_ms: u64 },
    Exponential { base_ms: u64, max_ms: u64 },
}

impl Default for BackoffStrategy {
    fn default() -> Self {
        Self::Fixed { delay_ms: 100 }
    }
}

/// Retry configuration for a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retryable_status_codes")]
    pub retryable_status_codes: Vec<u16>,
    #[serde(default = "default_retryable_methods")]
    pub retryable_methods: Vec<String>,
    #[serde(default)]
    pub backoff: BackoffStrategy,
    /// Whether to retry on TCP/connection failures (connect refused, timeout,
    /// DNS resolution failure, TLS handshake error). Defaults to true.
    /// This is independent of `retryable_status_codes` — a connection failure
    /// never reaches the HTTP layer, so it would not be retried by status code
    /// matching alone.
    #[serde(default = "default_retry_on_connect_failure")]
    pub retry_on_connect_failure: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: default_max_retries(),
            retryable_status_codes: default_retryable_status_codes(),
            retryable_methods: default_retryable_methods(),
            backoff: BackoffStrategy::default(),
            retry_on_connect_failure: default_retry_on_connect_failure(),
        }
    }
}

fn default_max_retries() -> u32 {
    3
}
fn default_retryable_status_codes() -> Vec<u16> {
    vec![]
}
fn default_retryable_methods() -> Vec<String> {
    vec![
        "GET".to_string(),
        "HEAD".to_string(),
        "OPTIONS".to_string(),
        "PUT".to_string(),
        "DELETE".to_string(),
    ]
}
fn default_retry_on_connect_failure() -> bool {
    true
}

/// Wire-level scheme the proxy uses to talk to its backend.
///
/// Six variants cover every transport Ferrum Edge supports:
///
/// - HTTP family (`Http`, `Https`) covers HTTP/1.1, HTTP/2, HTTP/3, gRPC, and
///   WebSocket. Which of those is actually spoken is determined per-request
///   via `HttpFlavor` (content-type / Upgrade / ALPN negotiation) — it is
///   never pinned in config. A single `Https` proxy transparently serves a
///   mix of REST, gRPC, and WebSocket traffic on the same backend pool.
/// - Stream family (`Tcp`, `Tcps`, `Udp`, `Dtls`) are raw L4 proxies selected
///   by `listen_port`.
///
/// `Tcps` follows the `http`/`https`, `ws`/`wss`, pattern (serde name `"tcps"`).
/// Only the canonical six scheme names are accepted on the serde and database
/// boundaries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum BackendScheme {
    Http,
    Https,
    Tcp,
    Tcps,
    Udp,
    Dtls,
}

impl BackendScheme {
    /// True when this is a raw L4 stream proxy (TCP/UDP/TLS/DTLS).
    ///
    /// Request-path dispatch prefers the pre-computed
    /// `DispatchKind::is_stream()`.
    #[inline]
    pub fn is_stream(&self) -> bool {
        matches!(self, Self::Tcp | Self::Tcps | Self::Udp | Self::Dtls)
    }

    /// True when this uses HTTP-family transport (HTTP/1.1, HTTP/2, HTTP/3,
    /// gRPC, WebSocket — determined per-request from `HttpFlavor`).
    #[inline]
    pub fn is_http_family(&self) -> bool {
        matches!(self, Self::Http | Self::Https)
    }

    /// True when this uses UDP transport (plaintext or DTLS).
    #[inline]
    pub fn is_udp(&self) -> bool {
        matches!(self, Self::Udp | Self::Dtls)
    }

    /// True when the backend connection uses TLS/DTLS.
    #[inline]
    pub fn is_tls_backend(&self) -> bool {
        matches!(self, Self::Https | Self::Tcps | Self::Dtls)
    }

    /// Canonical serde string for this scheme. Takes `self` by value because
    /// `BackendScheme: Copy` and clippy's `wrong-self-convention` lint flags
    /// `to_*` methods that borrow on `Copy` types.
    #[inline]
    pub fn to_scheme_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tcp => "tcp",
            Self::Tcps => "tcps",
            Self::Udp => "udp",
            Self::Dtls => "dtls",
        }
    }
}

impl std::fmt::Display for BackendScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.to_scheme_str())
    }
}

/// Per-request HTTP flavor detected from the incoming request. Only
/// meaningful when the proxy's scheme is HTTP-family (`Http` or `Https`).
///
/// Detection is purely runtime — gRPC and WebSocket are no longer pinned
/// in config. See `detect_http_flavor()` in `src/proxy/mod.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpFlavor {
    /// Regular HTTP (GET/POST/…) — anything that isn't gRPC or WebSocket.
    /// Covers HTTP/1.1, HTTP/2, and HTTP/3 bodies.
    Plain,
    /// gRPC — identified by `content-type: application/grpc[+proto|+json|...]`.
    Grpc,
    /// WebSocket upgrade — HTTP/1.1 `Connection: Upgrade` + `Upgrade: websocket`,
    /// or HTTP/2 Extended CONNECT (RFC 8441) with `:protocol=websocket`.
    WebSocket,
}

/// Client-visible HTTP wire transport that accepted a request.
///
/// Independent of [`HttpFlavor`]: an HTTP/2 native-gRPC request is
/// `Http2` + `HttpFlavor::Grpc`. Stamped once at frontend intake and never
/// derived from a client-supplied header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpWireTransport {
    /// HTTP/1.0 or HTTP/1.1 (including TLS).
    Http1,
    /// HTTP/2 over TCP (h2 or h2c), including RFC 8441 Extended CONNECT.
    Http2,
    /// HTTP/3 over QUIC.
    Http3,
}

/// Pre-computed dispatch classification for a proxy. Populated once at
/// config-load time in `GatewayConfig::resolve_dispatch_kind()` so the
/// request hot path is a single match on a 1-byte enum instead of a
/// cascade of scheme/capability checks.
///
/// Same pattern as `Proxy::resolved_tls` (cached computation, `#[serde(skip)]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DispatchKind {
    /// Plaintext HTTP family (scheme = Http). Plain flavor → reqwest; Grpc →
    /// GrpcPool h2c path; WebSocket → plaintext `ws://` upgrade.
    #[default]
    HttpPool,
    /// TLS HTTP family (scheme = Https). Plain → reqwest, Http2ConnectionPool,
    /// or Http3ConnectionPool based on the backend capability registry; Grpc →
    /// GrpcPool TLS; WebSocket → `wss://` upgrade.
    HttpsPool,
    /// Raw TCP stream proxy.
    TcpRaw,
    /// TCP + TLS stream proxy.
    TcpTls,
    /// Raw UDP stream proxy.
    UdpRaw,
    /// UDP + DTLS stream proxy.
    UdpDtls,
}

impl DispatchKind {
    #[inline]
    pub fn is_stream(&self) -> bool {
        matches!(
            self,
            Self::TcpRaw | Self::TcpTls | Self::UdpRaw | Self::UdpDtls
        )
    }

    #[inline]
    pub fn is_http_family(&self) -> bool {
        matches!(self, Self::HttpPool | Self::HttpsPool)
    }

    #[inline]
    pub fn is_tls_backend(&self) -> bool {
        matches!(self, Self::HttpsPool | Self::TcpTls | Self::UdpDtls)
    }

    #[inline]
    pub fn is_udp(&self) -> bool {
        matches!(self, Self::UdpRaw | Self::UdpDtls)
    }
}

impl From<BackendScheme> for DispatchKind {
    #[inline]
    fn from(scheme: BackendScheme) -> Self {
        match scheme {
            BackendScheme::Http => Self::HttpPool,
            BackendScheme::Https => Self::HttpsPool,
            BackendScheme::Tcp => Self::TcpRaw,
            BackendScheme::Tcps => Self::TcpTls,
            BackendScheme::Udp => Self::UdpRaw,
            BackendScheme::Dtls => Self::UdpDtls,
        }
    }
}

/// Authentication mode for a proxy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    Single,
    Multi,
}

/// Controls whether proxy responses are streamed or buffered before
/// being forwarded to the client.
///
/// - **Stream** (default): Response chunks are forwarded to the client as
///   they arrive from the backend. Lower memory usage and lower latency
///   for large responses. Incompatible with plugins that need to inspect
///   or modify the full response body — those will automatically force
///   buffering regardless of this setting.
/// - **Buffer**: The entire response body is collected in memory before
///   forwarding. Required when a plugin needs access to the complete
///   response body (e.g., response body transformation).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResponseBodyMode {
    #[default]
    Stream,
    Buffer,
}

/// Per-proxy handling of the RFC 7692 `permessage-deflate` WebSocket extension.
///
/// - **Strip** (default): the client's `Sec-WebSocket-Extensions` offer never
///   reaches the backend and no extension is negotiated end to end, so every
///   message stays inspectable by plugins that parse WebSocket frames.
/// - **Passthrough**: `permessage-deflate` offer elements reach the backend
///   unchanged and the backend's `permessage-deflate` answer reaches the
///   client unchanged, on HTTP/1.1, HTTP/2 Extended CONNECT, and HTTP/3
///   Extended CONNECT. Every other extension token is still stripped. A
///   session that actually negotiates the extension is relayed as raw bytes,
///   so config validation refuses this mode on any proxy that has a plugin
///   requiring the parsed WebSocket relay
///   ([`crate::plugins::Plugin::requires_websocket_framing`]), attached
///   directly, through a proxy group, or inherited from a global plugin.
/// - **Terminate**: the gateway negotiates `permessage-deflate` with the
///   client and with the backend independently, inflates every message before
///   the frame relay and its plugins see it, and re-deflates toward each leg
///   that negotiated compression. Decompression is bounded by the frame and
///   message ceilings (see [`crate::proxy::ws_permessage_deflate`]). Every
///   plugin stays allowed, on HTTP/1.1, HTTP/2 Extended CONNECT, and HTTP/3
///   Extended CONNECT.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WebSocketPermessageDeflate {
    #[default]
    Strip,
    Passthrough,
    Terminate,
}

impl WebSocketPermessageDeflate {
    /// Wire / SQL form (`"strip"` / `"passthrough"` / `"terminate"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strip => "strip",
            Self::Passthrough => "passthrough",
            Self::Terminate => "terminate",
        }
    }

    /// Parse the wire / SQL form. Unknown values are rejected, never defaulted.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "strip" => Some(Self::Strip),
            "passthrough" => Some(Self::Passthrough),
            "terminate" => Some(Self::Terminate),
            _ => None,
        }
    }

    pub fn is_strip(&self) -> bool {
        matches!(self, Self::Strip)
    }

    pub fn is_passthrough(&self) -> bool {
        matches!(self, Self::Passthrough)
    }

    pub fn is_terminate(&self) -> bool {
        matches!(self, Self::Terminate)
    }
}

/// Outbound PROXY protocol version written on backend TCP connects.
///
/// When set on a `tcp` / `tcps` stream proxy, Ferrum prepends a PROXY
/// protocol v2 binary header to every backend connection **before** any
/// relayed application bytes (and before backend TLS handshake when
/// originating TLS). UDP/DTLS are rejected at validation — PROXY is
/// TCP-borne. See `docs/tcp_udp_proxy.md`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendProxyProtocol {
    /// PROXY protocol v2 binary (HAProxy / AWS NLB compatible).
    V2,
}

impl BackendProxyProtocol {
    /// Wire / SQL form (`"v2"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "v2",
        }
    }

    /// Parse a stored wire / SQL value. Unknown values fail closed.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "v2" => Some(Self::V2),
            _ => None,
        }
    }
}

/// Plugin scope (global, per-proxy, or proxy-group).
///
/// - **Global**: Plugin runs on ALL proxies (unless overridden by a proxy-scoped
///   or proxy-group-scoped plugin of the same name).
/// - **Proxy**: Plugin runs on exactly ONE proxy. Requires `proxy_id` to be set.
/// - **ProxyGroup**: Plugin runs on a SUBSET of proxies. The set of proxies is
///   determined by which proxies include this plugin in their `plugins` association
///   list. `proxy_id` must be `None`. A single `ProxyGroup` plugin instance is
///   shared across all associated proxies, so stateful plugins (e.g., rate_limiting)
///   share counters across the group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PluginScope {
    Global,
    Proxy,
    #[serde(rename = "proxy_group")]
    ProxyGroup,
}

/// A proxy resource defines a route to a backend.
///
/// HTTP-family proxies route on `hosts` + `listen_path`. At least one of the two
/// must be set; if both are empty/absent the config is rejected. Stream-family
/// proxies (`tcp`/`tcps`/`udp`/`dtls`) route on `listen_port` and MUST NOT
/// set `listen_path`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Namespace this resource belongs to. Defaults to "ferrum".
    /// Used for multi-tenant resource isolation — each gateway instance
    /// loads only resources matching its configured namespace.
    #[serde(default = "default_namespace")]
    pub namespace: String,
    /// Optional list of hostnames this proxy matches on.
    /// Empty means match all hosts (catch-all).
    /// Supports exact hostnames and DNS suffix wildcard prefixes (e.g., "*.example.com").
    /// For HTTP-family proxies, either `hosts` or `listen_path` must be set
    /// (both may be set together).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Path prefix, `~regex`, or `=/exact-path` this proxy matches.
    /// - HTTP-family proxies: required UNLESS `hosts` is non-empty. When both
    ///   `hosts` is empty and this is `None`, the config is rejected — that
    ///   would be "match literally everything" and collides with every
    ///   other catch-all route.
    /// - When `None` on an HTTP proxy, the proxy matches any path under the
    ///   specified hosts. `strip_listen_path` is a no-op; `backend_path`
    ///   (if set) prepends to the forwarded path.
    /// - Stream-family proxies: MUST be `None`. Stream proxies route on
    ///   `listen_port`.
    #[serde(default)]
    pub listen_path: Option<String>,
    /// Backend wire scheme. Optional on HTTP-family proxies (defaults to
    /// `Https` during normalization if absent), REQUIRED on stream proxies.
    /// With `listen_port`, validation also rejects a missing scheme when
    /// `listen_path` is unset or a field that only stream proxies use is set.
    ///
    /// WebSocket and gRPC are no longer schemes — they are detected per-request
    /// from the incoming traffic (`HttpFlavor`). HTTP/3 is learned per backend
    /// by the capability registry when the scheme resolves to `Https`.
    #[serde(default)]
    pub backend_scheme: Option<BackendScheme>,
    /// Populated during `normalize_fields()` — O(1) dispatch target used by
    /// the request hot path. Never serialized. Same pattern as `resolved_tls`.
    #[serde(skip)]
    pub dispatch_kind: DispatchKind,
    /// Direct-backend hostname. Optional (defaults to empty) when
    /// `upstream_id` is set — the selected upstream target supplies the dial
    /// address, and the runtime already skips an empty fallback. Required and
    /// non-empty when `upstream_id` is absent.
    #[serde(default)]
    pub backend_host: String,
    /// Direct-backend port. Optional (defaults to 0) when `upstream_id` is
    /// set. Required and greater than 0 when `upstream_id` is absent.
    #[serde(default)]
    pub backend_port: u16,
    #[serde(default)]
    pub backend_path: Option<String>,
    /// When true, strip the matched `listen_path` prefix from the forwarded
    /// request path. No-op when `listen_path` is `None` (host-only proxy) —
    /// there is no prefix to strip.
    #[serde(default = "default_true")]
    pub strip_listen_path: bool,
    #[serde(default)]
    pub preserve_host_header: bool,
    /// Accept RFC 3986 `;` path parameters (matrix parameters) in request
    /// paths routed to this proxy. Default `false`: a request whose canonical
    /// path contains a `;` (literal or `%3B`) is refused with `400`
    /// (`path_parameter`) after route lookup and before any plugin runs, because
    /// backends such as Tomcat and Spring strip `;…` from every segment and
    /// would execute a different path than routing and policy evaluated
    /// (GHSA-fcqw-793q-wg5x). Set it only for backends that use matrix
    /// parameters; dot segments with parameters (`..;`) and segments empty
    /// before their `;` are still refused. HTTP-family proxies only.
    #[serde(default)]
    pub allow_path_parameters: bool,
    #[serde(default = "default_connect_timeout")]
    pub backend_connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout")]
    pub backend_read_timeout_ms: u64,
    #[serde(default = "default_write_timeout")]
    pub backend_write_timeout_ms: u64,
    /// Path to a PEM client certificate for mTLS with backend targets.
    /// Used only for direct-backend proxies (no `upstream_id`). When an upstream
    /// is referenced, the upstream's TLS config takes precedence.
    #[serde(default)]
    pub backend_tls_client_cert_path: Option<String>,
    /// Path to a PEM private key for mTLS with backend targets.
    /// Used only for direct-backend proxies (no `upstream_id`).
    #[serde(default)]
    pub backend_tls_client_key_path: Option<String>,
    /// Whether to verify the backend server's TLS certificate.
    /// Used only for direct-backend proxies (no `upstream_id`).
    #[serde(default = "default_true")]
    pub backend_tls_verify_server_cert: bool,
    /// Path to a PEM CA bundle for verifying backend server certificates.
    /// Used only for direct-backend proxies (no `upstream_id`).
    #[serde(default)]
    pub backend_tls_server_ca_cert_path: Option<String>,
    /// Resolved backend TLS config (populated during `normalize_fields()`).
    /// When the proxy references an upstream, this is the upstream's TLS config.
    /// For direct-backend proxies, this is the proxy's own TLS fields.
    /// Not serialized — derived from the upstream or proxy fields.
    #[serde(skip)]
    pub resolved_tls: BackendTlsConfig,
    /// Per-destination-port `connect_timeout_ms` overrides projected from the
    /// referenced upstream's `port_overrides` at config-resolve time. `None`
    /// when the proxy has no upstream or the upstream has no per-port
    /// overrides — the common case, so the dispatch hot path skips the lookup
    /// entirely with a single field read. Populated by
    /// `GatewayConfig::resolve_dispatch_port_overrides()` after mesh
    /// `apply_destination_rules` has written into `Upstream.port_overrides`.
    #[serde(skip)]
    pub dispatch_port_overrides: Option<HashMap<u16, ResolvedPortOverride>>,
    /// Inherited (non-`portLevelSettings`) DestinationRule
    /// `connectionPool.http` overlay, projected from
    /// `Upstream.dispatch_port_override_fallback` by
    /// `GatewayConfig::resolve_dispatch_port_overrides()`.
    ///
    /// Service-discovery upstreams use this because target ports resolve at
    /// runtime. All upstreams also use it for the subset-inheritable HTTP
    /// fields (`h2UpgradePolicy`, `maxRetries`, `http1MaxPendingRequests`,
    /// `idleTimeout`, `http2MaxRequests`, `maxConcurrentStreams`), after the
    /// selected subset has
    /// overlaid the top-level values. The
    /// HTTP-family dispatch resolvers
    /// (`resolve_effective_proxy_for_target` / `cap_proxy_retry_for_target`)
    /// fall back to this overlay when the LB-selected target port has no
    /// explicit per-port override — so an explicit `portLevelSettings` entry for
    /// that port still wins. `None` when no inherited field applies, so the hot
    /// path skips it with a single field read. `#[serde(skip)]` (derived-only) like
    /// `dispatch_port_overrides`; DB/file loaders start it `None`.
    #[serde(skip)]
    pub dispatch_port_override_fallback: Option<ResolvedPortOverride>,
    #[serde(default)]
    pub dns_override: Option<String>,
    #[serde(default)]
    pub dns_cache_ttl_seconds: Option<u64>,
    #[serde(default)]
    pub auth_mode: AuthMode,
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub plugins: Vec<PluginAssociation>,
    // Connection pooling settings (optional - override global defaults)
    // Note: pool_max_idle_per_host is intentionally global-only (FERRUM_POOL_MAX_IDLE_PER_HOST).
    // Per-proxy overrides were removed because they fragment the connection pool — different
    // values create separate reqwest::Client instances for the same backend, destroying
    // connection reuse and increasing P95 latency.
    #[serde(default)]
    pub pool_idle_timeout_seconds: Option<u64>,
    #[serde(default)]
    pub pool_enable_http_keep_alive: Option<bool>,
    #[serde(default)]
    pub pool_enable_http2: Option<bool>,
    #[serde(default)]
    pub pool_tcp_keepalive_seconds: Option<u64>,
    #[serde(default)]
    pub pool_http2_keep_alive_interval_seconds: Option<u64>,
    #[serde(default)]
    pub pool_http2_keep_alive_timeout_seconds: Option<u64>,
    // HTTP/2 flow control & performance tuning overrides
    #[serde(default)]
    pub pool_http2_initial_stream_window_size: Option<u32>,
    #[serde(default)]
    pub pool_http2_initial_connection_window_size: Option<u32>,
    #[serde(default)]
    pub pool_http2_adaptive_window: Option<bool>,
    #[serde(default)]
    pub pool_http2_max_frame_size: Option<u32>,
    #[serde(default)]
    pub pool_http2_max_concurrent_streams: Option<u32>,
    /// Per-proxy override for HTTP/3 connections per backend.
    /// When set, overrides the global `FERRUM_HTTP3_CONNECTIONS_PER_BACKEND` default.
    #[serde(default)]
    pub pool_http3_connections_per_backend: Option<usize>,
    /// Istio DestinationRule `connectionPool.http.h2UpgradePolicy`. Controls
    /// the plain-HTTPS backend HTTP/1.1-vs-HTTP/2 dispatch fork in
    /// `proxy_to_backend`: `DoNotUpgrade` forces the reqwest/H1 path even when
    /// the capability registry marks the target H2-capable; `Upgrade` prefers
    /// direct-H2 (and treats an `Unknown` capability as a hint to try H2
    /// instead of defaulting to reqwest). `Default`/`None` leaves the
    /// probe-driven behavior unchanged.
    ///
    /// **Derived-only — never an input field.** It is projected at dispatch
    /// time by `resolve_effective_proxy_for_target` from the DestinationRule
    /// `Upstream.port_overrides[port].h2_upgrade_policy` slot, exactly like
    /// `resolved_tls` / `dispatch_port_overrides`. It is `#[serde(skip)]` so
    /// the file/admin/API config surface (and the SQL/Mongo loaders, which
    /// never persist a column for it) can neither accept nor emit it — an
    /// operator value would otherwise be silently dropped on reload. The DB
    /// loaders therefore always start it at `None`. Does NOT affect gRPC
    /// (always H2) or HBONE/mesh-mTLS transport selection.
    #[serde(skip)]
    pub h2_upgrade_policy: Option<H2UpgradePolicy>,
    /// Istio DestinationRule `connectionPool.http.http1MaxPendingRequests`. The
    /// honestly reinterpreted cap on concurrent in-flight requests on the
    /// reqwest/HTTP-1.1 backend-dispatch path. Consulted by `proxy_to_backend`
    /// via [`crate::backend_pending_limit::BackendPendingLimiter`]: a request
    /// that cannot get a slot for its logical destination
    /// `(namespace, upstream/Service identity, policy port, selected subset)`
    /// lane is shed with a 503 ("upstream overflow") before backend dispatch.
    /// Does NOT gate direct-H2 / gRPC / HTTP/3 / HBONE / mesh-mTLS dispatch.
    ///
    /// **Derived-only — never an input field.** It is projected at dispatch
    /// time by `resolve_effective_proxy_for_target` from the DestinationRule
    /// `Upstream.port_overrides[port].http1_max_pending_requests` slot, exactly
    /// like `h2_upgrade_policy` / `resolved_tls` / `dispatch_port_overrides`. It
    /// is `#[serde(skip)]` so the file/admin/API config surface (and the
    /// SQL/Mongo loaders, which never persist a column for it) can neither
    /// accept nor emit it — an operator value would otherwise be silently
    /// dropped on reload. The DB loaders therefore always start it at `None`.
    #[serde(skip)]
    pub pool_http1_max_pending_requests: Option<u32>,
    /// Precomputed logical H1 pending-admission scope identity (issue #3778).
    /// Interned at config publication by
    /// [`GatewayConfig::resolve_pending_limit_scopes`] so the reqwest/H1 (and
    /// H3→plain bridge) hot path never reconstructs namespace / upstream /
    /// subset strings. Upstream-id route overrides Arc-clone the destination
    /// [`Upstream::pending_limit_scope`]; direct-backend overrides clear it.
    /// The DestinationRule policy port is appended at acquire time.
    /// `#[serde(skip)]` — derived only.
    #[serde(skip)]
    pub pending_limit_scope:
        Option<std::sync::Arc<crate::backend_pending_limit::BackendPendingScopeBase>>,
    /// Optional upstream ID for load-balanced backends.
    /// When set, overrides backend_host/backend_port with upstream target selection.
    #[serde(default)]
    pub upstream_id: Option<String>,
    /// Named subset within the upstream to route traffic to. Must reference
    /// a subset name defined in the upstream's `subsets` list. When set,
    /// the load balancer pre-filters targets to only those matching the
    /// subset's label selectors before applying the LB algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_subset: Option<String>,
    /// ID of the `ApiSpec` that created this proxy via the spec-import admin API.
    /// `None` for hand-crafted proxies. Used to scope cascading DELETE when a
    /// spec is removed. NOT loaded by the gateway runtime — admin-only metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    /// Circuit breaker configuration.
    #[serde(
        default,
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Retry configuration.
    #[serde(
        default,
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub retry: Option<RetryConfig>,
    /// Response body mode: `stream` (default) or `buffer`.
    /// Streaming forwards response chunks as they arrive from the backend.
    /// Buffering collects the entire response before forwarding. Plugins
    /// that require the full response body will force buffering regardless
    /// of this setting.
    #[serde(default)]
    pub response_body_mode: ResponseBodyMode,
    /// Listen-port identity for this proxy.
    ///
    /// - Stream family (`tcp`/`tcps`/`udp`/`dtls`): **required**. The proxy
    ///   binds this port and routes by it (not by path).
    /// - HTTP family: **optional**. When set, the proxy is port-scoped — it
    ///   only matches requests accepted on that frontend port (or the
    ///   protocol-class remap when a single HTTP/HTTPS listener port is
    ///   projected onto `FERRUM_PROXY_HTTP_PORT` / `FERRUM_PROXY_HTTPS_PORT`).
    ///   When omitted, the proxy remains port-agnostic and matches any
    ///   HTTP-family frontend (manual / non-Kubernetes default).
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Whether to terminate TLS on the gateway side for incoming TCP connections.
    /// For TCP: uses the gateway's TLS certificate for TLS termination.
    /// For UDP: uses the DTLS certificate for DTLS termination (ECDSA P-256 or P-384).
    #[serde(default)]
    pub frontend_tls: bool,
    /// When true, forward encrypted client bytes directly to the backend without
    /// terminating TLS (TCP) or DTLS (UDP). The proxy peeks at the TLS/DTLS
    /// ClientHello to extract SNI for routing and logging but never decrypts
    /// application data. Only valid for stream proxies (tcp, tcps, udp, dtls).
    /// Mutually exclusive with `frontend_tls`.
    #[serde(default)]
    pub passthrough: bool,
    /// UDP session idle timeout in seconds. After this duration of inactivity,
    /// the UDP session mapping is removed. Default: 60 seconds.
    #[serde(default = "default_udp_idle_timeout")]
    pub udp_idle_timeout_seconds: u64,
    /// Maximum allowed response amplification factor for UDP proxies.
    /// When set, backend→client datagrams share one remaining payload-byte
    /// budget per admitted client request (`payload_size * factor`, cumulative
    /// across replies). A zero-length request receives a one-byte reply
    /// allowance so it cannot black-hole the session; nonempty requests retain
    /// the exact configured payload ratio. Every response datagram consumes at
    /// least one unit of remaining budget, so a zero-length reply cannot
    /// bypass a finite factor.
    ///
    /// Unset is NOT unlimited: `normalize_fields()` projects
    /// `DEFAULT_UDP_AMPLIFICATION_FACTOR` (`8.0`) onto every UDP/DTLS proxy
    /// that leaves this `None`, whatever the configuration source, so a
    /// file-, database-, admin-API-, CP→DP-, mesh-, or Gateway-API-authored
    /// UDP proxy is never an open reflector by default. `0` is the explicit
    /// operator opt-out meaning "no limit"; it emits a startup warning on the
    /// affected listener. `None` survives normalization only for non-UDP
    /// dispatch kinds and for proxies built by internal constructors that
    /// never normalize.
    #[serde(default)]
    pub udp_max_response_amplification_factor: Option<f32>,
    /// TCP stream idle timeout in seconds. After this duration of no data
    /// transfer in either direction, the connection is closed.
    /// Per-proxy override; when `None`, uses the global `FERRUM_TCP_IDLE_TIMEOUT_SECONDS`
    /// (default: 300s / 5 min). Set to 0 to disable (rely on OS TCP timeouts only).
    #[serde(default)]
    pub tcp_idle_timeout_seconds: Option<u64>,
    /// Enable inbound PROXY protocol on this stream proxy listener. The
    /// framing depends on the scheme:
    ///
    /// - `tcp` / `tcps`: PROXY protocol v1 text or v2 binary (auto-detected),
    ///   read once at the head of each accepted connection. A connection that
    ///   does not begin with a valid header is closed immediately (fail closed).
    /// - `udp` / `dtls`: the PROXY protocol v2 DGRAM envelope, present on
    ///   **every** datagram (a session-scoped header cannot be trusted on an
    ///   unordered, lossy transport). A datagram that does not decode is
    ///   dropped; nothing is forwarded and no session is created. When
    ///   `FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET` is set, every datagram must
    ///   also carry a valid HMAC-SHA-256 tag and an authenticated freshness
    ///   record. The tag covers a versioned domain-separation prefix naming the
    ///   exact receiving listener (receive-boundary protocol, canonical bind
    ///   address, port), so a process-global secret cannot make a valid envelope
    ///   for listener A verify on listener B — for every command and family,
    ///   `LOCAL` and `AF_UNSPEC` included. The envelope's declared destination
    ///   port is also compared to this proxy's `listen_port` as defense in
    ///   depth, and a bounded per-sender replay window admits each authenticated
    ///   sequence at most once. Ferrum never emits the envelope toward the
    ///   backend; replies go back to the socket peer unwrapped.
    ///
    /// **Trust requirement**: the forwarded address is honoured only when the
    /// socket peer (the load balancer's own IP) belongs to the
    /// `FERRUM_TRUSTED_PROXIES` CIDR set. A connection from an untrusted peer
    /// on a PROXY-protocol-enabled listener is also closed (TCP) or dropped
    /// (UDP/DTLS), preventing direct-connect clients from spoofing their
    /// source IP.
    ///
    /// After a successful trusted parse, `client_ip` in the
    /// `StreamConnectionContext` (and in stream logs and authz plugins) is
    /// the forwarded source IP from the PROXY header; `direct_client_ip` is
    /// still the raw socket peer (the LB's own IP). This mirrors how
    /// `FERRUM_TRUSTED_PROXIES` + XFF work on the HTTP path.
    ///
    /// Only valid for `tcp` / `tcps` / `udp` / `dtls` stream proxies.
    /// Setting it on an HTTP-family proxy produces a validation error (use
    /// X-Forwarded-For there).
    ///
    /// Default: `false` (PROXY protocol disabled; socket peer is always used).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_proxy_protocol: Option<bool>,
    /// Opt-in outbound PROXY protocol written on backend TCP connects for this
    /// stream proxy. When set to [`BackendProxyProtocol::V2`], Ferrum prepends
    /// a PROXY v2 header carrying the trusted stream `client_ip` (and port)
    /// immediately after the backend TCP connect — before any relayed bytes
    /// and before backend TLS handshake when originating TLS. Compatible with
    /// passthrough (header precedes the client's encrypted ClientHello).
    ///
    /// Only valid for `tcp` / `tcps` stream proxies. Setting it on UDP,
    /// DTLS, or HTTP proxies produces a validation error. UDP outbound PROXY
    /// is intentionally out of scope (session semantics differ).
    ///
    /// Default: `None` (disabled — backends see the gateway egress IP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_proxy_protocol: Option<BackendProxyProtocol>,
    /// Optional VirtualService L4 (`tcp[]`/`tls[]`) match predicates evaluated
    /// from trustworthy connection / workload metadata before the stream route
    /// is selected. `None` / empty arms = port (and SNI for passthrough) alone.
    /// Compiled into [`compiled_stream_match`] during `normalize_fields`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub stream_match: Option<crate::proxy::stream_match::StreamMatchCriteria>,
    /// Hot-path compiled form of [`stream_match`]. Populated by
    /// `normalize_fields`; never serialized.
    #[serde(skip)]
    pub compiled_stream_match: Option<crate::proxy::stream_match::CompiledStreamMatch>,
    /// WebSocket relay idle timeout in seconds for upgraded sessions on this
    /// proxy. After this duration with no activity in EITHER direction (frames,
    /// including Ping/Pong, or transport bytes), the session is closed. Applies
    /// to both the frame-parsed relay and the raw tunnel-mode relay, and to
    /// H1/H2/H3 frontends.
    /// Per-proxy override; when `None`, uses the global
    /// `FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS` (default: 300s / 5 min).
    /// Set to `0` to disable only the idle bound for this proxy; the global
    /// absolute WebSocket lifetime still applies.
    ///
    /// HTTP/3 caveat: on QUIC frontends the transport-level connection idle
    /// timeout (`FERRUM_HTTP3_IDLE_TIMEOUT`, default 30s) can close an
    /// otherwise-idle H3 connection before a longer WebSocket idle timer fires.
    /// Multiplexed H3 connections with other active streams may stay open. Raise
    /// `FERRUM_HTTP3_IDLE_TIMEOUT` when isolated H3 WebSockets need a longer
    /// idle window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket_idle_timeout_seconds: Option<u64>,
    /// RFC 7692 `permessage-deflate` handling for WebSocket upgrades on this
    /// proxy: `strip` (default), `passthrough`, or `terminate`. See
    /// [`WebSocketPermessageDeflate`]. Only valid on HTTP-family proxies.
    #[serde(default, skip_serializing_if = "WebSocketPermessageDeflate::is_strip")]
    pub websocket_permessage_deflate: WebSocketPermessageDeflate,
    /// Optional list of allowed HTTP methods (e.g., ["GET", "POST"]).
    /// When `None` (default), all methods are allowed. When `Some`, requests
    /// with methods not in the list receive 405 Method Not Allowed.
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    /// Optional list of allowed WebSocket Origin values (e.g., ["https://example.com"]).
    /// When non-empty, WebSocket upgrade requests must include an Origin header
    /// matching one of these values (case-insensitive). Empty list (default) means
    /// no origin check — all origins are permitted. Entries are literal
    /// `scheme://host[:port]` origins; `*` is not a wildcard and is rejected at
    /// Admin API / `ferrum-edge validate` admission. Protects against Cross-Site
    /// WebSocket Hijacking (CSWSH) per RFC 6455 §10.2.
    #[serde(default)]
    pub allowed_ws_origins: Vec<String>,
    #[serde(default = "UtcTimestamp::now")]
    pub created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    pub updated_at: UtcTimestamp,
}

/// Links a proxy to a plugin configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginAssociation {
    pub plugin_config_id: String,
}

/// Serde member names of [`PluginAssociation`]. Stored-row readers that must
/// tolerate historical association metadata project onto exactly these.
pub const PLUGIN_ASSOCIATION_FIELDS: &[&str] = &["plugin_config_id"];

/// A consumer resource (API user).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consumer {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    pub username: String,
    /// Namespace this resource belongs to. Defaults to "ferrum".
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub custom_id: Option<String>,
    #[serde(default)]
    pub credentials: HashMap<String, serde_json::Value>,
    /// ACL group memberships. A consumer can belong to multiple groups, and the
    /// `access_control` plugin can allow/deny by group instead of (or in
    /// addition to) individual consumer usernames.
    #[serde(default)]
    pub acl_groups: Vec<String>,
    #[serde(default = "UtcTimestamp::now")]
    pub created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    pub updated_at: UtcTimestamp,
}

/// A plugin configuration resource.
///
/// Deserialized through [`PluginConfigWire`], which records whether `config`
/// was present so an omitted `config` can take the documented default (see
/// [`PluginConfig::config`]). The field-level deserialization attributes below
/// mirror the wire struct's (serde ignores them under `from`); keep the two in
/// step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, from = "PluginConfigWire")]
pub struct PluginConfig {
    /// Operator metadata, independent of routing, credentials and API-spec ownership.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub id: String,
    pub plugin_name: String,
    /// Namespace this resource belongs to. Defaults to "ferrum".
    #[serde(default = "default_namespace")]
    pub namespace: String,
    /// Plugin-specific configuration.
    ///
    /// An omitted `config` is the empty object `{}`, the documented OpenAPI
    /// default (#7745), except for the plugins in
    /// [`PLUGINS_REQUIRING_EXPLICIT_CONFIG`], whose schema requires the field:
    /// for them an omission stays `null` and is refused while enabled, exactly
    /// as before. An explicit JSON `null` is always kept as `null`, so stored
    /// rows and bodies that carry `null` load and admit as before.
    pub config: serde_json::Value,
    pub scope: PluginScope,
    #[serde(default)]
    pub proxy_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional execution priority override. When set, replaces the plugin's
    /// built-in priority constant. Lower values execute first. Useful when
    /// multiple instances of the same plugin type are attached to a proxy
    /// (e.g., two `http_logging` instances for different log destinations)
    /// and you need to control their relative execution order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_override: Option<u16>,
    /// Optional declarative execution trigger for this one instance.
    ///
    /// `None` (the default) preserves the historical behavior exactly: the
    /// instance runs whenever scope merge, protocol filtering, and priority say
    /// it should. When set, the compiled predicate tree decides — once per
    /// request/connection — whether this instance's hooks run at all. Patterns
    /// are compiled and validated at config load / admin write / plugin-cache
    /// publication; the request path only walks precompiled matchers.
    ///
    /// See [`crate::config::plugin_trigger`] and
    /// `docs/plugin_execution_order.md` for the phase model and the
    /// fail-closed composition rules.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    pub trigger: Option<PluginTrigger>,
    /// ID of the `ApiSpec` that created this plugin config via the spec-import admin API.
    /// `None` for hand-crafted plugin configs. Used to scope cascading DELETE when a
    /// spec is removed. NOT loaded by the gateway runtime — admin-only metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_id: Option<String>,
    #[serde(default = "UtcTimestamp::now")]
    pub created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    pub updated_at: UtcTimestamp,
}

/// Built-in plugins whose OpenAPI `PluginConfigBase` branch declares `config`
/// required while enabled. An omitted `config` is not defaulted to `{}` for
/// them: several accept `{}` with a consequential meaning (an empty
/// `request_termination` config answers every request with `503`; an empty
/// `mesh_outbound_registry` admits no egress destination), so an accidental
/// omission must keep being refused rather than silently enable that default. Pinned to `openapi.yaml` by
/// `omitted_plugin_config_is_the_documented_empty_object`.
pub const PLUGINS_REQUIRING_EXPLICIT_CONFIG: &[&str] = &[
    "a2a_gateway",
    "access_control",
    "ai_federation",
    "ai_prompt_compressor",
    "ai_rate_limiter",
    "ai_request_guard",
    "ai_response_guard",
    "ai_semantic_firewall",
    "ai_stream_router",
    "ai_tool_governor",
    "ai_transcript_audit",
    "api_chargeback",
    "api_chargeback_sink",
    "body_validator",
    "bot_detection",
    "correlation_id",
    "cors",
    "fault_injection",
    "geo_restriction",
    "graphql",
    "grpc_deadline",
    "grpc_method_router",
    "hmac_auth",
    "http_logging",
    "ip_restriction",
    "jwks_auth",
    "kafka_logging",
    "ldap_auth",
    "load_testing",
    "loki_logging",
    "mcp_gateway",
    "mesh_outbound_registry",
    "mesh_route_dispatch",
    "oauth2_introspection",
    "oidc_relying_party",
    "opa",
    "openapi_validator",
    "proxy_alerts",
    "rate_limiting",
    "request_mirror",
    "request_size_limiting",
    "request_termination",
    "request_transformer",
    "response_mock",
    "response_size_limiting",
    "response_transformer",
    "security_headers",
    "serverless_function",
    "spec_expose",
    "statsd_logging",
    "tcp_connection_throttle",
    "tcp_logging",
    "transaction_log_schema",
    "udp_logging",
    "udp_rate_limiting",
    "ws_logging",
    "ws_message_size_limiting",
];

/// The wire shape of [`PluginConfig`]: identical fields and defaults, except
/// that `config` records presence so [`From`] can apply the omitted-config
/// default per plugin.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginConfigWire {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    id: String,
    plugin_name: String,
    #[serde(default = "default_namespace")]
    namespace: String,
    /// `None` when the field is absent; `Some(Value::Null)` for an explicit
    /// `null`.
    #[serde(default, deserialize_with = "deserialize_present_value")]
    config: Option<serde_json::Value>,
    scope: PluginScope,
    #[serde(default)]
    proxy_id: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    priority_override: Option<u16>,
    #[serde(
        default,
        deserialize_with = "crate::util::json_object::deserialize_optional_object"
    )]
    trigger: Option<PluginTrigger>,
    #[serde(default)]
    api_spec_id: Option<String>,
    #[serde(default = "UtcTimestamp::now")]
    created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    updated_at: UtcTimestamp,
}

/// Deserialize a present field, keeping an explicit JSON `null` as
/// `Some(Value::Null)` (a plain `Option<Value>` would fold it into `None`).
fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

impl From<PluginConfigWire> for PluginConfig {
    fn from(wire: PluginConfigWire) -> Self {
        let config = wire.config.unwrap_or_else(|| {
            if PLUGINS_REQUIRING_EXPLICIT_CONFIG.contains(&wire.plugin_name.as_str()) {
                serde_json::Value::Null
            } else {
                serde_json::Value::Object(serde_json::Map::new())
            }
        });
        Self {
            labels: wire.labels,
            id: wire.id,
            plugin_name: wire.plugin_name,
            namespace: wire.namespace,
            config,
            scope: wire.scope,
            proxy_id: wire.proxy_id,
            enabled: wire.enabled,
            priority_override: wire.priority_override,
            trigger: wire.trigger,
            api_spec_id: wire.api_spec_id,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        }
    }
}

/// Wire format of the stored OpenAPI / Swagger spec document.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SpecFormat {
    Json,
    Yaml,
}

/// An ingested OpenAPI / Swagger spec — admin-only metadata.
///
/// # Hot-path isolation
///
/// `ApiSpec` is intentionally absent from [`GatewayConfig`] and from every
/// polling / gRPC-distribution path. The gateway runtime never reads this
/// table; it is used exclusively by the admin API for spec storage and
/// resource generation. Do NOT add it to `db_loader.rs`, any `IncrementalResult`
/// variant, or the CP broadcast channel.
///
/// # Storage
///
/// `spec_content` holds the **gzip-compressed** original document. The
/// uncompressed size and a SHA-256 hex digest of the uncompressed bytes are
/// stored alongside for integrity verification and size reporting without
/// requiring decompression. See [`crate::admin::spec_codec`] for the
/// compression + hashing helpers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSpec {
    #[serde(default)]
    pub id: String,
    /// Namespace this resource belongs to. Defaults to "ferrum".
    #[serde(default = "default_namespace")]
    pub namespace: String,
    /// ID of the proxy created from this spec.
    pub proxy_id: String,
    /// OpenAPI / Swagger schema version string, e.g. `"2.0"`, `"3.0.3"`, `"3.1.0"`.
    pub spec_version: String,
    /// Original document format (JSON or YAML).
    pub spec_format: SpecFormat,
    /// Gzip-compressed spec document bytes.
    pub spec_content: Vec<u8>,
    /// Content encoding — always `"gzip"` for v1.
    pub content_encoding: String,
    /// Size of the spec document before compression, in bytes.
    pub uncompressed_size: u64,
    /// Lowercase hex SHA-256 digest of the **uncompressed** spec bytes.
    pub content_hash: String,
    /// Human-readable title from the spec's `info.title` field, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Version string from the spec's `info.version` field, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info_version: Option<String>,
    /// `info.description` from the spec, truncated to 4096 bytes at a UTF-8 boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `info.contact.name` from the spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_name: Option<String>,
    /// `info.contact.email` from the spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    /// `info.license.name` from the spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_name: Option<String>,
    /// `info.license.identifier` (3.1+) or `info.license.url` fallback, or None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_identifier: Option<String>,
    /// Top-level `tags[].name` entries, de-duplicated and sorted.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Server URLs: `servers[].url` for 3.x; constructed from `schemes + host + basePath` for 2.0.
    #[serde(default)]
    pub server_urls: Vec<String>,
    /// Count of HTTP method entries (`get`/`post`/`put`/`delete`/`options`/`head`/`patch`/`trace`)
    /// across all `paths.*` entries.
    #[serde(default)]
    pub operation_count: u32,
    /// SHA-256 hex of the serialised bundle resources (proxy + upstream + plugins), excluding
    /// metadata timestamps. Used to short-circuit idempotent PUT writes.
    #[serde(default)]
    pub resource_hash: String,
    /// Gzip-compressed immutable external-`$ref` admission snapshot bytes.
    /// Present when external-ref resolution was enabled for this import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref_snapshot: Option<Vec<u8>>,
    /// Aggregate digest of the external-`$ref` admission snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref_digest: Option<String>,
    #[serde(default = "UtcTimestamp::now")]
    pub created_at: UtcTimestamp,
    #[serde(default = "UtcTimestamp::now")]
    pub updated_at: UtcTimestamp,
}

/// Full gateway configuration snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Configuration schema version.
    pub version: String,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub consumers: Vec<Consumer>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub plugin_configs: Vec<PluginConfig>,
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub upstreams: Vec<Upstream>,
    #[serde(default = "UtcTimestamp::now")]
    pub loaded_at: UtcTimestamp,
    /// All distinct namespaces discovered at config load time (before namespace
    /// filtering). Populated by file mode so `GET /namespaces` can return all
    /// namespaces even though the in-memory config only holds one namespace's
    /// resources. DB-backed modes use `list_namespaces()` instead.
    #[serde(default)]
    pub known_namespaces: Vec<String>,
    /// Optional proxy frontend TLS certificate source delivered with the
    /// namespace-scoped gateway config. Kubernetes Gateway listeners populate
    /// this from `certificateRefs` as `k8s://<namespace>/<secret>#tls.crt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontend_tls_cert_path: Option<String>,
    /// Optional proxy frontend TLS private-key source paired with
    /// `frontend_tls_cert_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontend_tls_key_path: Option<String>,
    /// Namespace of the Gateway that materialized `frontend_tls_*`.
    ///
    /// The Secret itself can be cross-namespace when authorized by
    /// ReferenceGrant, so CP/DP namespace filtering must use this owner
    /// namespace instead of inferring ownership from a `k8s://secret-ns/...`
    /// source URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontend_tls_source_namespace: Option<String>,
    /// Every Gateway-managed frontend TLS certificate, keyed by owning
    /// **listener** identity (issues #3267 / #3268).
    ///
    /// This is deliberately NOT a per-namespace singleton: one listener may
    /// carry several `certificateRefs`, and several Gateways in one namespace
    /// may each own their own certificate. A multi-namespace CP keeps every
    /// namespace's entries here; the per-DP namespace filter retains only the
    /// subscribing namespace's entries and projects the deterministic default
    /// one into `frontend_tls_*` (which stays the fallback certificate served
    /// when a ClientHello carries no usable SNI).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub frontend_tls_certificate_sources: Vec<FrontendTlsCertificateSource>,
    /// Gateway-consumable mesh trust material delivered by CPs to DPs.
    ///
    /// This mirrors the mesh config trust-bundle shape, but sits at the
    /// gateway config top level so non-mesh gateway DPs can verify mesh peer
    /// certificates without loading the entire mesh model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub trust_bundles: Option<Box<crate::modes::mesh::config::TrustBundleSet>>,
    /// Namespace-keyed gateway trust-bundle resources loaded from the
    /// authoritative configuration store (issue #3727).
    ///
    /// DERIVED, CONTROL-PLANE-IN-MEMORY ONLY: `#[serde(skip)]`, exactly like
    /// `mesh_revision`. It must never ride the ConfigSync `config_json`
    /// wire — both peers are `deny_unknown_fields`, and more importantly a
    /// multi-namespace CP holds EVERY served namespace's trust material here.
    /// Publication is per-subscriber through the `trust_bundles_json` side
    /// channel, which carries at most the subscribing namespace's own record;
    /// see `CpGrpcServer::filter_config_to_namespace_for_scope`.
    ///
    /// At most one record per namespace (the store enforces it with the
    /// namespace primary key / `_id`), kept sorted by namespace so snapshot
    /// comparisons and checksums are stable.
    #[serde(skip)]
    pub gateway_trust_bundles: Vec<crate::config::gateway_trust::GatewayTrustBundleRecord>,
    /// Enabled plugin configs a serving-mode full load quarantined because the
    /// shared plugin-construction gate refused them (issue #4526).
    ///
    /// DERIVED, PROCESS-LOCAL ONLY: `#[serde(skip)]`. It is never persisted and
    /// never rides the ConfigSync `config_json` wire — both peers are
    /// `deny_unknown_fields`. CP loads never quarantine, so a broadcast
    /// snapshot is always empty here; only `FullConfigLoadPurpose::Runtime`
    /// loads populate it, so `database` mode can still reach its admin listener
    /// with the offending plugin omitted and the row repairable in-band.
    ///
    /// Each entry is the same operator-facing message the admin API returns for
    /// a rejected `POST /plugins`, prefixed with the plugin name and config id.
    #[serde(skip)]
    pub quarantined_plugin_configs: Vec<String>,
    /// Consumer `jwt` secrets a full load stripped from credentials quarantined
    /// for sharing, including other rotation keys
    /// (namespace-bound digests, never the secret).
    ///
    /// DERIVED, PROCESS-LOCAL ONLY: `#[serde(skip)]`, never persisted and
    /// never on the ConfigSync wire. The SQL/Mongo full loaders fill it so the
    /// serving `ProxyState` can seed its shared-secret history from a snapshot
    /// that reaches it already stripped; `ProxyState` takes it on construction
    /// and on every accepted swap.
    #[serde(skip)]
    pub quarantined_jwt_shared_secrets: JwtSharedSecretRecords,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub mesh: Option<Box<crate::modes::mesh::config::MeshConfig>>,
    /// `(namespace, listen_port)` pairs whose Gateway API listener terminates
    /// TLS on the frontend.
    ///
    /// An HTTP-family proxy whose `(namespace, listen_port)` is in this set
    /// matches TLS frontends; any other port-scoped HTTP proxy matches
    /// plaintext frontends. Empty for non-Kubernetes / manually authored
    /// configs.
    ///
    /// The key is **namespace-qualified on purpose**: two namespaces may each
    /// own a `:443` listener, one terminating and one not, and a bare port set
    /// would let either one silently reclassify the other's routes. The router
    /// resolves the class once per candidate at route-table build time, so this
    /// set is never consulted on the request path.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub http_tls_listen_ports: BTreeSet<(String, u16)>,
    /// `(namespace, listen_port)` pairs whose terminating TCP/TLS stream
    /// listener disables HTTP ALPN advertisement (populated for Gateway API
    /// `TLSRoute` Terminate listeners so arbitrary non-HTTP protocols over TLS
    /// succeed without depending on proxy ID naming conventions).
    ///
    /// Empty for non-Kubernetes / manually authored configs so pre-existing
    /// native/mesh terminating TCP listeners preserve their exact ALPN list.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub stream_tls_alpn_disabled_ports: BTreeSet<(String, u16)>,
    /// Authoritative mesh config revision for this snapshot (issue #2473).
    ///
    /// DERIVED, CP-in-memory only: `#[serde(skip)]`, so it never rides the
    /// ConfigSync `config_json` wire (which is `deny_unknown_fields` on both
    /// peers) and cannot break a mixed-patch CP/DP rollout. The mesh CP stamps
    /// it from the durable `config_changes` sequence on every accepted full
    /// load and delta, and `MeshSlice::from_gateway_config` copies it onto the
    /// slice, which IS the wire contract the mesh data plane orders by.
    ///
    /// `None` means "this snapshot came from an authority with no shared
    /// monotonic sequence" (K8s CRD controller, file source, tests); slices
    /// built from it carry no revision and the DP gate stays inert unless it
    /// has already accepted a revisioned slice.
    #[serde(skip)]
    pub mesh_revision: Option<crate::modes::mesh::revision::MeshConfigRevision>,
    /// Desired NodeWaypoint UDP/DTLS Service-path steering destinations
    /// derived during mesh materialization (issue #3286).
    ///
    /// Runtime-only (`serde(skip)`): never operator input and never on the
    /// ConfigSync `config_json` wire. Preparation attaches this metadata
    /// without publishing the live datapath. `StreamListenerManager` publishes
    /// only the subset whose UDP/DTLS listeners are actually bound on the
    /// accepted serving generation, so a rejected or merely inspected
    /// candidate cannot change steering, and a destination is never marked
    /// without a serving socket.
    #[serde(skip)]
    pub node_waypoint_udp_steer_destinations: Vec<crate::capture::NodeWaypointUdpSteerDestination>,
    /// Exact NodeWaypoint UDP/DTLS destination routes derived during mesh
    /// materialization (issue #3861).
    ///
    /// Runtime-only (`serde(skip)`), same contract as
    /// [`Self::node_waypoint_udp_steer_destinations`]: never operator input and
    /// never on the ConfigSync `config_json` wire. Each entry binds one
    /// canonical `(local destination IP, listen port)` to the generated
    /// `__mesh-nw-udp-*` listener proxy that exclusively owns it. Several
    /// Services may share one numeric port; the shared datagram listener
    /// selects the owning route from the kernel-reported local destination
    /// before any session, plugin, backend or accounting work happens.
    /// `StreamListenerManager` publishes only the routes whose listener is
    /// actually bound on the accepted serving generation.
    #[serde(skip)]
    pub node_waypoint_udp_destination_routes:
        Vec<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRoute>,
    /// Kubernetes mesh-overlay ownership marker (issue #2452).
    ///
    /// DERIVED, CP-in-memory only (`#[serde(skip)]`, same contract as
    /// [`Self::mesh_revision`]): it never rides the ConfigSync `config_json`
    /// wire, is never persisted, and defaults to
    /// [`K8sMeshOverlay::NoAuthority`] for every snapshot that did not come
    /// from a Kubernetes translation.
    ///
    /// It is the SOURCE-LAYER marker that makes [`Self::mesh`] decomposable.
    /// The invariant it asserts is:
    ///
    /// * [`K8sMeshOverlay::NoAuthority`] — Kubernetes owns none of `mesh`;
    ///   every object there belongs to some other source.
    /// * [`K8sMeshOverlay::Authoritative`] — `mesh` is
    ///   `base_mesh` (everything owned by native / file / xDS or another
    ///   non-Kubernetes source; CP database snapshots never carry `mesh`)
    ///   with the Kubernetes overlay layered on top. Retaining the base layer
    ///   verbatim is what lets an authoritatively empty Kubernetes snapshot
    ///   withdraw exactly its own objects — including objects sharing a
    ///   namespace, a kind, or even a name with another source's — and restore
    ///   a base object the overlay had been shadowing.
    ///
    /// A Kubernetes translation carries `Authoritative { base_mesh: None }`:
    /// its `mesh` is Kubernetes-owned in its entirety, which is the same
    /// invariant with an empty base.
    ///
    /// Retaining the base costs a second copy of the NON-Kubernetes mesh on
    /// the control plane only. It is `None` on every data plane (no Kubernetes
    /// overlay) and on the usual control plane too, because CP database
    /// snapshots carry no `mesh` of their own; it is non-empty only where an
    /// operator genuinely runs a second mesh source alongside the Kubernetes
    /// controller. Nothing on the request path reads it.
    #[serde(skip)]
    pub k8s_mesh_overlay: K8sMeshOverlay,
    /// The Gateway API `ReferenceGrant`s of a Kubernetes translation, and the
    /// generated resources that depend on one.
    ///
    /// Only a translation carries a record, including the one the control
    /// plane keeps as its last accepted Kubernetes overlay: a namespace held
    /// on that overlay has the grants behind its resources checked again. It
    /// is never composed into the served configuration, filtered to a
    /// namespace, or sent to a data plane.
    #[serde(skip)]
    pub k8s_granted_references: crate::config_sources::k8s::K8sGrantedReferences,
    /// What mesh slices carry instead of this configuration's own mesh block
    /// and VirtualService and Service-attached routes.
    ///
    /// A mesh data plane accepts one content per [`Self::mesh_revision`]. While
    /// Kubernetes has not confirmed a newer revision, changed content cannot be
    /// sent to it, so the control plane keeps the content it last published
    /// here and every slice is built from that. The rest of the snapshot stays
    /// one consistent translation, and data planes that are not part of the
    /// mesh receive it without waiting.
    ///
    /// Only `mesh`, `k8s_mesh_overlay`, `proxies`, `upstreams` and
    /// `plugin_configs` of the held configuration are used. `None` when slices
    /// carry the current content, which is always the case outside a control
    /// plane with the Kubernetes controller. Never filtered to a namespace as
    /// it is, persisted, or sent to a data plane.
    #[serde(skip)]
    pub k8s_mesh_slice_source: Option<Arc<GatewayConfig>>,
    /// Process-local MMDB validation generation ID committed for this candidate
    /// config, if any. Lets rejection / no-op / topology-fence cleanup discard
    /// only *this* candidate's unclaimed handoff without disturbing a newer
    /// concurrent candidate's generation.
    #[doc(hidden)]
    #[serde(skip)]
    pub validated_country_mmdb_generation: Option<u64>,
    /// Process-local record of `plugin_configs` exactly as the source
    /// delivered them, before a DP-local decoration (the gateway SVID's
    /// managed `workload_metrics` injection) changed the list. Incremental
    /// applies merge a delta onto this list and decorate again, so a
    /// delta-built document matches a full snapshot of the same source state
    /// (issue #7571). `None` when nothing was decorated. Never on the wire.
    #[doc(hidden)]
    #[serde(skip)]
    pub plugin_configs_before_local_injection: Option<Arc<Vec<PluginConfig>>>,
}

/// Whether a Kubernetes config source claims authority over mesh state, and —
/// on a composed snapshot — what lies underneath its overlay.
///
/// The distinction this type encodes is load-bearing (issue #2452): before it
/// existed, a managed-but-empty Kubernetes snapshot and "no Kubernetes mesh
/// source at all" were both represented as `GatewayConfig.mesh == None`, so
/// deleting the last mesh-contributing Kubernetes object left the previously
/// published mesh live forever.
///
/// Authority is a property of the controller's **configuration** (which kinds
/// it watches), never of the current snapshot's contents — otherwise deleting
/// the last object would revoke the very authority needed to withdraw it.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum K8sMeshOverlay {
    /// This source supplies no mesh overlay and owns no mesh objects. A merge
    /// leaves mesh state owned by other sources exactly as it found it.
    #[default]
    NoAuthority,
    /// Kubernetes authoritatively owns the mesh objects layered on top of
    /// `base_mesh`.
    Authoritative {
        /// The mesh layer owned by every NON-Kubernetes source, kept verbatim
        /// so the composed view can be rebuilt from scratch on each publish.
        ///
        /// `None` on a raw Kubernetes translation (nothing underneath) and on
        /// a composed snapshot whose other sources contribute nothing.
        base_mesh: Option<Box<crate::modes::mesh::config::MeshConfig>>,
    },
}

impl K8sMeshOverlay {
    /// The marker a Kubernetes translation carries: authoritative, with no
    /// base layer underneath it yet.
    pub fn authoritative_translation() -> Self {
        Self::Authoritative { base_mesh: None }
    }

    /// `true` when Kubernetes owns mesh objects here and may withdraw them.
    pub fn is_authoritative(&self) -> bool {
        matches!(self, Self::Authoritative { .. })
    }

    /// The non-Kubernetes mesh layer underneath a Kubernetes overlay.
    ///
    /// `None` both when there is no Kubernetes overlay at all and when the
    /// overlay sits on an empty base; callers distinguish those with
    /// [`Self::is_authoritative`].
    pub fn base_mesh(&self) -> Option<&crate::modes::mesh::config::MeshConfig> {
        match self {
            Self::NoAuthority => None,
            Self::Authoritative { base_mesh } => base_mesh.as_deref(),
        }
    }
}

/// One Gateway-listener-owned frontend TLS certificate.
///
/// Identity is `(serving namespace, serialized owner, listener, cert_path)`.
/// Gateway owners retain their resource name; ListenerSet owners are encoded
/// as `ListenerSet:<resource namespace>:<resource name>`. Kubernetes Namespace
/// and Object names cannot contain `:`, so this is injective and cannot
/// collide with a Gateway resource name. The serving **Gateway** namespace is
/// what CP/DP tenancy filters on — the Secret itself may live in another
/// namespace when a ReferenceGrant authorizes it, so the `k8s://secret-ns/...`
/// source URI must never be read as ownership.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FrontendTlsCertificateSource {
    /// Owning Gateway namespace.
    pub namespace: String,
    /// Serialized owning Gateway or ListenerSet identity.
    #[serde(default)]
    pub gateway: String,
    /// Owning listener name.
    #[serde(default)]
    pub listener: String,
    /// The listener `hostname`, ASCII-lowercased. `None` is a catch-all
    /// listener, which contributes SNI names from the certificate itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub cert_path: String,
    pub key_path: String,
    /// Whether this is the deterministic fallback certificate for its
    /// namespace — the one served when a ClientHello carries no SNI, or an SNI
    /// no certificate covers.
    #[serde(default)]
    pub default_certificate: bool,
}

impl FrontendTlsCertificateSource {
    /// `serving-namespace/serialized-owner/listener` — public Kubernetes
    /// metadata, safe to put in diagnostics. Never derived from certificate or
    /// key material.
    pub fn listener_identity(&self) -> String {
        format!("{}/{}/{}", self.namespace, self.gateway, self.listener)
    }
}

/// Upper bound on Gateway-delivered frontend TLS certificates per serving
/// namespace in one snapshot.
///
/// The data plane materializes every entry into a resident rustls
/// `CertifiedKey` and an SNI index, so the set has to be bounded by config
/// admission rather than by cluster size. Translation drops the excess with a
/// field-specific warning and leaves those listeners unserved (fail closed).
pub const MAX_FRONTEND_TLS_CERTIFICATE_SOURCES: usize = 256;

/// The current config schema version. Increment this when adding config migrations.
pub const CURRENT_CONFIG_VERSION: &str = "1";

/// The default namespace for all resources when `FERRUM_NAMESPACE` is unset.
pub const DEFAULT_NAMESPACE: &str = "ferrum";

/// Maximum length for namespace identifiers.
pub const MAX_NAMESPACE_LENGTH: usize = 254;

/// Default namespace value for serde deserialization.
pub fn default_namespace() -> String {
    DEFAULT_NAMESPACE.to_string()
}

/// Validate a namespace string. Same rules as resource IDs.
pub fn validate_namespace(ns: &str) -> Result<(), String> {
    if ns.is_empty() {
        return Err("namespace must not be empty".to_string());
    }
    if ns.len() > MAX_NAMESPACE_LENGTH {
        return Err(format!(
            "namespace must be at most {} characters, got {}",
            MAX_NAMESPACE_LENGTH,
            ns.len()
        ));
    }
    if !ID_REGEX.is_match(ns) {
        return Err(format!(
            "namespace {:?} is invalid: must start with alphanumeric and contain only \
             alphanumeric, dots, underscores, or hyphens",
            ns
        ));
    }
    Ok(())
}

/// Parse a backend host as a literal IP, stripping URI brackets first.
///
/// `build_backend_url_with_target` preserves bracketed IPv6 literals
/// (`[fd00:ec2::254]`) and the runtime dial paths strip the brackets before
/// screening, so config/admin/API-spec admission must do the same — otherwise a
/// bracketed denied literal parses as a non-IP here and is admitted, only to be
/// blocked later at dispatch.
pub(crate) fn egress_literal_ip(host: &str) -> Option<std::net::IpAddr> {
    // The URL authority ends at the first '/', '?', or '#' — or '\' for the
    // special http/https schemes our backend URLs use, which the WHATWG parser
    // folds to '/'. Everything from that terminator on is path/query/fragment,
    // NOT the dialed host: `169.254.169.254/@evil` and `169.254.169.254\@evil`
    // both dial 169.254.169.254 (the '@' is in the PATH, not userinfo). Truncate
    // to the authority FIRST so the userinfo split below cannot reach past the
    // authority into the path and screen the wrong host. (ASCII tab/newline/CR
    // are stripped by the parser before parsing but are never authority
    // terminators, so scanning the raw string here still finds the first real
    // terminator.)
    let authority = match host.find(['/', '?', '#', '\\']) {
        Some(i) => &host[..i],
        None => host,
    };
    // Within the authority, the parser treats the substring after the LAST '@'
    // as the host (any userinfo precedes it), so `allowed@169.254.169.254` is
    // dialed as `169.254.169.254`. A real host never contains '@', so screening
    // only the post-'@' part just narrows malicious input — otherwise the literal
    // slips through the resolver behind userinfo.
    let host = authority.rsplit('@').next().unwrap_or(authority);

    // Canonical literal first (also covers bracketed IPv6).
    if let Some(ip) = stream_literal_ip(host) {
        return Some(ip);
    }

    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);

    // Match the URL parser's host-literal handling before deciding this is a DNS
    // hostname. The HTTP client stack (reqwest, the H2/gRPC/H3 pools, kafka broker
    // dials) parses authorities through `url`/getaddrinfo, which accept
    // non-canonical IPv4 literal forms (a 32-bit decimal, hex, or octal-component
    // address) and canonicalize them to an IPv4 address, skipping the
    // DnsCacheResolver. The URL parser also STRIPS ASCII tab/newline/CR from the
    // authority before parsing, so `169.254.169.\n254` (and a control-split IPv6
    // such as `fd00:ec2::\n254`) canonicalizes to a literal at dispatch; replicate
    // that strip here, then re-check `IpAddr::parse` so a control-stripped
    // canonical literal is still caught. Stream (`tcp`/`udp`/`dtls`) backends
    // resolve through `DnsCache::resolve` instead and must use
    // [`stream_literal_ip`].
    let stripped;
    let cleaned = if bare.contains(['\t', '\n', '\r']) {
        stripped = bare.replace(['\t', '\n', '\r'], "");
        if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
            return Some(ip);
        }
        stripped.as_str()
    } else {
        bare
    };

    // Hot-path guard: skip the allocating URL/IDNA parse only for an ordinary
    // ASCII hostname — all-ASCII, NO percent-encoding, AND not beginning with an
    // ASCII digit. Each excluded form is one the URL parser can still resolve to
    // an IPv4 literal, so it must NOT be skipped:
    //  - canonical literals (incl. IPv6) were already handled by `IpAddr::parse`;
    //  - a non-canonical IPv4 spelling (decimal/hex/octal) begins with a digit;
    //  - a NON-ASCII host may be an IDNA/UTS-46 form (e.g. fullwidth digits
    //    `１６９。２５４。１６９。２５４`) the parser maps to an IP;
    //  - a '%'-containing host may percent-DECODE to a digit-leading literal
    //    (`%31%36%39.%32%35%34.%31%36%39.%32%35%34` → `169.254.169.254`), which
    //    the URL parser decodes before IPv4 parsing.
    // For plain ASCII with none of those, the parser's IPv4 path requires the
    // first authority label to parse as a number, which can only start with a
    // digit — so an ASCII, '%'-free, non-digit-leading host is never a literal.
    // This keeps hostname-backed dispatch on the request path allocation-free.
    if cleaned.is_ascii()
        && !cleaned.contains('%')
        && !cleaned
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit())
    {
        return None;
    }

    match url::Host::parse(cleaned).ok()? {
        url::Host::Ipv4(ip) => Some(std::net::IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(std::net::IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    }
}

/// Canonical-literal-only screen (bracket strip + `IpAddr::parse`) for **stream**
/// (`tcp`/`udp`/`dtls`) backends. Their dial path resolves through
/// `DnsCache::resolve`, whose literal fast path is `IpAddr::parse` and which
/// otherwise performs real DNS and then policy-screens the *resolved* address. A
/// non-canonical numeric host (e.g. a service legitimately named `111`) is a DNS
/// NAME on that path, not the URL-canonicalized literal `0.0.0.111`, so it must
/// NOT be canonicalized here — doing so would wrongly reject it at admission even
/// though the stream path would resolve and policy-check the real DNS result. The
/// URL-canonicalizing sibling [`egress_literal_ip`] is for HTTP/URL-dispatched
/// backends.
pub(crate) fn stream_literal_ip(host: &str) -> Option<std::net::IpAddr> {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<std::net::IpAddr>()
        .ok()
}

/// Auto-anchor a regex listen_path pattern for full-path matching.
///
/// Wraps the operator pattern in a non-capturing group and anchors the group,
/// ensuring alternation and other top-level regex operators still apply to the
/// full request path. Operators who need prefix-style matching can end their
/// pattern with `.*` to opt out of strict suffix matching.
pub fn anchor_regex_pattern(pattern: &str) -> String {
    let mut core = pattern;
    if let Some(stripped) = core.strip_prefix('^') {
        core = stripped;
    }
    if has_unescaped_trailing_dollar(core) {
        core = &core[..core.len() - 1];
    }
    let wrapped = format!("^(?:{})$", core);
    // In verbose mode `(?x)`, a trailing `#` line comment in the operator
    // pattern (e.g. `~(?x)/foo$ # exact route`) swallows the closing `)$` we
    // append, leaving the non-capturing group unclosed so the regex no longer
    // compiles. Only when the plain wrap fails to compile AND terminating the
    // comment with a newline before the close makes it compile do we use the
    // newline form. Non-verbose patterns always compile plainly, so they never
    // get the newline (which would otherwise be a literal `\n` that breaks
    // matching). A genuinely invalid pattern still fails both and is rejected
    // by the caller's compile check.
    //
    // A parse answers that; compiling here would only repeat the work of the
    // caller's own (budgeted) compile.
    if !config_pattern::parses(&wrapped) {
        let newline_wrapped = format!("^(?:{}\n)$", core);
        if config_pattern::parses(&newline_wrapped) {
            return newline_wrapped;
        }
    }
    wrapped
}

fn has_unescaped_trailing_dollar(pattern: &str) -> bool {
    let Some(before_dollar) = pattern.strip_suffix('$') else {
        return false;
    };

    let escaping_backslashes = before_dollar
        .as_bytes()
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'\\')
        .count();
    escaping_backslashes % 2 == 0
}

/// Why a configured `listen_path` is not already a canonical policy path, or
/// `None` when it is usable as written.
///
/// Route lookup runs on the canonical request path
/// (`crate::policy_path::canonicalize_request_path`), so a `listen_path` that
/// is not itself canonical can never match: either the runtime would reject
/// every request that spelled it that way (`/api%2Fadmin`, an encoded
/// separator) or the runtime path would canonicalize to different bytes
/// (`/%61dmin` -> `/admin`). Both are silently unreachable routes, which is
/// exactly the routing/auth asymmetry the canonical representation exists to
/// remove — so admission rejects them instead. Delegating to the runtime
/// canonicalizer keeps admission and request handling on one model rather
/// than two hand-maintained encoding tables.
///
/// The value is checked exactly as written, markers included, matching the
/// previous encoded-slash admission. `~` and `=` are ordinary path characters
/// to the canonicalizer, and a regex or exact literal carrying an escape the
/// runtime would refuse is unreachable for the same reason.
///
/// A `~regex` value is a *pattern*, not a literal path, so only the escape
/// half of the contract applies to it: `\` and `.` are regex syntax there
/// (`~^/v1\.0/.*` matches the reachable canonical path `/v1.0/x`), while the
/// canonical request path the pattern is evaluated against already cannot
/// contain a backslash or a dot segment. Exact (`=/…`) and prefix values are
/// compared byte-for-byte against that canonical path, so they are held to the
/// full contract.
fn non_canonical_listen_path_reason(path: &str) -> Option<&'static str> {
    if path.starts_with('~') {
        crate::policy_path::non_canonical_policy_path_pattern_reason(path)
    } else {
        crate::policy_path::non_canonical_policy_path_reason(path)
    }
}

/// Whether a literal (prefix or `=` exact) `listen_path` can only match a
/// request path that carries a `;` path parameter.
///
/// Such a request is refused unless the proxy sets `allow_path_parameters`
/// (GHSA-fcqw-793q-wg5x), so without the opt-in the route is unreachable. A
/// `~regex` value is a pattern, where `;` is ordinary regex text that need not
/// require one.
pub(crate) fn listen_path_requires_path_parameters(path: &str) -> bool {
    !path.starts_with('~') && path.contains(';')
}

const LISTEN_PATH_PARAMETER_ERROR: &str = "listen_path with `;` requires `allow_path_parameters`";

/// Every rule a data plane enforces on one HTTP-family proxy's `listen_path`
/// in [`Proxy::validate_fields`]: length, control characters, prefix shape,
/// canonical policy-path encoding, and `;` path parameters.
///
/// A data plane refuses a whole configuration snapshot when ANY proxy fails
/// one of these rules, so a translator that copies a user-controlled path into
/// `listen_path` must run the same check per source object and refuse only
/// that object (the report). Keep this the single definition so the
/// two can never drift. Messages never echo the path itself.
pub(crate) fn listen_path_field_errors(path: &str, allow_path_parameters: bool) -> Vec<String> {
    let mut errors = Vec::new();
    if path.len() > MAX_LISTEN_PATH_LENGTH {
        errors.push(format!(
            "listen_path must not exceed {} bytes (UTF-8) (got {} bytes)",
            MAX_LISTEN_PATH_LENGTH,
            path.len()
        ));
    }
    if contains_control_chars(path) {
        errors.push("listen_path must not contain control characters".to_string());
    }
    if path.is_empty() {
        errors.push(
                "listen_path must not be an empty string — omit the field entirely for host-only routing"
                    .to_string(),
            );
    } else if let Some(pattern) = path.strip_prefix('~') {
        if pattern.is_empty() {
            errors.push("regex listen_path `~` has empty pattern".to_string());
        }
    } else if let Some(exact) = path.strip_prefix('=') {
        if !exact.starts_with('/') {
            errors
                .push("exact listen_path must start with `=/` (for example, `=/api`)".to_string());
        }
    } else if !path.starts_with('/') {
        errors.push("listen_path must start with `/`, `~` (regex), or `=/` (exact)".to_string());
    }
    if let Some(reason) = non_canonical_listen_path_reason(path) {
        errors.push(format!(
            "listen_path must already be a canonical policy path ({reason}); \
                 request paths are canonicalized before route lookup, so a \
                 non-canonical listen_path is unreachable and creates a routing/auth bypass"
        ));
    }
    if listen_path_requires_path_parameters(path) && !allow_path_parameters {
        errors.push(LISTEN_PATH_PARAMETER_ERROR.to_string());
    }
    errors
}

/// Why a `~regex` `listen_path` would be refused by
/// [`GatewayConfig::validate_regex_listen_paths`], or `None` when it is valid
/// (or is not a regex path). Shared with translators for the same reason as
/// [`listen_path_field_errors`].
pub(crate) fn regex_listen_path_error(path: &str) -> Option<&'static str> {
    let pattern = path.strip_prefix('~')?;
    if pattern.is_empty() {
        return Some("regex listen_path `~` has empty pattern");
    }
    let anchored = anchor_regex_pattern(pattern);
    if config_pattern::check(&anchored).is_err() {
        return Some("invalid regex listen_path or complexity limit exceeded");
    }
    None
}

/// Return the stable logical identity used by H1 pending-admission scopes.
///
/// Ordinary upstreams retain their resource id: display names are not unique
/// and must never make unrelated operator resources share admission. Mesh HTTP
/// egress is the exception. Its reserved internal upstream ids intentionally
/// split one Service into a VIP/host upstream and one single-target upstream
/// per directly addressed workload. Those upstreams are all cold-stamped with
/// the same Service FQDN in `name`; using that FQDN prevents endpoint fan-out
/// from multiplying the Service's cap. The optional Kubernetes UID remains an
/// additive recreate fence, and the policy port is appended at acquire time.
/// The upstream a route-scoped clone is admitted as
/// (`Upstream::admission_upstream_id`, in its own namespace), if it resolves.
fn admission_source_upstream<'a>(
    upstream: &Upstream,
    upstreams: &HashMap<(&str, &str), &'a Upstream>,
) -> Option<&'a Upstream> {
    let source = upstream.admission_upstream_id.as_ref()?;
    upstreams
        .get(&(source.namespace.as_str(), source.id.as_str()))
        .copied()
}

fn pending_limit_logical_id(upstream: &Upstream) -> &str {
    let is_mesh_http_egress = upstream
        .id
        .starts_with(crate::modes::mesh::MESH_OUTBOUND_UPSTREAM_ID_PREFIX)
        || upstream
            .id
            .starts_with(crate::modes::mesh::MESH_OUTBOUND_HTTP_BYWL_UPSTREAM_ID_PREFIX)
        // A cross-namespace destination source (issue #7499) is the same
        // Service port's upstream: its clones share the Service's lane.
        || crate::modes::mesh::is_cross_namespace_destination_source_id(&upstream.id)
        || upstream.id.starts_with(
            crate::modes::mesh::service_waypoint_l7::SERVICE_WAYPOINT_L7_UPSTREAM_ID_PREFIX,
        );
    if is_mesh_http_egress {
        upstream
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(upstream.id.as_str())
    } else {
        upstream.id.as_str()
    }
}

impl GatewayConfig {
    /// The authoritative gateway trust-bundle record for `namespace`, if the
    /// configuration store holds one.
    ///
    /// The lookup is namespace-exact: a multi-namespace control plane holds
    /// every served namespace's record in this vector, and every publication
    /// path must go through here rather than reading index `0`.
    pub fn gateway_trust_bundle_for(
        &self,
        namespace: &str,
    ) -> Option<&crate::config::gateway_trust::GatewayTrustBundleRecord> {
        self.gateway_trust_bundles
            .iter()
            .find(|record| record.namespace == namespace)
    }

    /// Keep the trust-bundle vector in a canonical order so two replicas that
    /// loaded the same store produce byte-identical snapshots and checksums.
    pub fn sort_gateway_trust_bundles(&mut self) {
        self.gateway_trust_bundles
            .sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.id.cmp(&b.id)));
    }

    /// Validate that all proxy (host, listen_path, listen_port) combinations are unique.
    ///
    /// HTTP-family proxies can conflict in two ways:
    /// - Path-carrying proxies share a `listen_path`, the same effective
    ///   `listen_port` (including both omitted / port-agnostic), and have
    ///   overlapping `hosts` (or both use an empty/catch-all host list).
    /// - Host-only proxies (`listen_path.is_none()`) share any host with
    ///   another host-only proxy on the same effective `listen_port`.
    ///   Host-only proxies cannot have empty `hosts` — that combination is
    ///   rejected by `validate_fields_inner`.
    ///
    /// Distinct `listen_port` values do not conflict: port-scoped routes are
    /// independent listeners. A port-agnostic route (`listen_port: None`) does
    /// not conflict with a port-scoped sibling — at request time the
    /// port-scoped match wins on that frontend and the agnostic route remains
    /// the fallback elsewhere.
    ///
    /// Stream proxies are skipped (they route on `listen_port`, not path).
    pub fn validate_unique_listen_paths(&self) -> Result<(), Vec<String>> {
        self.validate_unique_listen_paths_with_cluster_domain("cluster.local")
    }

    /// Variant of [`Self::validate_unique_listen_paths`] that accepts the mesh
    /// cluster DNS domain (default `"cluster.local"`) used to canonicalize
    /// producer GAMMA Service FQDNs when checking namespace-private
    /// VirtualService coexistence.
    pub fn validate_unique_listen_paths_with_cluster_domain(
        &self,
        cluster_domain: &str,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        // Split proxies into namespace+listen_port-scoped buckets: those with an
        // explicit listen_path and host-only proxies. Only proxies in the same
        // namespace, the same listen_port identity, the same bucket, AND the
        // same path (for the path bucket) can conflict.
        let mut by_path: HashMap<(&str, Option<u16>, &str), Vec<&Proxy>> = HashMap::new();
        let mut host_only: HashMap<(&str, Option<u16>), Vec<&Proxy>> = HashMap::new();
        for proxy in &self.proxies {
            // A ServiceWaypoint default L7 Service route (issue #7500) shares
            // its bound Service's hosts and `/` with the carried VirtualService
            // routes bound to that Service, by design: it is never in the
            // shared route tiers and is reached only through its bound
            // Service's route partition, where carried routes shadow it on the
            // paths they match. Operator ids cannot start with `_`, so only the
            // mesh materializer creates one.
            if proxy.dispatch_kind.is_stream()
                || crate::modes::mesh::service_waypoint_l7::is_service_waypoint_l7_route_id(
                    &proxy.id,
                )
            {
                continue;
            }
            match proxy.listen_path.as_deref() {
                Some(path) => by_path
                    .entry((proxy.namespace.as_str(), proxy.listen_port, path))
                    .or_default()
                    .push(proxy),
                None => host_only
                    .entry((proxy.namespace.as_str(), proxy.listen_port))
                    .or_default()
                    .push(proxy),
            }
        }

        // Materialized mesh per-port siblings of ONE service AND ONE
        // direction intentionally share hosts + `/`: the route table inserts
        // a single lowest-port representative per (service, direction) and
        // the request path disambiguates by the captured
        // original-destination port (outbound) or by inbound orig-dst /
        // authority port (sidecar inbound + Sidecar `ingress[]`), so they
        // never route non-deterministically. Map each expected sibling id to
        // its owning (direction, service) pair (derived FORWARD from the mesh
        // block by the same helpers the router grouping uses — id parsing
        // would be lossy across the `{ns}-{name}` join and could conflate
        // distinct services); pairs with equal owners are exempt below. The
        // owner key is DIRECTION-DISTINCT on purpose: an inbound and an
        // outbound route of the same service must never legitimately coexist
        // (the outbound materializer yields to existing inbound routes), so
        // their coexistence is a materializer bug that should keep failing
        // validation. Direction codes: 0 = outbound, 1 = service-port inbound,
        // 2 = Sidecar `ingress[]` (its listeners replace the service-port
        // defaults, so the two never coexist for one workload — but they get
        // distinct codes so a stray pair still fails closed). Operator configs
        // cannot reach this: resource-id validation rejects ids starting with
        // `_`, so `__mesh-*` ids exist only via mesh materialization. Different
        // services' routes still conflict normally. Empty (and zero-cost)
        // outside mesh mode.
        let mut mesh_sibling_owner: HashMap<String, HashMap<String, (u8, usize)>> = HashMap::new();
        if let Some(mesh) = self.mesh.as_deref() {
            let mut add_groups =
                |direction, groups: Vec<crate::modes::mesh::MeshOutboundServiceGroup>| {
                    for (service_index, group) in groups.into_iter().enumerate() {
                        let by_id = mesh_sibling_owner.entry(group.namespace).or_default();
                        for (_, id) in group.siblings {
                            by_id.insert(id, (direction, service_index));
                        }
                    }
                };
            add_groups(0, crate::modes::mesh::mesh_outbound_service_groups(mesh));
            add_groups(1, crate::modes::mesh::mesh_inbound_service_groups(mesh));
            add_groups(2, crate::modes::mesh::mesh_ingress_listener_groups(mesh));
        }

        // CP-side coexistence of a producer GAMMA root proxy and a strictly
        // namespace-private (`exportTo: ["."]`, empty, or own-namespace-only)
        // VirtualService root proxy in the same namespace sharing that producer
        // Service's exact canonical FQDN for `cluster_domain` (issue #7538):
        // importing namespaces receive only the GAMMA proxy, while the
        // declaring namespace's data plane resolves precedence after backend
        // binding so only one proxy survives into runtime config. Every binding
        // referencing the VirtualService proxy must be namespace-private; VIP-only,
        // foreign-suffix, unrelated-host, and multi-namespace-export overlaps
        // are NOT exempted.
        let cluster_domain = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
        let mut producer_gamma_proxy_service: HashMap<(&str, &str), (&str, &str)> = HashMap::new();
        let mut vs_proxy_all_private: HashMap<(&str, &str), bool> = HashMap::new();
        if let Some(mesh) = self.mesh.as_deref() {
            for binding in &mesh.virtual_service_http_routes {
                if let Some((svc_ns, svc_name)) =
                    crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
                    && svc_ns == binding.namespace
                    && binding.export_to.iter().any(|t| t == "*")
                {
                    for id in &binding.proxy_ids {
                        if crate::modes::mesh::config::is_gamma_http_route_proxy_id(id) {
                            producer_gamma_proxy_service.insert(
                                (binding.namespace.as_str(), id.as_str()),
                                (svc_ns, svc_name),
                            );
                        }
                    }
                }
                // Accumulate privacy for EVERY binding listing a non-GAMMA
                // VirtualService proxy ID independently of binding name so a
                // GAMMA-named binding exporting a VirtualService proxy outside
                // its namespace cannot bypass the all-bindings-private check.
                let is_private = crate::modes::mesh::config::export_to_is_namespace_private(
                    &binding.export_to,
                    &binding.namespace,
                );
                for id in &binding.proxy_ids {
                    if !crate::modes::mesh::config::is_gamma_http_route_proxy_id(id) {
                        vs_proxy_all_private
                            .entry((binding.namespace.as_str(), id.as_str()))
                            .and_modify(|all_priv| *all_priv &= is_private)
                            .or_insert(is_private);
                    }
                }
            }
        }

        // Only pairs the host index proposes are examined, in the same
        // `(earlier, later)` order as a scan of every pair (issue #8264).
        let mut later = Vec::new();
        for ((_, listen_port, path), group) in &by_path {
            if group.len() < 2 {
                continue;
            }
            let mut index = RouteHostIndex::new(group, HostOverlapRule::SamePath);
            for (i, proxy_a) in group.iter().enumerate() {
                index.later_candidates(i, &mut later);
                for proxy_b in later.iter().map(|&j| &group[j]) {
                    if let (Some(owner_a), Some(owner_b)) = (
                        mesh_sibling_owner
                            .get(proxy_a.namespace.as_str())
                            .and_then(|by_id| by_id.get(proxy_a.id.as_str())),
                        mesh_sibling_owner
                            .get(proxy_b.namespace.as_str())
                            .and_then(|by_id| by_id.get(proxy_b.id.as_str())),
                    ) && owner_a == owner_b
                    {
                        continue;
                    }
                    let shares_parent_fqdn =
                        |gamma_proxy: &Proxy, vs_proxy: &Proxy, svc_ns: &str, svc_name: &str| {
                            let expected_fqdn = if cluster_domain.is_empty() {
                                format!(
                                    "{}.{}.svc",
                                    svc_name.to_ascii_lowercase(),
                                    svc_ns.to_ascii_lowercase()
                                )
                            } else {
                                format!(
                                    "{}.{}.svc.{cluster_domain}",
                                    svc_name.to_ascii_lowercase(),
                                    svc_ns.to_ascii_lowercase()
                                )
                            };
                            let has_exact_fqdn = |hosts: &[String]| {
                                hosts.iter().any(|h| {
                                    h.trim()
                                        .trim_end_matches('.')
                                        .eq_ignore_ascii_case(&expected_fqdn)
                                })
                            };
                            has_exact_fqdn(&gamma_proxy.hosts) && has_exact_fqdn(&vs_proxy.hosts)
                        };
                    let gamma_and_private_vs = *path == "/"
                        && listen_port.is_none()
                        && (producer_gamma_proxy_service
                            .get(&(proxy_a.namespace.as_str(), proxy_a.id.as_str()))
                            .is_some_and(|&(svc_ns, svc_name)| {
                                vs_proxy_all_private
                                    .get(&(proxy_b.namespace.as_str(), proxy_b.id.as_str()))
                                    == Some(&true)
                                    && shares_parent_fqdn(proxy_a, proxy_b, svc_ns, svc_name)
                            })
                            || producer_gamma_proxy_service
                                .get(&(proxy_b.namespace.as_str(), proxy_b.id.as_str()))
                                .is_some_and(|&(svc_ns, svc_name)| {
                                    vs_proxy_all_private
                                        .get(&(proxy_a.namespace.as_str(), proxy_a.id.as_str()))
                                        == Some(&true)
                                        && shares_parent_fqdn(proxy_b, proxy_a, svc_ns, svc_name)
                                }));
                    if gamma_and_private_vs {
                        continue;
                    }
                    if ambiguous_path_host_overlap(&proxy_a.hosts, &proxy_b.hosts) {
                        if proxy_a.hosts.is_empty() && proxy_b.hosts.is_empty() {
                            errors.push(format!(
                                "Duplicate `listen_path` {:?} found in proxy {:?} (conflicts with \
                                 {:?})",
                                path, proxy_b.id, proxy_a.id
                            ));
                        } else {
                            errors.push(format!(
                                "Overlapping host+listen_path for {:?} in proxy {:?} (conflicts \
                                 with {:?})",
                                path, proxy_b.id, proxy_a.id
                            ));
                        }
                    }
                }
            }
        }

        for group in host_only.values() {
            if group.len() < 2 {
                continue;
            }
            let mut index = RouteHostIndex::new(group, HostOverlapRule::HostOnly);
            for (i, proxy_a) in group.iter().enumerate() {
                index.later_candidates(i, &mut later);
                for proxy_b in later.iter().map(|&j| &group[j]) {
                    if hosts_overlap(&proxy_a.hosts, &proxy_b.hosts) {
                        errors.push(format!(
                            "Overlapping host-only proxies {:?} and {:?} — each host can route to \
                             at most one host-only proxy",
                            proxy_b.id, proxy_a.id
                        ));
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Same-path proxies that a gateway can serve together but a config
    /// database refuses to store together.
    ///
    /// The router tries exact hosts before wildcard hosts, so
    /// [`Self::validate_unique_listen_paths`] accepts `api.example.com` next to
    /// `*.example.com`. The stores compare routes with [`hosts_overlap`] and
    /// refuse that pair. A writer that clears a namespace before it inserts
    /// must therefore report it first. Pairs that validation already reports
    /// are left out.
    ///
    /// A mesh model makes validation accept some pairs of equal hosts as well
    /// (issue #7538), so with one, equal hosts count as reported only when
    /// validation refuses the config.
    pub(crate) fn stored_route_conflict_errors(&self) -> Vec<String> {
        let mut by_path: BTreeMap<(&str, Option<u16>, &str), Vec<&Proxy>> = BTreeMap::new();
        for proxy in &self.proxies {
            if let Some(path) = proxy.listen_path.as_deref()
                && !proxy.effective_scheme().is_stream()
            {
                by_path
                    .entry((proxy.namespace.as_str(), proxy.listen_port, path))
                    .or_default()
                    .push(proxy);
            }
        }
        let equal_hosts_reported = self.mesh.is_none()
            || self
                .validate_unique_listen_paths_with_cluster_domain(
                    &crate::config::validation_pipeline::effective_k8s_cluster_domain(),
                )
                .is_err();
        let mut errors = Vec::new();
        let mut later = Vec::new();
        for ((_, _, path), group) in &by_path {
            if group.len() < 2 {
                continue;
            }
            let mut index = RouteHostIndex::new(group, HostOverlapRule::HostOnly);
            for (i, proxy_a) in group.iter().enumerate() {
                index.later_candidates(i, &mut later);
                for proxy_b in later.iter().map(|&j| group[j]) {
                    if hosts_overlap(&proxy_a.hosts, &proxy_b.hosts)
                        && !(equal_hosts_reported
                            && ambiguous_path_host_overlap(&proxy_a.hosts, &proxy_b.hosts))
                    {
                        errors.push(format!(
                            "Overlapping host+listen_path for {:?} in proxy {:?} (conflicts with \
                             {:?}): a config database does not store two proxies on one `listen_path` \
                             when their hosts overlap, such as an exact host and a wildcard host \
                             that covers it",
                            path, proxy_b.id, proxy_a.id
                        ));
                    }
                }
            }
        }
        errors
    }

    /// Validate that every effective `mtls_auth` instance, and every
    /// proxy/proxy-group-scoped `spiffe_identity` instance, can receive a
    /// verified client certificate on the proxy transport where it will execute.
    pub fn validate_mtls_auth_compatibility(&self) -> Result<(), Vec<String>> {
        let errors = self.mtls_auth_compatibility_errors();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Resolve the enabled `mtls_auth` configurations that the plugin cache
    /// would install for each proxy. Any local proxy/proxy-group instance
    /// shadows all global instances of the same plugin type on that proxy.
    fn effective_mtls_auth_plugins_by_proxy(&self) -> Vec<(&Proxy, Vec<&PluginConfig>)> {
        let global_mtls: Vec<&PluginConfig> = self
            .plugin_configs
            .iter()
            .filter(|plugin| {
                plugin.enabled
                    && plugin.scope == PluginScope::Global
                    && plugin.plugin_name == "mtls_auth"
            })
            .collect();

        self.local_plugins_by_proxy("mtls_auth")
            .into_iter()
            .map(|(proxy, local_mtls)| {
                let effective = if local_mtls.is_empty() {
                    // Globals are gateway-wide at runtime (`PluginCache` merges
                    // the single global list into every proxy in every
                    // namespace), so this must NOT be namespace-filtered —
                    // only the association lookup in `local_plugins_by_proxy`
                    // is namespace-local.
                    global_mtls.clone()
                } else {
                    local_mtls
                };
                (proxy, effective)
            })
            .collect()
    }

    /// The enabled proxy/proxy-group-scoped `plugin_name` configurations each
    /// proxy's associations attach to it. Globals are never included.
    fn local_plugins_by_proxy(&self, plugin_name: &str) -> Vec<(&Proxy, Vec<&PluginConfig>)> {
        // Association plugin_config_id values are namespace-local to the
        // proxy. A bare-id index would bind a proxy to another tenant's
        // same-id config.
        let plugin_by_key: HashMap<(&str, &str), &PluginConfig> = self
            .plugin_configs
            .iter()
            .map(|plugin| ((plugin.namespace.as_str(), plugin.id.as_str()), plugin))
            .collect();

        self.proxies
            .iter()
            .map(|proxy| {
                let local: Vec<&PluginConfig> = proxy
                    .plugins
                    .iter()
                    .filter_map(|association| {
                        let plugin = *plugin_by_key.get(&(
                            proxy.namespace.as_str(),
                            association.plugin_config_id.as_str(),
                        ))?;
                        let scope_applies = match plugin.scope {
                            PluginScope::Proxy => {
                                plugin.namespace == proxy.namespace
                                    && plugin.proxy_id.as_deref() == Some(proxy.id.as_str())
                            }
                            PluginScope::ProxyGroup => {
                                plugin.namespace == proxy.namespace && plugin.proxy_id.is_none()
                            }
                            PluginScope::Global => false,
                        };
                        (plugin.enabled && plugin.plugin_name == plugin_name && scope_applies)
                            .then_some(plugin)
                    })
                    .collect();
                (proxy, local)
            })
            .collect()
    }

    /// Whether the named proxy has an enabled proxy/proxy-group-scoped
    /// `spiffe_identity` instance attached. Globals are deliberately not
    /// counted: a global instance legitimately no-ops on plaintext listeners
    /// (the mesh-injected `__mesh_spiffe_identity` among them).
    pub(crate) fn has_scoped_spiffe_identity_for_proxy(&self, proxy_id: &str) -> bool {
        self.local_plugins_by_proxy("spiffe_identity")
            .into_iter()
            .any(|(proxy, plugins)| proxy.id == proxy_id && !plugins.is_empty())
    }

    /// Whether the named proxy has at least one enabled `mtls_auth` instance
    /// after resolving local association shadowing against global instances.
    pub(crate) fn has_effective_mtls_auth_for_proxy(&self, proxy_id: &str) -> bool {
        self.effective_mtls_auth_plugins_by_proxy()
            .into_iter()
            .any(|(proxy, plugins)| proxy.id == proxy_id && !plugins.is_empty())
    }

    fn mtls_auth_compatibility_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();

        for (proxy, effective_plugins) in self.effective_mtls_auth_plugins_by_proxy() {
            let scheme = proxy.effective_scheme();
            if !scheme.is_stream() {
                continue;
            }

            for plugin in effective_plugins {
                if !proxy.frontend_tls || proxy.passthrough {
                    errors.push(format!(
                        "Proxy {:?} cannot use `mtls_auth` PluginConfig {:?}: stream mTLS \
                         authentication requires `frontend_tls=true` with TLS/DTLS termination \
                         (`passthrough=false`)",
                        proxy.id, plugin.id
                    ));
                }
            }
        }

        errors.extend(self.scoped_spiffe_identity_stream_compatibility_errors());

        errors
    }

    /// Validate that no proxy/proxy-group-scoped `spiffe_identity` instance is
    /// attached to a stream proxy that terminates no TLS/DTLS.
    ///
    /// Already part of [`Self::validate_mtls_auth_compatibility`]; exposed on
    /// its own for admission paths that judge a merged plugin-graph candidate
    /// (API-spec create/replace, plugin-graph writes) without the namespace's
    /// `mtls_auth` posture.
    pub fn validate_scoped_spiffe_identity_stream_compatibility(&self) -> Result<(), Vec<String>> {
        let errors = self.scoped_spiffe_identity_stream_compatibility_errors();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn scoped_spiffe_identity_stream_compatibility_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        // A deliberately attached `spiffe_identity` on a stream proxy that
        // terminates no TLS/DTLS can never see a peer certificate, so it would
        // accept the config and then silently publish no principal for every
        // connection — leaving a principal-keyed `mesh_authz` DENY unmatched.
        // Globals stay exempt: they legitimately no-op on plaintext listeners.
        for (proxy, scoped_plugins) in self.local_plugins_by_proxy("spiffe_identity") {
            if !proxy.effective_scheme().is_stream() || (proxy.frontend_tls && !proxy.passthrough) {
                continue;
            }
            for plugin in scoped_plugins {
                errors.push(format!(
                    "Proxy {:?} cannot use `spiffe_identity` PluginConfig {:?}: stream SPIFFE \
                     identity extraction requires `frontend_tls=true` with TLS/DTLS termination \
                     (`passthrough=false`)",
                    proxy.id, plugin.id
                ));
            }
        }

        errors
    }

    /// Validate host entries on all proxies.
    ///
    /// Each host must be either a valid lowercase hostname or a wildcard
    /// pattern `*.domain.tld`. No scheme, no port, no path component.
    pub fn validate_hosts(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            for host in &proxy.hosts {
                if let Err(msg) = validate_host_entry(host) {
                    errors.push(format!("Proxy {:?}: {}", proxy.id, msg));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Every proxy with a regex `listen_path` the route table compiles, with the
    /// anchored pattern it compiles.
    pub(crate) fn regex_listen_paths(&self) -> impl Iterator<Item = (&Proxy, String)> {
        self.proxies
            .iter()
            .filter_map(|proxy| Some((proxy, proxy.anchored_regex_listen_path()?)))
    }

    /// Validate that regex listen_paths compile correctly.
    ///
    /// Listen paths starting with `~` are treated as regex patterns. The `~`
    /// prefix is stripped and the remainder is compiled as a regex (auto-anchored
    /// with `^` and `$` if not already present for full-path matching).
    /// Compilation errors are reported here at config
    /// load time rather than silently skipping routes at runtime.
    pub fn validate_regex_listen_paths(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            if proxy.dispatch_kind.is_stream() {
                continue;
            }
            let Some(path) = proxy.listen_path.as_deref() else {
                continue;
            };
            if let Some(reason) = regex_listen_path_error(path) {
                errors.push(format!("Proxy {:?}: {reason}", proxy.id));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Reject any proxy whose `listen_path` is not already a canonical policy
    /// path (`crate::policy_path`).
    ///
    /// Runs as a dedicated rejecting validator on every load/reload path
    /// because the catch-all `validate_all_fields_with_ip_policy()` is wired
    /// as warn-only for SQL/DP loads (to tolerate per-DP missing files like
    /// TLS certs and `.mmdb` databases). Without this dedicated check, a
    /// `listen_path = "/api%2Fadmin"` row written directly into the DB or
    /// returned by a Mongo backend would still be served and silently
    /// unreachable — the routing/auth bypass the admission rejection in
    /// `Proxy::validate_fields()` is meant to eliminate. Paired with
    /// `non_canonical_listen_path_reason()` in this module and
    /// `canonicalize_policy_path()` in `src/policy_path.rs`.
    pub fn validate_listen_path_encodings(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            validate_single_proxy_listen_path_encoding(proxy, &mut errors);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Project Gateway-delivered frontend TLS onto one namespace's view.
    ///
    /// Called by BOTH the CP's per-subscriber filter and the DP's
    /// defense-in-depth filter, so a data plane can never observe another
    /// namespace's certificate no matter which side runs first. Retains every
    /// certificate this namespace owns — a namespace may legitimately own many
    /// (#3267 / #3268) — re-marks exactly one of them as the fallback, and
    /// projects that one into the legacy `frontend_tls_*` fields.
    ///
    /// Ownership is the *Gateway's* namespace, never the Secret's: a
    /// ReferenceGrant may authorize a Secret from elsewhere, so reading tenancy
    /// off a `k8s://secret-ns/...` source URI would leak across namespaces.
    ///
    /// Returns how many entries this namespace was not entitled to see.
    pub fn filter_frontend_tls_to_namespace(&mut self, namespace: &str) -> usize {
        let before = self.frontend_tls_certificate_sources.len();
        self.frontend_tls_certificate_sources
            .retain(|source| source.namespace == namespace);
        let mut removed = before - self.frontend_tls_certificate_sources.len();

        // Exactly one fallback within the retained set. The CP's marker was
        // chosen over every namespace, so re-deriving it here is what keeps a
        // DP that filtered a multi-namespace snapshot from ending up with
        // zero (or two) fallback certificates.
        let default_index = self
            .frontend_tls_certificate_sources
            .iter()
            .position(|source| source.default_certificate)
            .or_else(|| {
                self.frontend_tls_certificate_sources
                    .iter()
                    .position(|source| source.hostname.is_none())
            })
            .or(if self.frontend_tls_certificate_sources.is_empty() {
                None
            } else {
                Some(0)
            });
        for (index, source) in self.frontend_tls_certificate_sources.iter_mut().enumerate() {
            source.default_certificate = Some(index) == default_index;
        }

        if let Some(default_source) = default_index
            .and_then(|index| self.frontend_tls_certificate_sources.get(index))
            .cloned()
        {
            self.frontend_tls_cert_path = Some(default_source.cert_path);
            self.frontend_tls_key_path = Some(default_source.key_path);
            self.frontend_tls_source_namespace = Some(default_source.namespace);
            return removed;
        }

        // No Gateway certificate for this namespace. Material owned by another
        // namespace is withdrawn; operator/env material (no owning namespace)
        // is left alone.
        if self
            .frontend_tls_source_namespace
            .as_deref()
            .is_some_and(|source_namespace| source_namespace != namespace)
        {
            self.frontend_tls_cert_path = None;
            self.frontend_tls_key_path = None;
            self.frontend_tls_source_namespace = None;
            removed += 1;
        }
        removed
    }

    /// Normalize all proxy host entries to lowercase.
    pub fn normalize_hosts(&mut self) {
        for proxy in &mut self.proxies {
            proxy.normalize_fields();
        }
    }

    /// Normalize all resource fields that have canonical in-memory forms and
    /// refresh derived runtime projections skipped by serde.
    pub fn normalize_fields(&mut self) {
        // Certificate sources are keyed by owning listener, NOT by namespace:
        // one listener may serve several certificateRefs and one namespace may
        // hold several independently owned Gateways (#3267 / #3268). Deduping
        // by namespace here would silently collapse them back into a singleton.
        // Stable sorting groups listeners deterministically while retaining
        // certificateRefs order *within* each listener. Candidate order is the
        // resolver's tie-break when several keys support the same signature
        // schemes, so sorting by certificate path would silently rewrite it.
        self.frontend_tls_certificate_sources
            .sort_by(|left, right| {
                (
                    left.namespace.as_str(),
                    left.gateway.as_str(),
                    left.listener.as_str(),
                )
                    .cmp(&(
                        right.namespace.as_str(),
                        right.gateway.as_str(),
                        right.listener.as_str(),
                    ))
            });
        let mut seen_certificate_sources = HashSet::new();
        self.frontend_tls_certificate_sources.retain(|source| {
            // `hostname` is part of the exact serialized claim even though it
            // is not part of listener identity. Omitting it here would erase a
            // contradictory claim before the data-plane runtime can reject the
            // snapshot through `validate_explicit_listener_claims()`.
            seen_certificate_sources.insert((
                source.namespace.clone(),
                source.gateway.clone(),
                source.listener.clone(),
                source.hostname.clone(),
                source.cert_path.clone(),
                source.key_path.clone(),
            ))
        });

        // Serialized/native snapshots are allowed to omit or duplicate fallback
        // markers. Re-derive exactly one per namespace after deduplication, then
        // project the lexicographically-first namespace's choice into the legacy
        // single-certificate fields. This keeps the one-entry path and the SNI
        // resolver on the same credential even for a hand-authored snapshot.
        //
        // Do NOT truncate an oversized set here. Normalization has no listener
        // route-ownership map, so retaining only a certificate prefix could
        // leave a dropped listener's routes reachable under an unrelated
        // fallback certificate. Validation and the runtime resolver reject the
        // whole oversized snapshot instead; Kubernetes translation applies the
        // bound earlier, where it can withdraw the listener and its routes
        // atomically.
        if !self.frontend_tls_certificate_sources.is_empty() {
            let mut default_indexes: BTreeMap<String, usize> = BTreeMap::new();
            for preference in 0..3 {
                for (index, source) in self.frontend_tls_certificate_sources.iter().enumerate() {
                    let eligible = match preference {
                        0 => source.default_certificate,
                        1 => source.hostname.is_none(),
                        _ => true,
                    };
                    if eligible {
                        default_indexes
                            .entry(source.namespace.clone())
                            .or_insert(index);
                    }
                }
            }
            for (index, source) in self.frontend_tls_certificate_sources.iter_mut().enumerate() {
                source.default_certificate =
                    default_indexes.get(&source.namespace).copied() == Some(index);
            }
            if let Some(default_source) = default_indexes
                .iter()
                .next()
                .and_then(|(_, index)| self.frontend_tls_certificate_sources.get(*index))
                .cloned()
            {
                self.frontend_tls_cert_path = Some(default_source.cert_path);
                self.frontend_tls_key_path = Some(default_source.key_path);
                self.frontend_tls_source_namespace = Some(default_source.namespace);
            }
        }
        self.normalize_hosts();
        for consumer in &mut self.consumers {
            consumer.normalize_fields();
        }
        for plugin_config in &mut self.plugin_configs {
            plugin_config.normalize_fields();
        }
        for upstream in &mut self.upstreams {
            upstream.normalize_fields();
        }
        // Pre-compute dispatch classification for every proxy — O(1) per
        // proxy at load time, so the request hot path never does any
        // scheme branching.
        self.resolve_dispatch_kind();
        // Rebuild TLS projections after serde or admin/incremental mutations.
        // `Proxy.resolved_tls` is skipped on the wire, so normalization must
        // repopulate it before any runtime snapshot can serve traffic.
        self.resolve_upstream_tls();
        // Project per-port `connect_timeout_ms` overrides from each proxy's
        // upstream onto a flat `Proxy.dispatch_port_overrides` map so the
        // request hot path skips the `ArcSwap` + `DashMap` lookup. No-op for
        // the non-mesh common case (all `Upstream.port_overrides` empty →
        // every proxy gets `None`).
        self.resolve_dispatch_port_overrides();
        // Intern logical H1 pending-admission scope identities (issue #3778)
        // so reqwest/H1 + H3→plain acquire never reconstructs namespace /
        // upstream / subset strings on the hot path.
        self.resolve_pending_limit_scopes();
    }

    /// Resolve each proxy's `dispatch_kind` from `backend_scheme`, applying
    /// the HTTP-family default when the scheme field is absent. Also
    /// canonicalizes `backend_scheme` to `Some(...)` post-normalization so
    /// downstream code (logging, pool keys) can read a concrete scheme
    /// without re-running defaulting.
    ///
    /// Must be called after loading/mutating config and before any proxy
    /// traffic flows. Invoked automatically by `normalize_fields()`; admin
    /// mutation handlers and incremental-apply paths must call it too
    /// (mirrors `resolve_upstream_tls` in that respect).
    pub fn resolve_dispatch_kind(&mut self) {
        for proxy in &mut self.proxies {
            proxy.resolve_dispatch_kind_fields();
        }
    }

    /// Resolve each proxy's `resolved_tls` from its upstream (if any) or its own fields.
    ///
    /// Called by `normalize_fields()` after loading/mutating config and before
    /// any proxy traffic flows. Direct calls are still valid for narrow mutation
    /// paths that only need to refresh TLS projection.
    ///
    /// Proxies with `upstream_subset` set consult the upstream's
    /// `resolved_subset_tls` map first; when the named subset has a resolved
    /// TLS overlay, it replaces the upstream-level TLS as the proxy's
    /// `resolved_tls`. A subset reference that doesn't resolve (unknown
    /// subset, or subset present but carrying no TLS overlay) falls back to
    /// the upstream-level TLS — same behaviour as a proxy with no
    /// `upstream_subset` at all.
    pub fn resolve_upstream_tls(&mut self) {
        UPSTREAM_TLS_PROJECTIONS.with(|count| count.set(count.get().saturating_add(1)));
        // Build a map of (namespace, upstream_id) → TLS config for O(1)
        // lookups. Bare-id maps would last-win across tenants that share an
        // upstream id and project the wrong TLS onto every referencing proxy.
        let upstream_tls: HashMap<(&str, &str), BackendTlsConfig> = self
            .upstreams
            .iter()
            .map(|u| {
                (
                    (u.namespace.as_str(), u.id.as_str()),
                    BackendTlsConfig::from_upstream(u),
                )
            })
            .collect();

        // Parallel map of (namespace, upstream_id, subset_name) → subset-
        // resolved TLS, populated only for subsets that produced a non-empty
        // TLS overlay at mesh apply time. Empty in the non-mesh /
        // no-per-subset-TLS common case, so the per-proxy projection below
        // pays at most one HashMap miss when `upstream_subset` is set.
        let subset_tls: HashMap<(&str, &str, &str), &BackendTlsConfig> = self
            .upstreams
            .iter()
            .flat_map(|u| {
                u.resolved_subset_tls
                    .iter()
                    .filter_map(move |(subset_name, resolved)| {
                        resolved.tls.as_ref().map(|tls| {
                            (
                                (u.namespace.as_str(), u.id.as_str(), subset_name.as_str()),
                                tls,
                            )
                        })
                    })
            })
            .collect();

        for proxy in &mut self.proxies {
            proxy.resolved_tls = if let Some(ref uid) = proxy.upstream_id {
                let ns = proxy.namespace.as_str();
                let subset_override = proxy
                    .upstream_subset
                    .as_deref()
                    .and_then(|name| subset_tls.get(&(ns, uid.as_str(), name)).copied().cloned());
                subset_override
                    .or_else(|| upstream_tls.get(&(ns, uid.as_str())).cloned())
                    .unwrap_or_else(BackendTlsConfig::default_verify)
            } else {
                BackendTlsConfig::from_proxy(proxy)
            };
        }
    }

    /// Project per-port overrides from each proxy's referenced upstream onto
    /// `Proxy.dispatch_port_overrides` for O(1) hot-path resolution.
    ///
    /// Must be called AFTER `apply_destination_rules` has populated
    /// `Upstream.port_overrides`. With this precomputed map on `Proxy`,
    /// `resolve_effective_proxy_for_target` does a single field read instead
    /// of an `ArcSwap` load + `DashMap` traversal per request.
    ///
    /// Same pattern as `resolve_upstream_tls` — derived projection cached on
    /// the proxy so the request path never re-derives it.
    pub fn resolve_dispatch_port_overrides(&mut self) {
        // Inherited top-level `connectionPool.http` fallback. All six applied
        // HTTP fields supported at subset scope are overlaid per proxy via the
        // shared selected-subset helper so admission and runtime stay aligned.
        // The per-port map is likewise materialized for the selected subset so
        // partial outlierDetection blocks preserve field-level
        // port > subset > top-level precedence without hot-path merging.
        let upstream_by_key: HashMap<(&str, &str), &Upstream> = self
            .upstreams
            .iter()
            .map(|u| ((u.namespace.as_str(), u.id.as_str()), u))
            .collect();

        for proxy in &mut self.proxies {
            let key = proxy
                .upstream_id
                .as_deref()
                .map(|uid| (proxy.namespace.as_str(), uid));
            proxy.dispatch_port_overrides = key.and_then(|key| {
                upstream_by_key.get(&key).and_then(|upstream| {
                    dispatch_port_overrides_for_selected_subset(
                        upstream,
                        proxy.upstream_subset.as_deref(),
                    )
                })
            });
            proxy.dispatch_port_override_fallback = key.and_then(|key| {
                upstream_by_key.get(&key).and_then(|upstream| {
                    dispatch_port_override_fallback_for_selected_subset(
                        upstream,
                        proxy.upstream_subset.as_deref(),
                    )
                })
            });
        }
    }

    /// Intern each proxy's and upstream's logical H1 pending-admission scope
    /// (issue #3778).
    ///
    /// Proxy scopes are built from `(namespace, stable upstream/Service identity,
    /// optional K8s Service UID when stamped, selected subset)`. Each
    /// Upstream also carries a derived top-level (no-subset) scope so
    /// request-time upstream route overrides can Arc-clone the destination
    /// lane without reconstructing identity strings. The DestinationRule
    /// policy port is appended at acquire time. Must run after
    /// upstreams/proxies are settled (including mesh materialization that
    /// stamps `Upstream.k8s_service_uid`). Invoked from `normalize_fields`
    /// beside `resolve_dispatch_port_overrides`.
    pub fn resolve_pending_limit_scopes(&mut self) {
        let upstream_by_key: HashMap<(&str, &str), &Upstream> = self
            .upstreams
            .iter()
            .map(|u| ((u.namespace.as_str(), u.id.as_str()), u))
            .collect();
        // A route-scoped clone (issue #7423) is admitted as the upstream it
        // copies (`Upstream::admission_upstream_id`), so every route dialing
        // one Service port shares that destination's lanes. An unresolvable
        // admission id keeps the clone's own identity.
        let scope_for = |upstream: &Upstream, subset: Option<&str>| {
            let source = admission_source_upstream(upstream, &upstream_by_key);
            let admitted = source.unwrap_or(upstream);
            // In the admitted upstream's namespace: a cross-namespace clone
            // (issue #7499) shares the destination Service's lane there.
            let scope = crate::backend_pending_limit::BackendPendingScopeBase::new(
                admitted.namespace.as_str(),
                pending_limit_logical_id(admitted),
                admitted.k8s_service_uid.as_deref(),
                subset,
            );
            match source {
                Some(source) => {
                    scope.with_admission_destination(source.namespace.as_str(), source.id.as_str())
                }
                None => scope,
            }
        };
        let upstream_scopes: Vec<_> = self
            .upstreams
            .iter()
            // Top-level only: route overrides clear `upstream_subset` when the
            // effective upstream changes.
            .map(|upstream| std::sync::Arc::new(scope_for(upstream, None)))
            .collect();
        let proxy_scopes: Vec<_> = self
            .proxies
            .iter()
            .map(|proxy| {
                let scope = match proxy.upstream_id.as_deref() {
                    Some(upstream_id) => {
                        match upstream_by_key.get(&(proxy.namespace.as_str(), upstream_id)) {
                            Some(&upstream) => {
                                scope_for(upstream, proxy.upstream_subset.as_deref())
                            }
                            None => crate::backend_pending_limit::BackendPendingScopeBase::new(
                                proxy.namespace.as_str(),
                                upstream_id,
                                None,
                                proxy.upstream_subset.as_deref(),
                            ),
                        }
                    }
                    // Direct-backend proxy: the proxy itself is the logical
                    // destination. Distinct proxies do not share a lane unless
                    // they intentionally share an upstream_id.
                    None => crate::backend_pending_limit::BackendPendingScopeBase::new(
                        proxy.namespace.as_str(),
                        proxy.id.as_str(),
                        None,
                        proxy.upstream_subset.as_deref(),
                    ),
                };
                std::sync::Arc::new(scope)
            })
            .collect();
        for (upstream, scope) in self.upstreams.iter_mut().zip(upstream_scopes) {
            upstream.pending_limit_scope = Some(scope);
        }
        for (proxy, scope) in self.proxies.iter_mut().zip(proxy_scopes) {
            proxy.pending_limit_scope = Some(scope);
        }
    }

    /// Validate that consumer ids, usernames, and custom_ids share one identity
    /// namespace.
    ///
    /// In database mode the `consumer_identity_index` table/collection
    /// enforces this. In file mode there's no DB, so this catches duplicates at
    /// config load time and prevents the gateway from starting with ambiguous
    /// identity mappings that would cause incorrect JWKS/JWT authentication.
    pub fn validate_unique_consumer_identities(&self) -> Result<(), Vec<String>> {
        let mut seen_identities: HashMap<&str, (&str, &'static str)> = HashMap::new();
        let mut duplicates = Vec::new();

        for consumer in &self.consumers {
            for (field, value) in [
                ("id", consumer.id.as_str()),
                ("username", consumer.username.as_str()),
            ] {
                record_consumer_identity(
                    &mut seen_identities,
                    &mut duplicates,
                    &consumer.id,
                    field,
                    value,
                );
            }
            if let Some(ref custom_id) = consumer.custom_id {
                record_consumer_identity(
                    &mut seen_identities,
                    &mut duplicates,
                    &consumer.id,
                    "custom_id",
                    custom_id,
                );
            }
        }

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Fail-closed handling of consumer identity collisions at full-load time
    /// (issue #2121): remove every consumer whose id/username/custom_id
    /// collides with the merged identity keyspace of an earlier-loaded
    /// consumer, instead of letting `ConsumerIndex` warn-and-overwrite one
    /// identity mapping (which mis-routes JWKS/JWT authentication).
    ///
    /// First-loaded consumer wins. Callers must load consumers in a stable
    /// order (the SQL and Mongo full loaders sort by id). Self-collisions (a
    /// consumer whose own custom_id equals its own id/username) are allowed, matching
    /// [`Self::validate_unique_consumer_identities`].
    ///
    /// Returns one human-readable message per quarantined consumer; callers
    /// log these at `error!` severity. Persistence-level enforcement (the
    /// `consumer_identity_index` table/collection) prevents *new* collisions
    /// from being committed; this guard covers pre-existing rows.
    pub fn quarantine_colliding_consumer_identities(&mut self) -> Vec<String> {
        let mut claimed: HashMap<String, (String, &'static str)> = HashMap::new();
        let mut messages = Vec::new();

        self.consumers.retain(|consumer| {
            let mut values: Vec<(&'static str, &str)> = vec![
                ("id", consumer.id.as_str()),
                ("username", consumer.username.as_str()),
            ];
            if let Some(ref custom_id) = consumer.custom_id {
                values.push(("custom_id", custom_id.as_str()));
            }
            // Self-collisions within one consumer are fine — dedupe values.
            values.sort_by_key(|(_, value)| *value);
            values.dedup_by_key(|(_, value)| *value);

            let conflict = values.iter().find_map(|(field, value)| {
                claimed
                    .get(*value)
                    .map(|(other_id, other_field)| (*field, *value, other_id.clone(), *other_field))
            });

            match conflict {
                Some((field, value, other_id, other_field)) => {
                    messages.push(format!(
                        "Quarantined consumer {:?}: its {} {:?} collides with the {} of \
                         consumer {:?} — the consumer is excluded from this config load to \
                         prevent incorrect JWKS/JWT authentication. Repair the stored \
                         consumer records to restore it.",
                        consumer.id, field, value, other_field, other_id
                    ));
                    false
                }
                None => {
                    for (field, value) in values {
                        claimed.insert(value.to_string(), (consumer.id.clone(), field));
                    }
                    true
                }
            }
        });

        messages
    }

    fn mtls_credential_uniqueness_errors(&self) -> Vec<String> {
        let mut seen_mtls: HashMap<&str, &str> = HashMap::new();
        let mut duplicates = Vec::new();

        for consumer in &self.consumers {
            // Check all mTLS entries.
            for entry in consumer.credential_entries("mtls_auth") {
                if let Some(identity) = entry.get("identity").and_then(|s| s.as_str())
                    && let Some(existing_id) = seen_mtls.insert(identity, &consumer.id)
                {
                    duplicates.push(format!(
                        "Duplicate mtls_auth identity {:?} in consumer {:?} (conflicts with consumer {:?})",
                        identity, consumer.id, existing_id
                    ));
                }
            }
        }

        if let Err(dns_duplicates) = self.validate_unique_mtls_dns_identities() {
            duplicates.extend(dns_duplicates);
        }

        duplicates
    }

    /// Cross-Consumer hmac_auth shared-secret collisions within each
    /// namespace. HMAC signs the credential identity, but a secret reused by
    /// two Consumers in one namespace would still collapse their trust
    /// boundary. Reuse across namespaces and intra-consumer reuse (rotation
    /// entries sharing one secret) are allowed; the secret value itself is
    /// never included in the error message.
    fn hmac_credential_uniqueness_errors(&self) -> Vec<String> {
        let mut seen_hmac: HashMap<(&str, &str), &str> = HashMap::new();
        let mut duplicates = Vec::new();

        for consumer in &self.consumers {
            for entry in consumer.credential_entries("hmac_auth") {
                if let Some(secret) = entry.get("secret").and_then(|s| s.as_str())
                    && let Some(existing_id) = seen_hmac
                        .insert((consumer.namespace.as_str(), secret), consumer.id.as_str())
                    && existing_id != consumer.id
                {
                    duplicates.push(format!(
                        "Duplicate hmac_auth shared secret in consumer {:?} (conflicts with consumer {:?} in namespace {:?})",
                        consumer.id, existing_id, consumer.namespace
                    ));
                }
            }
        }

        duplicates
    }

    /// Validate only the cross-Consumer hmac_auth shared-secret constraint.
    /// Admin candidate checks use this narrower surface so unrelated legacy
    /// keyauth/basicauth collisions do not block HMAC configuration repairs.
    pub fn validate_unique_hmac_credentials(&self) -> Result<(), Vec<String>> {
        let duplicates = self.hmac_credential_uniqueness_errors();

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Fail-closed handling of hmac_auth credential policy at full-load time:
    /// strip the `hmac_auth` credential from every consumer whose stored
    /// entries violate the secret policy (non-array credential, empty array,
    /// malformed entry, missing/non-string secret, or fewer than
    /// [`MIN_HMAC_SECRET_LENGTH`] non-whitespace characters) or whose secret
    /// is already claimed by an earlier-loaded consumer in the same namespace
    /// (first-loaded consumer wins; the SQL and Mongo full loaders sort by
    /// id). The same secret may be reused in a different namespace.
    ///
    /// Admin write-time validation rejects NEW violations; this guard covers
    /// pre-existing and out-of-band rows, mirroring
    /// [`Self::quarantine_colliding_consumer_identities`]. A stripped
    /// credential fails closed: the hmac_auth plugin returns 401 for a
    /// consumer with no hmac_auth entries. Returns one human-readable message
    /// per quarantined credential (never containing the secret); callers log
    /// these at `error!` severity.
    pub fn quarantine_invalid_hmac_credentials(&mut self) -> Vec<String> {
        let mut claimed: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut messages = Vec::new();

        for consumer in &mut self.consumers {
            let Some(value) = consumer.credentials.get("hmac_auth") else {
                continue;
            };
            let secrets: Option<Vec<String>> = match value.as_array() {
                Some(entries) if !entries.is_empty() => entries
                    .iter()
                    .map(|entry| {
                        entry
                            .as_object()
                            .filter(|obj| obj.len() == 1)
                            .and_then(|obj| obj.get("secret"))
                            .and_then(|secret| secret.as_str())
                            .filter(|secret| hmac_secret_strength(secret) >= MIN_HMAC_SECRET_LENGTH)
                            .map(str::to_owned)
                    })
                    .collect(),
                _ => None,
            };
            let Some(secrets) = secrets else {
                consumer.credentials.remove("hmac_auth");
                messages.push(format!(
                    "Quarantined hmac_auth credential of consumer {:?}: a stored entry \
                     is malformed or its secret has fewer than {} non-whitespace \
                     characters — the credential is excluded from this config load so \
                     the weak secret cannot authenticate. Repair the stored credential \
                     to restore it.",
                    consumer.id, MIN_HMAC_SECRET_LENGTH
                ));
                continue;
            };
            let namespace_claims = claimed.entry(consumer.namespace.clone()).or_default();
            match secrets
                .iter()
                .find_map(|secret| namespace_claims.get(secret))
            {
                Some(other_id) => {
                    let other_id = other_id.clone();
                    consumer.credentials.remove("hmac_auth");
                    messages.push(format!(
                        "Quarantined hmac_auth credential of consumer {:?}: its shared \
                         secret is also claimed by consumer {:?} in namespace {:?} — the \
                         credential is excluded from this config load to prevent cross-Consumer \
                         signature forgery. Rotate one of the secrets to restore it.",
                        consumer.id, other_id, consumer.namespace
                    ));
                }
                None => {
                    for secret in secrets {
                        namespace_claims
                            .entry(secret)
                            .or_insert_with(|| consumer.id.clone());
                    }
                }
            }
        }

        messages
    }

    /// Cross-Consumer `jwt` secret collisions within each namespace, as
    /// `(consumer id, conflicting consumer id, namespace)` triples, each pair
    /// reported once.
    ///
    /// `jwt_auth` selects the verifying Consumer from the token's unverified,
    /// signer-chosen identity claim, so anyone who can sign with a secret two
    /// Consumers share can sign as either of them. Reuse across namespaces and
    /// within one Consumer (rotation entries sharing a secret) is allowed.
    fn jwt_credential_collisions(&self) -> Vec<(&str, &str, &str)> {
        let mut owners: HashMap<(&str, &str), &str> = HashMap::new();
        let mut collisions: Vec<(&str, &str, &str)> = Vec::new();

        for consumer in &self.consumers {
            let namespace = consumer.namespace.as_str();
            let id = consumer.id.as_str();
            let Some(value) = consumer.credentials.get("jwt") else {
                continue;
            };
            for secret in jwt_credential_secret_values(value) {
                match owners.entry((namespace, secret)) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(id);
                    }
                    std::collections::hash_map::Entry::Occupied(slot) => {
                        let owner = *slot.get();
                        let collision = (id, owner, namespace);
                        if owner != id && !collisions.contains(&collision) {
                            collisions.push(collision);
                        }
                    }
                }
            }
        }

        collisions
    }

    /// Error text for one cross-Consumer JWT secret collision. Names only
    /// consumer ids and the namespace, never the secret.
    fn jwt_collision_message(consumer_id: &str, other_id: &str, namespace: &str) -> String {
        format!(
            "Duplicate jwt secret in consumer {:?} (conflicts with consumer {:?} in namespace {:?}); \
             each Consumer needs its own JWT signing secret",
            consumer_id, other_id, namespace
        )
    }

    fn jwt_credential_uniqueness_errors(&self) -> Vec<String> {
        self.jwt_credential_collisions()
            .into_iter()
            .map(|(id, other, namespace)| Self::jwt_collision_message(id, other, namespace))
            .collect()
    }

    /// Validate the cross-Consumer `jwt` secret constraint for collisions that
    /// involve one of `consumer_ids`. Admin candidate checks use this narrower
    /// surface so a pre-existing duplicate between two other Consumers (which
    /// the full-load quarantine already strips) does not block an unrelated
    /// write or the repair of one side.
    pub fn validate_unique_jwt_credentials_for_consumers(
        &self,
        consumer_ids: &[&str],
    ) -> Result<(), Vec<String>> {
        let duplicates: Vec<String> = self
            .jwt_credential_collisions()
            .into_iter()
            .filter(|collision| {
                consumer_ids.contains(&collision.0) || consumer_ids.contains(&collision.1)
            })
            .map(|(id, other, namespace)| Self::jwt_collision_message(id, other, namespace))
            .collect();

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Fail-closed handling of Consumer `jwt` credential policy at full-load
    /// and runtime-swap time.
    ///
    /// Ownership is decided first, from the untouched snapshot: every secret
    /// string a consumer stores counts, including one in an entry that is
    /// itself malformed or weak, because removing a credential from
    /// verification does not remove its holder's knowledge of the secret.
    /// Then the `jwt` credential is stripped from every consumer that:
    ///
    /// - holds a secret that another consumer in the same namespace also
    ///   holds. There is no first-loaded winner (unlike
    ///   [`Self::quarantine_invalid_hmac_credentials`]): whoever holds a
    ///   shared JWT secret can sign a token naming any Consumer that accepts
    ///   it, so no holder is a trustworthy owner;
    /// - holds a secret that `history` records as shared in an earlier
    ///   generation. An incremental swap patches the already-quarantined live
    ///   snapshot, which no longer shows the other holder, so the history is
    ///   what keeps a still-shared (or once-shared, hence known to another
    ///   Consumer) key from being reactivated by a later point delta;
    /// - stores anything other than a non-empty array of objects each
    ///   carrying a string `secret` with at least [`MIN_JWT_SECRET_LENGTH`]
    ///   non-whitespace characters.
    ///
    /// All secrets in a credential quarantined for current or historical
    /// sharing are returned in
    /// [`JwtQuarantineOutcome::shared`] (as namespace-bound digests, never the
    /// secret); `history` itself is only read, so the caller decides whether
    /// the candidate was accepted before recording them. The same secret may be
    /// reused in a different namespace. Extra legacy fields beside `secret`
    /// (for example a historical `algorithm: HS256` selector) are left to
    /// admission-time validation; the verifier only ever reads `secret`.
    ///
    /// Admin write-time validation rejects NEW violations; this guard covers
    /// pre-existing and out-of-band rows and snapshots from sources that
    /// bypass the SQL/Mongo loaders. A stripped credential fails closed: the
    /// `jwt_auth` plugin returns 401 for a consumer with no `jwt` entries.
    /// Messages never contain the secret; callers log them at `error!`.
    pub fn quarantine_invalid_jwt_credentials_against(
        &mut self,
        history: &JwtSharedSecretHistory,
    ) -> JwtQuarantineOutcome {
        let mut shared = JwtSharedSecretRecords::default();
        let decisions: Vec<Option<JwtQuarantineReason>> = {
            let mut holders: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
            for consumer in &self.consumers {
                let Some(value) = consumer.credentials.get("jwt") else {
                    continue;
                };
                for secret in jwt_credential_secret_values(value) {
                    let ids = holders
                        .entry((consumer.namespace.as_str(), secret))
                        .or_default();
                    if !ids.contains(&consumer.id.as_str()) {
                        ids.push(consumer.id.as_str());
                    }
                }
            }
            for ((namespace, secret), ids) in &holders {
                if ids.len() > 1 {
                    shared.push(namespace, secret);
                }
            }

            self.consumers
                .iter()
                .map(|consumer| {
                    let value = consumer.credentials.get("jwt")?;
                    let namespace = consumer.namespace.as_str();
                    let secrets = jwt_credential_secret_values(value);
                    let other_holder = secrets.iter().find_map(|secret| {
                        holders
                            .get(&(namespace, *secret))
                            .and_then(|ids| ids.iter().find(|id| **id != consumer.id.as_str()))
                            .map(|id| (*id).to_string())
                    });
                    if let Some(other_id) = other_holder {
                        return Some(JwtQuarantineReason::Shared(other_id));
                    }
                    if !history.namespaces.is_empty()
                        && secrets
                            .iter()
                            .any(|secret| history.contains(namespace, secret))
                    {
                        return Some(JwtQuarantineReason::PreviouslyShared);
                    }
                    if !jwt_credential_value_is_admissible(value) {
                        return Some(JwtQuarantineReason::Weak);
                    }
                    None
                })
                .collect()
        };

        let mut messages = Vec::new();
        for (consumer, decision) in self.consumers.iter_mut().zip(decisions) {
            let Some(reason) = decision else {
                continue;
            };
            if let Some(value) = consumer.credentials.remove("jwt")
                && matches!(
                    &reason,
                    JwtQuarantineReason::Shared(_) | JwtQuarantineReason::PreviouslyShared
                )
            {
                // The whole rotation array disappears from the live snapshot.
                // Keep every key so a later delta cannot assign an omitted key
                // to another Consumer while its former holder still knows it.
                for secret in jwt_credential_secret_values(&value) {
                    shared.push(&consumer.namespace, secret);
                }
            }
            messages.push(match reason {
                JwtQuarantineReason::Shared(other_id) => format!(
                    "Quarantined jwt credential of consumer {:?}: one of its secrets is also \
                     configured on consumer {:?} in namespace {:?} — whoever holds a shared \
                     secret can sign tokens as either Consumer, so the credential is excluded \
                     on every Consumer that shares it. Give each of them a new, distinct \
                     secret to restore it, before any restart: a restarted process no longer \
                     knows which secrets were shared.",
                    consumer.id, other_id, consumer.namespace
                ),
                JwtQuarantineReason::PreviouslyShared => format!(
                    "Quarantined jwt credential of consumer {:?}: one of its secrets belonged \
                     to a credential quarantined for sharing in namespace {:?} in an earlier \
                     configuration generation of this process, so a former holder may still \
                     know it. Replace the entire credential with new, distinct secrets to \
                     restore it.",
                    consumer.id, consumer.namespace
                ),
                JwtQuarantineReason::Weak => format!(
                    "Quarantined jwt credential of consumer {:?}: a stored entry is \
                     malformed or its secret has fewer than {} non-whitespace characters \
                     — the credential is excluded from this config load so the weak \
                     secret cannot authenticate. Repair the stored credential to restore it.",
                    consumer.id, MIN_JWT_SECRET_LENGTH
                ),
            });
        }

        JwtQuarantineOutcome { messages, shared }
    }

    /// Reject a runtime snapshot in which one keyauth key, basicauth username,
    /// or exact mTLS identity belongs to two Consumers of the same namespace
    /// (issue #6572).
    ///
    /// `ConsumerIndex` maps each of these to exactly one Consumer, last
    /// inserted wins, so publishing such a snapshot would authenticate the
    /// shared credential as whichever Consumer happened to be indexed last.
    /// File mode already refuses these configs; this check makes database
    /// full loads, CP snapshots and deltas, and every runtime swap refuse them
    /// too, the same way the case-folded DNS check
    /// ([`Self::validate_unique_mtls_dns_identities`]) does. Persistence
    /// (`consumer_credential_index`, `consumer_identity_index`) and admin
    /// write-time validation block new collisions; this covers pre-existing
    /// or out-of-band rows. Repeated values inside one Consumer (rotation
    /// entries) are allowed, and the same value may be reused in another
    /// namespace. Messages name only consumer ids and the namespace, never
    /// the key, username, or identity value.
    pub fn validate_unique_consumer_auth_credentials(&self) -> Result<(), Vec<String>> {
        let mut keyauth: HashMap<(&str, &str), &str> = HashMap::new();
        let mut basicauth: HashMap<(&str, &str), &str> = HashMap::new();
        let mut mtls: HashMap<(&str, &str), &str> = HashMap::new();
        let mut errors = Vec::new();

        for consumer in &self.consumers {
            let namespace = consumer.namespace.as_str();
            let id = consumer.id.as_str();
            for entry in consumer.credential_entries("keyauth") {
                if let Some(key) = entry.get("key").and_then(|value| value.as_str())
                    && let Some(owner) = keyauth.insert((namespace, key), id)
                    && owner != id
                {
                    errors.push(format!(
                        "Consumer {:?} shares a keyauth API key with consumer {:?} in namespace \
                         {:?}; rotate one of the keys",
                        id, owner, namespace
                    ));
                }
            }
            if consumer.has_credential("basicauth")
                && let Some(owner) = basicauth.insert((namespace, consumer.username.as_str()), id)
                && owner != id
            {
                errors.push(format!(
                    "Consumer {:?} shares its basicauth username with consumer {:?} in \
                     namespace {:?}",
                    id, owner, namespace
                ));
            }
            for entry in consumer.credential_entries("mtls_auth") {
                if let Some(identity) = entry.get("identity").and_then(|value| value.as_str())
                    && let Some(owner) = mtls.insert((namespace, identity), id)
                    && owner != id
                {
                    errors.push(format!(
                        "Consumer {:?} shares an mtls_auth identity with consumer {:?} in \
                         namespace {:?}",
                        id, owner, namespace
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate only the exact and effective-DNS mTLS identity constraints.
    /// Admin candidate checks use this narrower surface so unrelated legacy
    /// keyauth/basicauth collisions do not block mTLS configuration repairs.
    pub fn validate_unique_mtls_credentials(&self) -> Result<(), Vec<String>> {
        let duplicates = self.mtls_credential_uniqueness_errors();

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Validate that consumer credentials are unique across all consumers.
    ///
    /// Checks keyauth API keys, basicauth usernames, HMAC shared secrets,
    /// Consumer JWT secrets (per namespace), and mTLS identities.
    /// mTLS identities are exact by default and additionally ASCII-case-folded
    /// when an effective `san_dns` mTLS policy can consume the DNS lookup index.
    /// If two consumers share the same credential, the ConsumerIndex silently
    /// overwrites one, causing the wrong consumer to be authenticated.
    pub fn validate_unique_consumer_credentials(&self) -> Result<(), Vec<String>> {
        // keyauth key -> (index of the owning consumer, its id). The index, not
        // the id, decides "same consumer": ids are only unique per namespace.
        let mut seen_keyauth: HashMap<&str, (usize, &str)> = HashMap::new();
        let mut seen_basicauth: HashMap<&str, &str> = HashMap::new();
        let mut duplicates = Vec::new();

        for (consumer_index, consumer) in self.consumers.iter().enumerate() {
            // Check all keyauth entries. A key repeated inside one consumer's
            // own array is harmless (both copies authenticate the same
            // consumer), and the Admin API stores it, so it is not a conflict:
            // refusing it here would make that namespace's own `GET /backup`
            // unrestorable (issue #7688). The same rule as hmac_auth / jwt.
            for entry in consumer.credential_entries("keyauth") {
                if let Some(key) = entry.get("key").and_then(|s| s.as_str())
                    && let Some((existing_index, existing_id)) =
                        seen_keyauth.insert(key, (consumer_index, consumer.id.as_str()))
                    && existing_index != consumer_index
                {
                    // Do NOT include the API key value in the error message for security
                    duplicates.push(format!(
                        "Duplicate keyauth API key in consumer {:?} (conflicts with consumer {:?})",
                        consumer.id, existing_id
                    ));
                }
            }

            // basicauth consumers are indexed by username — duplicates cause silent overwrite
            if consumer.has_credential("basicauth")
                && let Some(existing_id) = seen_basicauth.insert(&consumer.username, &consumer.id)
            {
                duplicates.push(format!(
                    "Duplicate basicauth username {:?} in consumer {:?} (conflicts with consumer {:?})",
                    consumer.username, consumer.id, existing_id
                ));
            }
        }

        duplicates.extend(self.hmac_credential_uniqueness_errors());
        duplicates.extend(self.jwt_credential_uniqueness_errors());
        duplicates.extend(self.mtls_credential_uniqueness_errors());

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Reject case-variant identities before publishing the lower-cased DNS
    /// lookup index. Exact-match mTLS policies remain case-sensitive.
    pub fn validate_unique_mtls_dns_identities(&self) -> Result<(), Vec<String>> {
        if !self.has_effective_mtls_dns_identity_policy() {
            return Ok(());
        }

        let mut seen_exact: HashMap<&str, &str> = HashMap::new();
        let mut seen_dns: HashMap<String, &str> = HashMap::new();
        let mut duplicates = Vec::new();
        for consumer in &self.consumers {
            for entry in consumer.credential_entries("mtls_auth") {
                let Some(identity) = entry.get("identity").and_then(|value| value.as_str()) else {
                    continue;
                };
                if seen_exact.insert(identity, &consumer.id).is_some() {
                    // The general credential validator reports exact duplicates.
                    continue;
                }
                if let Some(existing_id) =
                    seen_dns.insert(identity.to_ascii_lowercase(), &consumer.id)
                {
                    duplicates.push(format!(
                        "Duplicate mtls_auth DNS identity {:?} (ASCII case-insensitive) in consumer {:?} (conflicts with consumer {:?})",
                        identity, consumer.id, existing_id
                    ));
                }
            }
        }

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Whether the proxy/plugin graph can consume the case-folded DNS identity
    /// index. Persistence uses this policy-only predicate before loading the
    /// namespace's Consumers, which keeps ordinary guarded CRUD O(policy graph)
    /// when no enabled `san_dns` policy exists.
    pub(crate) fn has_effective_mtls_dns_identity_policy(&self) -> bool {
        // The plugin cache keeps globals as the fallback for every proxy ID
        // absent from its association map, including synthesized mesh relays.
        // Local associations can shadow a global on registered proxies, but
        // cannot make that global dormant for unknown proxy IDs.
        self.plugin_configs.iter().any(|plugin| {
            plugin.scope == PluginScope::Global && plugin.is_mtls_dns_identity_policy()
        }) || self
            .effective_mtls_auth_plugins_by_proxy()
            .into_iter()
            .flat_map(|(_, plugins)| plugins)
            .any(PluginConfig::is_mtls_dns_identity_policy)
    }

    /// Canonical DNS identity owners for every currently ambiguous key.
    ///
    /// Delete admission compares the post-delete map with the pre-delete map.
    /// A delete may retain or reduce restored/out-of-band ambiguity, but it may
    /// not add a canonical key or a new Consumer owner to one. This permits
    /// repair-oriented and unrelated deletes without allowing an identity
    /// collision to be enabled by a policy-graph change.
    pub(crate) fn mtls_dns_identity_conflicts(&self) -> BTreeMap<String, BTreeSet<String>> {
        if !self.has_effective_mtls_dns_identity_policy() {
            return BTreeMap::new();
        }

        let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for consumer in &self.consumers {
            for entry in consumer.credential_entries("mtls_auth") {
                let Some(identity) = entry.get("identity").and_then(|value| value.as_str()) else {
                    continue;
                };
                owners
                    .entry(identity.to_ascii_lowercase())
                    .or_default()
                    .insert(consumer.id.clone());
            }
        }
        owners.retain(|_, consumers| consumers.len() > 1);
        owners
    }

    pub(crate) fn introduces_new_mtls_dns_identity_conflict(
        &self,
        prior: &BTreeMap<String, BTreeSet<String>>,
    ) -> bool {
        self.mtls_dns_identity_conflicts()
            .iter()
            .any(|(identity, owners)| {
                !prior
                    .get(identity)
                    .is_some_and(|prior_owners| owners.is_subset(prior_owners))
            })
    }

    /// Validate that upstream names are unique when present.
    ///
    /// The `name` field is optional — multiple upstreams with `None` names
    /// are allowed. Only non-empty names must be unique.
    pub fn validate_unique_upstream_names(&self) -> Result<(), Vec<String>> {
        let mut seen: HashMap<&str, &str> = HashMap::new();
        let mut duplicates = Vec::new();

        for upstream in &self.upstreams {
            if let Some(ref name) = upstream.name
                && let Some(existing_id) = seen.insert(name.as_str(), &upstream.id)
            {
                duplicates.push(format!(
                    "Duplicate upstream name {:?} in upstream {:?} (conflicts with {:?})",
                    name, upstream.id, existing_id
                ));
            }
        }

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Validate that proxy names are unique when present.
    ///
    /// The `name` field is optional — multiple proxies with `None` names
    /// are allowed. Only non-empty names must be unique.
    pub fn validate_unique_proxy_names(&self) -> Result<(), Vec<String>> {
        let mut seen: HashMap<&str, &str> = HashMap::new();
        let mut duplicates = Vec::new();

        for proxy in &self.proxies {
            if let Some(ref name) = proxy.name
                && let Some(existing_id) = seen.insert(name.as_str(), &proxy.id)
            {
                duplicates.push(format!(
                    "Duplicate proxy name {:?} in proxy {:?} (conflicts with {:?})",
                    name, proxy.id, existing_id
                ));
            }
        }

        if duplicates.is_empty() {
            Ok(())
        } else {
            Err(duplicates)
        }
    }

    /// Validate that proxy upstream_id references point to existing upstreams.
    ///
    /// In database mode the DB enforces this via foreign key constraints.
    /// In file mode there's no DB, so this catches dangling references
    /// at config load time.
    ///
    /// A backend TLS SNI override is deliberately NOT screened here. It once
    /// rejected effective retry, request-body-buffering plugins, and
    /// `pool_enable_http2: false` because only the direct-H2 pool could carry a
    /// server name (issue #2954). The reqwest/HTTP-1.1 SNI dial serves all
    /// three, so those rejections refused working Gateway API `BackendTLSPolicy`
    /// shapes (issue #3276). The remaining fail-closed answers are runtime
    /// decisions that config cannot make: the `502` /
    /// `backend_tls_sni_requires_direct_h2` when a dial genuinely cannot be
    /// constructed, and the WebSocket transport's own pre-dial refusal
    /// (`crate::proxy::websocket_backend_tls_sni_unsupported`).
    pub fn validate_upstream_references(&self) -> Result<(), Vec<String>> {
        // Upstream references are namespace-local. A bare-id index would accept
        // a dangling same-namespace reference whenever another tenant owns
        // that id, and would run mesh-transport / subset checks against the
        // wrong upstream.
        let upstreams_by_key: HashMap<(&str, &str), &Upstream> = self
            .upstreams
            .iter()
            .map(|u| ((u.namespace.as_str(), u.id.as_str()), u))
            .collect();
        let mut errors = Vec::new();

        for proxy in &self.proxies {
            if let Some(ref uid) = proxy.upstream_id {
                match upstreams_by_key.get(&(proxy.namespace.as_str(), uid.as_str())) {
                    Some(upstream) => {
                        if let Some(subset_name) = proxy.upstream_subset.as_deref() {
                            let subset_exists = upstream.subsets.as_ref().is_some_and(|subsets| {
                                subsets.iter().any(|s| s.name == subset_name)
                            });
                            if !subset_exists {
                                errors.push(format!(
                                    "Proxy {:?} references upstream_subset {:?} that is not defined on upstream_id {:?}",
                                    proxy.id, subset_name, uid
                                ));
                            }
                        }
                    }
                    None => {
                        errors.push(format!(
                            "Proxy {:?} references non-existent upstream_id {:?}",
                            proxy.id, uid
                        ));
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Enabled `global` plugin configs grouped by plugin name, in config order.
    ///
    /// Composition validators resolve each proxy's effective instances of a
    /// plugin as "its scoped instances, else the enabled globals". Looking the
    /// globals up here once keeps that resolution O(proxies + plugin configs);
    /// scanning every plugin config per proxy made each validator
    /// O(proxies × plugin configs) on every reload (issue #6057).
    pub fn enabled_global_plugin_configs_by_name(&self) -> HashMap<&str, Vec<&PluginConfig>> {
        let mut globals: HashMap<&str, Vec<&PluginConfig>> = HashMap::new();
        for plugin in &self.plugin_configs {
            if plugin.enabled && plugin.scope == PluginScope::Global {
                globals
                    .entry(plugin.plugin_name.as_str())
                    .or_default()
                    .push(plugin);
            }
        }
        globals
    }

    /// Validate plugin resource invariants and proxy/plugin associations.
    pub fn validate_plugin_references(&self) -> Result<(), Vec<String>> {
        // Proxy and plugin identities are namespace-local. Bare-id indexes
        // would accept a dangling same-namespace proxy_id whenever another
        // tenant owns that id, and would resolve associations onto the wrong
        // tenant's PluginConfig.
        let proxy_keys: HashSet<(&str, &str)> = self
            .proxies
            .iter()
            .map(|p| (p.namespace.as_str(), p.id.as_str()))
            .collect();
        let plugin_by_key: HashMap<(&str, &str), &PluginConfig> = self
            .plugin_configs
            .iter()
            .map(|pc| ((pc.namespace.as_str(), pc.id.as_str()), pc))
            .collect();
        let mut errors = Vec::new();

        let enabled_prometheus_metrics: Vec<&str> = self
            .plugin_configs
            .iter()
            .filter(|plugin| plugin.enabled && plugin.plugin_name == "prometheus_metrics")
            .map(|plugin| plugin.id.as_str())
            .collect();
        if enabled_prometheus_metrics.len() > 1 {
            errors.push(format!(
                "prometheus_metrics permits at most one enabled global instance; found: {}",
                enabled_prometheus_metrics.join(", ")
            ));
        }

        if let Err(chargeback_errors) = crate::plugins::api_chargeback::validate_composition(self) {
            errors.extend(chargeback_errors);
        }

        if let Err(dedup_errors) = crate::plugins::request_deduplication::validate_composition(self)
        {
            errors.extend(dedup_errors);
        }

        if let Err(soap_errors) = crate::plugins::soap_ws_security::validate_composition(self) {
            errors.extend(soap_errors);
        }

        if let Err(mcp_errors) = crate::plugins::mcp_gateway::validate_composition(self) {
            errors.extend(mcp_errors);
        }

        for plugin in &self.plugin_configs {
            // `transaction_log_schema` is process-global by design (it
            // registers named schemas into a single registry); reject
            // proxy / proxy_group scopes explicitly so the error is clear.
            if plugin.plugin_name == "transaction_log_schema" && plugin.scope != PluginScope::Global
            {
                errors.push(format!(
                    "PluginConfig {:?} (transaction_log_schema) must have scope `global`",
                    plugin.id
                ));
            }
            if plugin.plugin_name == "prometheus_metrics" && plugin.scope != PluginScope::Global {
                errors.push(format!(
                    "PluginConfig {:?} (prometheus_metrics) must have scope `global`",
                    plugin.id
                ));
            }
            // `openapi_validator`'s operation table describes ONE proxy's API.
            // A global or proxy-group instance would apply it to every proxy it
            // reaches and, with `fail_on_unknown_operation`, refuse every
            // unrelated route. The Admin API already requires proxy scope; the
            // same rule holds for file-mode and every other full-config load.
            if plugin.plugin_name == "openapi_validator" && plugin.scope != PluginScope::Proxy {
                errors.push(format!(
                    "PluginConfig {:?} (openapi_validator) must have scope `proxy`",
                    plugin.id
                ));
            }
            // Compile the declarative execution trigger here so a malformed
            // regex/CIDR/field shape is a config-load error, not a per-request
            // surprise. Plugin-cache publication compiles it again (and adds the
            // fail-closed composition rules that need the constructed plugin).
            if let Some(trigger) = plugin.trigger.as_ref()
                && let Err(error) = trigger.validate()
            {
                errors.push(format!("PluginConfig {:?}: {}", plugin.id, error));
            }
            match plugin.scope {
                PluginScope::Global => {
                    if plugin.proxy_id.is_some() {
                        errors.push(format!(
                            "PluginConfig {:?} with scope `global` must not have proxy_id",
                            plugin.id
                        ));
                    }
                }
                PluginScope::Proxy => match plugin.proxy_id.as_deref() {
                    Some(proxy_id) => {
                        if !proxy_keys.contains(&(plugin.namespace.as_str(), proxy_id)) {
                            errors.push(format!(
                                "PluginConfig {:?} references non-existent proxy_id {:?}",
                                plugin.id, proxy_id
                            ));
                        }
                    }
                    None => errors.push(format!(
                        "PluginConfig {:?} with scope `proxy` must have proxy_id",
                        plugin.id
                    )),
                },
                PluginScope::ProxyGroup => {
                    if plugin.proxy_id.is_some() {
                        errors.push(format!(
                            "PluginConfig {:?} with scope `proxy_group` must not have proxy_id (associations are managed via proxy.plugins)",
                            plugin.id
                        ));
                    }
                }
            }
        }

        for proxy in &self.proxies {
            let mut seen_assoc_ids: HashSet<&str> = HashSet::new();
            for assoc in &proxy.plugins {
                if !seen_assoc_ids.insert(assoc.plugin_config_id.as_str()) {
                    errors.push(format!(
                        "Proxy {:?} references plugin_config {:?} more than once",
                        proxy.id, assoc.plugin_config_id
                    ));
                }

                match plugin_by_key
                    .get(&(proxy.namespace.as_str(), assoc.plugin_config_id.as_str()))
                {
                    Some(plugin) => match plugin.scope {
                        PluginScope::Global => {
                            errors.push(format!(
                                "Proxy {:?} references plugin_config {:?} with scope `global` — proxy associations may only reference proxy-scoped or proxy_group-scoped plugin configs",
                                proxy.id, plugin.id,
                            ));
                        }
                        PluginScope::Proxy => {
                            if plugin.proxy_id.as_deref() != Some(proxy.id.as_str()) {
                                errors.push(format!(
                                    "Proxy {:?} references plugin_config {:?} targeted to proxy {:?}",
                                    proxy.id,
                                    plugin.id,
                                    plugin.proxy_id.as_deref().unwrap_or("<none>")
                                ));
                            }
                        }
                        PluginScope::ProxyGroup => {
                            // ProxyGroup plugins have no proxy_id — any proxy can
                            // reference them via its plugins association list.
                        }
                    },
                    None => errors.push(format!(
                        "Proxy {:?} references non-existent plugin_config {:?}",
                        proxy.id, assoc.plugin_config_id
                    )),
                }
            }
        }

        errors.extend(self.mtls_auth_compatibility_errors());

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate that all resource IDs and namespaces are well-formed.
    ///
    /// Composite runtime keys use a delimiter that is excluded by the shared
    /// ID/namespace grammar. Validate both halves at the config boundary so a
    /// corrupt database row or untrusted file cannot make two tenant
    /// identities collide after encoding.
    pub fn validate_resource_ids(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        for proxy in &self.proxies {
            if let Err(msg) = validate_resource_id(&proxy.id) {
                errors.push(format!("Proxy ID: {}", msg));
            }
            if let Err(msg) = validate_namespace(&proxy.namespace) {
                errors.push(format!("Proxy {:?}: {}", proxy.id, msg));
            }
        }
        for consumer in &self.consumers {
            if let Err(msg) = validate_resource_id(&consumer.id) {
                errors.push(format!("Consumer ID: {}", msg));
            }
            if let Err(msg) = validate_namespace(&consumer.namespace) {
                errors.push(format!("Consumer {:?}: {}", consumer.id, msg));
            }
        }
        for pc in &self.plugin_configs {
            if let Err(msg) = validate_resource_id(&pc.id) {
                errors.push(format!("PluginConfig ID: {}", msg));
            }
            if let Err(msg) = validate_namespace(&pc.namespace) {
                errors.push(format!("PluginConfig {:?}: {}", pc.id, msg));
            }
        }
        for upstream in &self.upstreams {
            if let Err(msg) = validate_resource_id(&upstream.id) {
                errors.push(format!("Upstream ID: {}", msg));
            }
            if let Err(msg) = validate_namespace(&upstream.namespace) {
                errors.push(format!("Upstream {:?}: {}", upstream.id, msg));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate that all resource IDs are unique within their type.
    ///
    /// In database mode the DB PRIMARY KEY / UNIQUE `(namespace, id)`
    /// constraint enforces this. In file mode there's no DB, so this catches
    /// duplicate IDs at config load time. Proxies, consumers, plugin configs,
    /// and upstreams are all unique within a namespace — the same id may exist
    /// in two tenants.
    pub fn validate_unique_resource_ids(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        let mut seen_proxy_ids: HashSet<(&str, &str)> = HashSet::new();
        for proxy in &self.proxies {
            if !seen_proxy_ids.insert((&proxy.namespace, &proxy.id)) {
                errors.push(format!(
                    "Duplicate proxy ID {:?} in namespace {:?}",
                    proxy.id, proxy.namespace
                ));
            }
        }

        let mut seen_consumer_ids: HashSet<(&str, &str)> = HashSet::new();
        for consumer in &self.consumers {
            if !seen_consumer_ids.insert((&consumer.namespace, &consumer.id)) {
                errors.push(format!(
                    "Duplicate consumer ID {:?} in namespace {:?}",
                    consumer.id, consumer.namespace
                ));
            }
        }

        let mut seen_plugin_ids: HashSet<(&str, &str)> = HashSet::new();
        for pc in &self.plugin_configs {
            if !seen_plugin_ids.insert((&pc.namespace, &pc.id)) {
                errors.push(format!(
                    "Duplicate plugin_config ID {:?} in namespace {:?}",
                    pc.id, pc.namespace
                ));
            }
        }

        let mut seen_upstream_ids: HashSet<(&str, &str)> = HashSet::new();
        for upstream in &self.upstreams {
            if !seen_upstream_ids.insert((&upstream.namespace, &upstream.id)) {
                errors.push(format!(
                    "Duplicate upstream ID {:?} in namespace {:?}",
                    upstream.id, upstream.namespace
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate stream proxy (TCP/UDP) configuration.
    ///
    /// - Stream proxies must have a `listen_port` in range 1-65535.
    /// - `listen_port` must be unique across all stream proxies, **unless** the
    ///   proxies sharing the port form one shared listener: an opaque-TLS SNI
    ///   group (all `passthrough: true`, or all ordinary `tcp` listeners with at
    ///   least one declaring `hosts`), a terminating-TLS SNI group (all
    ///   `frontend_tls: true` on `tcp`/`tcps` with at least one declaring
    ///   `hosts`) or an L4 `stream_match` group.
    /// - HTTP-family proxies may set `listen_port` as a port-scoped routing
    ///   identity; those ports do not participate in stream bind sharing.
    /// - SNI-routed proxies sharing a port must not tie on `hosts`, unless both
    ///   set a non-empty `stream_match`, and at most one may have empty `hosts`
    ///   (catch-all/default).
    /// - `hosts` on a stream proxy that cannot SNI-route (`tcps` without
    ///   `frontend_tls`, or `udp`/`dtls`, unless `passthrough: true`) is
    ///   rejected with a field-specific error rather than silently ignored.
    pub fn validate_stream_proxies(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        // Retain the exact proxy entries for each shared port. Proxy IDs are
        // unique only within a namespace, so resolving these entries later by
        // bare ID can select the wrong tenant and let an invalid mixed
        // passthrough/PROXY-protocol/host configuration pass validation.
        let mut port_proxies: HashMap<u16, Vec<&Proxy>> = HashMap::new();

        for proxy in &self.proxies {
            validate_single_stream_proxy_fields(proxy, &mut errors);
            if proxy.dispatch_kind.is_stream()
                && let Some(port) = proxy.listen_port
                && port >= 1
            {
                port_proxies.entry(port).or_default().push(proxy);
            }
        }

        // Validate port sharing rules
        for (port, proxies_on_port) in &port_proxies {
            if proxies_on_port.len() <= 1 {
                continue; // No conflict for single-proxy ports
            }

            let all_passthrough = proxies_on_port.iter().all(|p| p.passthrough);
            // Ordinary opaque TCP listeners (no frontend TLS, no backend TLS
            // origination) share the passthrough group's routing plane: they
            // relay the client's ClientHello verbatim, so `hosts` is a readable
            // SNI predicate. `passthrough` must be homogeneous on the port —
            // the two shapes differ in first-bytes classification and backend
            // TLS handling, and the listener socket is built from one
            // representative before any route is selected.
            let opaque_sni_group = !all_passthrough
                && proxies_on_port
                    .iter()
                    .all(|p| !p.passthrough && p.joins_opaque_tls_sni_plane())
                && proxies_on_port.iter().any(|p| !p.hosts.is_empty());
            // Terminating-TLS SNI group (e.g. Gateway API TLSRoute Terminate):
            // every candidate terminates frontend TLS (`frontend_tls: true`,
            // `passthrough: false`) on `tcp`/`tcps` and at least one declares
            // `hosts`. The listener peeks ClientHello SNI non-destructively to
            // pick the route, terminates TLS via `TlsAcceptor`, verifies
            // post-handshake `server_name()`, and relays to the backend.
            let terminating_sni_group = !all_passthrough
                && proxies_on_port
                    .iter()
                    .all(|p| p.joins_terminating_tls_sni_plane())
                && proxies_on_port.iter().any(|p| !p.hosts.is_empty());
            let stream_match_group = proxies_on_port.iter().all(|p| {
                !p.passthrough
                    && matches!(p.dispatch_kind, DispatchKind::TcpRaw | DispatchKind::TcpTls)
            }) && proxies_on_port
                .iter()
                .any(|p| p.stream_match.as_ref().is_some_and(|m| !m.is_empty()));
            // NodeWaypoint UDP destination group (issue #3861): every candidate
            // is a Ferrum-generated plain-UDP Service listener, and the shared
            // socket demultiplexes by the kernel-reported local destination
            // address. Membership is homogeneous by construction — the
            // materializer refuses a port that mixes UDP and DTLS postures, and
            // a hand-authored proxy can never carry the reserved id prefix.
            let node_waypoint_udp_group = proxies_on_port
                .iter()
                .all(|p| p.joins_node_waypoint_udp_destination_plane());

            if node_waypoint_udp_group {
                // The remaining shared-listener checks below are written for
                // the TCP planes (PROXY protocol, backend TLS, SNI tiers) and
                // none of them applies to a generated datagram group: UDP
                // carries no PROXY header, these listeners never originate
                // backend TLS, and they declare no `hosts`. Their exactness
                // comes from the destination route table instead.
                continue;
            }

            if !all_passthrough
                && !opaque_sni_group
                && !terminating_sni_group
                && !stream_match_group
            {
                let mixed_passthrough = proxies_on_port.iter().any(|p| p.passthrough);
                if mixed_passthrough {
                    errors.push(format!(
                        "Duplicate listen_port \"{}\" mixes passthrough and non-passthrough \
                         proxies — \
                         a shared stream listener is built from one representative before any route \
                         is selected, so every candidate on a port must agree on passthrough",
                        port
                    ));
                    continue;
                }
                let mixed_frontend_tls = proxies_on_port.iter().any(|p| p.frontend_tls)
                    && proxies_on_port.iter().any(|p| !p.frontend_tls);
                if mixed_frontend_tls {
                    errors.push(format!(
                        "Duplicate listen_port \"{}\" mixes frontend_tls settings — every \
                         candidate sharing a port must agree on frontend_tls before route \
                         resolution",
                        port
                    ));
                    continue;
                }
                let non_sni: Vec<&str> = proxies_on_port
                    .iter()
                    .filter(|p| !p.joins_tls_sni_plane())
                    .map(|p| p.id.as_str())
                    .collect();
                errors.push(format!(
                    "Duplicate listen_port \"{}\" — proxies sharing a port must form one shared \
                     listener: \
                     all passthrough: true, all opaque tcp listeners with at least one declaring \
                     hosts (SNI routing), all terminating tcp/tcps listeners (frontend_tls: true) \
                     with at least one declaring hosts, or an L4 stream_match group. Offending: {}",
                    port,
                    if non_sni.is_empty() {
                        "no candidate declares hosts or stream_match".to_string()
                    } else {
                        non_sni
                            .iter()
                            .map(|id| format!("{id:?}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ));
                continue;
            }

            // All proxies sharing a port must agree on stream_proxy_protocol:
            // the PROXY header is read from the raw stream BEFORE the TLS
            // ClientHello / L4 match resolution, so the accept loop can only
            // apply one per-listener decision.
            let pp_enabled: Vec<&str> = proxies_on_port
                .iter()
                .filter(|p| p.stream_proxy_protocol == Some(true))
                .map(|p| p.id.as_str())
                .collect();
            if !pp_enabled.is_empty() && pp_enabled.len() != proxies_on_port.len() {
                errors.push(format!(
                    "Shared listen_port \"{}\" mixes stream_proxy_protocol settings \
                     ({} enable it) — \
                     the PROXY header is parsed before SNI/L4 match resolution, so every proxy sharing a \
                     port must agree on stream_proxy_protocol",
                    port,
                    pp_enabled
                        .iter()
                        .map(|id| format!("{id:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            // A shared socket is constructed from one representative proxy,
            // before route resolution can select a candidate. Every property
            // consumed at that listener boundary must therefore agree. Do not
            // let hash/config order choose which candidate's behavior wins.
            let Some(representative) = proxies_on_port.first().copied() else {
                continue;
            };
            let mixed_scheme = proxies_on_port
                .iter()
                .any(|p| p.effective_scheme() != representative.effective_scheme());
            if mixed_scheme {
                errors.push(format!(
                    "Shared listen_port \"{}\" mixes backend schemes — every candidate must use \
                     the same tcp/tcps listener scheme",
                    port
                ));
            }
            let mixed_frontend_tls = proxies_on_port
                .iter()
                .any(|p| p.frontend_tls != representative.frontend_tls);
            if mixed_frontend_tls {
                errors.push(format!(
                    "Shared listen_port \"{}\" mixes frontend_tls settings — every candidate \
                     must agree before route resolution",
                    port
                ));
            }
            if representative.effective_scheme() == BackendScheme::Tcps
                && !representative.passthrough
            {
                let representative_tls = &representative.resolved_tls;
                let mixed_backend_tls = proxies_on_port.iter().any(|p| {
                    let tls = &p.resolved_tls;
                    tls.verify_server_cert != representative_tls.verify_server_cert
                        || tls.server_ca_cert_path != representative_tls.server_ca_cert_path
                        || tls.client_cert_path != representative_tls.client_cert_path
                        || tls.client_key_path != representative_tls.client_key_path
                        || tls.san_allow_list != representative_tls.san_allow_list
                });
                if mixed_backend_tls {
                    errors.push(format!(
                        "Shared listen_port \"{}\" mixes backend TLS listener settings — every \
                         tcps candidate must use the same verifier and client identity sources",
                        port
                    ));
                }
            }

            if stream_match_group && !all_passthrough && !opaque_sni_group && !terminating_sni_group
            {
                // Non-passthrough L4 match groups: at most one catch-all
                // (empty / absent stream_match) so OR selection stays deterministic.
                let catch_all = proxies_on_port
                    .iter()
                    .filter(|p| {
                        p.stream_match
                            .as_ref()
                            .map(|m| m.is_empty())
                            .unwrap_or(true)
                    })
                    .count();
                if catch_all > 1 {
                    errors.push(format!(
                        "L4 stream_match port \"{}\" has {catch_all} catch-all proxies — at most \
                         one unconstrained match is allowed",
                        port
                    ));
                }
                continue;
            }

            // Opaque-TLS SNI groups (all-passthrough, or all-ordinary-tcp with
            // at least one declaring hosts): at most one empty-hosts catch-all,
            // and host overlap is forbidden unless both overlapping proxies
            // carry non-empty stream_match criteria (SNI + L4 AND). In that
            // ordered route form, equal criteria are valid too: Istio keeps the
            // later duplicate as an ineffective rule rather than rejecting the
            // VirtualService, and declaration order resolves it safely.
            //
            // These two rules are what make the runtime tier ladder (exact →
            // wildcard → catch-all) unambiguous: a hostname can never be
            // claimed by two matcher-free candidates, and "anything else" can
            // never have two owners.
            let catch_all_count = proxies_on_port
                .iter()
                .filter(|p| p.hosts.is_empty())
                .count();
            if catch_all_count > 1 {
                errors.push(format!(
                    "SNI-routed port \"{}\" has {} proxies with empty hosts — at most one \
                     catch-all is allowed",
                    port, catch_all_count
                ));
            }

            for (i, a) in proxies_on_port.iter().enumerate() {
                for b in &proxies_on_port[i + 1..] {
                    if !sni_hosts_conflict(&a.hosts, &b.hosts) {
                        continue;
                    }
                    let a_match = a.stream_match.as_ref().filter(|m| !m.is_empty());
                    let b_match = b.stream_match.as_ref().filter(|m| !m.is_empty());
                    if a_match.is_some() && b_match.is_some() {
                        // Ordered L4 predicates (equal or distinct) make the
                        // first matching SNI candidate deterministic.
                        continue;
                    }
                    errors.push(format!(
                        "SNI-routed proxies {:?} and {:?} on port \"{}\" have overlapping hosts — \
                         each SNI hostname must route to exactly one matcher-free proxy (or ordered stream_match criteria)",
                        a.id, b.id, port
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate that stream proxy ports do not conflict with gateway reserved ports.
    ///
    /// Reserved ports are the gateway's own listener ports (proxy HTTP/HTTPS,
    /// admin HTTP/HTTPS, CP gRPC). A stream proxy binding to one of these would
    /// shadow the gateway listener and cause startup failures or undefined behavior.
    pub fn validate_stream_proxy_port_conflicts(
        &self,
        reserved_ports: &std::collections::HashSet<u16>,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            if proxy.dispatch_kind.is_stream()
                && let Some(port) = proxy.listen_port
                && reserved_ports.contains(&port)
            {
                errors.push(format!(
                    "Stream proxy {:?} `listen_port` \"{}\" conflicts with a gateway \
                     reserved port \
                     (proxy/admin/gRPC listener)",
                    proxy.id, port
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_connect_timeout() -> u64 {
    5000
}

fn default_read_timeout() -> u64 {
    30000
}

fn default_write_timeout() -> u64 {
    30000
}

fn default_udp_idle_timeout() -> u64 {
    60
}

fn validate_single_proxy_listen_path_encoding(proxy: &Proxy, errors: &mut Vec<String>) {
    if proxy.dispatch_kind.is_stream() {
        return;
    }
    let Some(path) = proxy.listen_path.as_deref() else {
        return;
    };
    if let Some(reason) = non_canonical_listen_path_reason(path) {
        errors.push(format!(
            "Proxy {:?}: listen_path {:?} is not a canonical policy path ({}); request paths are canonicalized before route lookup, so a non-canonical listen_path is unreachable and creates a routing/auth bypass",
            proxy.id, path, reason
        ));
    }
    if listen_path_requires_path_parameters(path) && !proxy.allow_path_parameters {
        errors.push(format!(
            "Proxy {:?}: {LISTEN_PATH_PARAMETER_ERROR}",
            proxy.id
        ));
    }
}

fn validate_single_stream_proxy_fields(proxy: &Proxy, errors: &mut Vec<String>) {
    if proxy.dispatch_kind.is_stream() {
        match proxy.listen_port {
            None => {
                errors.push(format!(
                    "Stream proxy {:?} (scheme {}) must have a listen_port",
                    proxy.id,
                    proxy.scheme_display()
                ));
            }
            Some(port) if port < 1 => {
                errors.push(format!(
                    "Stream proxy {:?} has invalid listen_port \"{}\" (must be >= 1)",
                    proxy.id, port
                ));
            }
            Some(_) => {}
        }
        // `hosts` on a stream proxy is an SNI route predicate, and only a
        // listener on one of the two TLS SNI planes reads the ClientHello
        // to select a route. Declaring it anywhere else used to be
        // silently inert — the operator believed the listener admitted
        // one hostname while it actually admitted every connection on
        // the port. Reject with a field-specific diagnostic instead.
        if !proxy.hosts.is_empty() && !proxy.joins_tls_sni_plane() {
            errors.push(format!(
                "Stream proxy {:?} (scheme {}) sets hosts but cannot route by SNI — \
                 hosts is a TLS server_name predicate and requires a TLS SNI listener \
                 (passthrough: true, backend_scheme tcp with frontend_tls: false, or \
                 backend_scheme tcp/tcps with frontend_tls: true)",
                proxy.id,
                proxy.scheme_display()
            ));
        }
    } else if let Some(port) = proxy.listen_port
        && port == 0
    {
        errors.push(format!(
            "HTTP proxy {:?} has invalid listen_port \"{}\" (must be >= 1)",
            proxy.id, port
        ));
    }
    // `stream_proxy_protocol` is valid on every stream family, with two
    // different framings: the connection-borne PROXY header on
    // tcp/tcps, and the per-datagram PROXY v2 DGRAM envelope on
    // udp/dtls (issue #3289). HTTP-family proxies share the global
    // HTTP/HTTPS listeners, so one proxy cannot decide how a listener
    // reads its first bytes: inbound PROXY protocol for those is the
    // listener-level `FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP` / `_HTTPS`
    // setting (issue #5768), and the per-proxy flag stays rejected.
    if proxy.stream_proxy_protocol == Some(true) && !proxy.dispatch_kind.is_stream() {
        errors.push(format!(
            "Proxy {:?} (scheme {}) sets stream_proxy_protocol but that field is only \
             valid for tcp/tcps/udp/dtls stream proxies — for HTTP-family proxies \
             enable inbound PROXY protocol on the listener with \
             FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP / FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS",
            proxy.id,
            proxy.scheme_display()
        ));
    }
    // Outbound PROXY is likewise TCP-borne only.
    if proxy.backend_proxy_protocol.is_some() {
        let is_tcp_stream = matches!(
            proxy.dispatch_kind,
            DispatchKind::TcpRaw | DispatchKind::TcpTls
        );
        if !is_tcp_stream {
            errors.push(format!(
                "Proxy {:?} (scheme {}) sets backend_proxy_protocol but outbound PROXY \
                 protocol is only valid for tcp/tcps stream proxies",
                proxy.id,
                proxy.scheme_display()
            ));
        }
    }
}

/// Validate a single host entry.
///
/// Valid formats:
/// - Exact hostname: `api.example.com` (lowercase, no scheme/port/path)
/// - Wildcard: `*.example.com` (DNS suffix wildcard prefix)
pub fn validate_host_entry(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("host entry must not be empty".to_string());
    }
    if host.len() > MAX_HOST_LENGTH {
        return Err(format!(
            "host {:?} must not exceed {} bytes (UTF-8) (got {} bytes)",
            host,
            MAX_HOST_LENGTH,
            host.len()
        ));
    }
    if host.trim() != host {
        return Err(format!(
            "host {:?} must not have leading or trailing whitespace",
            host
        ));
    }
    if host.contains("://") {
        return Err(format!(
            "host {:?} must not contain a scheme (e.g., `http://`)",
            host
        ));
    }
    if host.contains(':') && !host.starts_with('*') {
        return Err(format!("host {:?} must not contain a port number", host));
    }
    if host.contains('/') {
        return Err(format!("host {:?} must not contain a path", host));
    }
    if host != host.to_lowercase() {
        return Err(format!(
            "host {:?} must be lowercase (got mixed case)",
            host
        ));
    }
    if let Some(wildcard_suffix) = host.strip_prefix("*.") {
        if !WILDCARD_HOST_REGEX.is_match(host) {
            return Err(format!(
                "wildcard host {:?} is invalid: must be `*.domain.tld` format",
                host
            ));
        }
        validate_hostname_labels(wildcard_suffix, host)?;
    } else if host.contains('*') {
        return Err(format!(
            "host {:?} has invalid wildcard: `*` is only allowed as prefix `*.domain`",
            host
        ));
    } else if !HOST_REGEX.is_match(host) {
        return Err(format!(
            "host {:?} is invalid: must be a valid hostname (lowercase letters, digits, dots, hyphens)",
            host
        ));
    } else {
        validate_hostname_labels(host, host)?;
    }
    Ok(())
}

fn validate_hostname_labels(hostname: &str, original: &str) -> Result<(), String> {
    for label in hostname.split('.') {
        if label.is_empty() {
            return Err(format!("host {:?} must not contain empty labels", original));
        }
        if label.len() > 63 {
            return Err(format!(
                "host {:?} contains a label longer than 63 characters",
                original
            ));
        }
        let starts_alnum = label
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric());
        let ends_alnum = label
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric());
        if !starts_alnum || !ends_alnum {
            return Err(format!(
                "host {:?} labels must start and end with an alphanumeric character",
                original
            ));
        }
    }
    Ok(())
}

/// Whether two SNI route candidates on one stream listener claim the same
/// hostname at the same **tier**, making route selection ambiguous.
///
/// Without `stream_match`, stream SNI routing resolves in tier order — exact
/// host, then wildcard, then the single empty-`hosts` catch-all — so "these two
/// host lists can both match some name" is NOT the right conflict test. Only a
/// tie inside one tier is ambiguous:
///
/// * exact vs exact — the same hostname would have two owners: **conflict**.
/// * wildcard vs wildcard — two patterns that can both match some name (equal,
///   or one matching below the other) would have two owners: **conflict**.
/// * exact vs wildcard — the exact host wins deterministically: **allowed**,
///   which is what makes `api.example.com` + `*.example.com` on one port work.
/// * anything vs catch-all — the catch-all is strictly the last tier and is
///   already capped at one per port: **allowed**.
///
/// Using the HTTP router's [`hosts_overlap`] here instead made the wildcard and
/// catch-all tiers unreachable in validated shared config, even though the
/// runtime ladder has always resolved them without ambiguity.
fn sni_hosts_conflict(a: &[String], b: &[String]) -> bool {
    // A catch-all occupies the last tier alone; `catch_all_count` bounds it.
    if a.is_empty() || b.is_empty() {
        return false;
    }
    for host_a in a {
        for host_b in b {
            let wildcard_a = host_a.starts_with("*.");
            let wildcard_b = host_b.starts_with("*.");
            let conflict = match (wildcard_a, wildcard_b) {
                (false, false) => host_a == host_b,
                (true, true) => {
                    host_a == host_b
                        // `*.example.com` and `*.a.example.com` both match
                        // `x.a.example.com`. Compare each pattern against the
                        // other's suffix domain to catch nesting either way.
                        || host_b
                            .strip_prefix("*.")
                            .is_some_and(|suffix| wildcard_matches(host_a, suffix))
                        || host_a
                            .strip_prefix("*.")
                            .is_some_and(|suffix| wildcard_matches(host_b, suffix))
                }
                // Different tiers: exact always wins over wildcard.
                _ => false,
            };
            if conflict {
                return true;
            }
        }
    }
    false
}

/// Check whether two host lists overlap.
///
/// Empty hosts means "match all" (catch-all), which overlaps with everything.
/// Otherwise, checks for any shared exact host or wildcard-to-exact match.
pub fn hosts_overlap(a: &[String], b: &[String]) -> bool {
    // Empty = catch-all, overlaps with everything
    if a.is_empty() || b.is_empty() {
        return true;
    }

    let a_set: HashSet<&str> = a.iter().map(|s| s.as_str()).collect();
    let b_set: HashSet<&str> = b.iter().map(|s| s.as_str()).collect();

    // Check exact overlaps
    if a_set.intersection(&b_set).next().is_some() {
        return true;
    }

    // Check wildcard-to-exact and wildcard-to-wildcard overlaps
    for host_a in a {
        for host_b in b {
            if wildcard_matches(host_a, host_b) || wildcard_matches(host_b, host_a) {
                return true;
            }
        }
    }

    false
}

/// Whether two same-path proxies' host lists overlap in a way
/// [`GatewayConfig::validate_unique_listen_paths`] refuses.
///
/// Translators that materialize several source objects into one route table
/// must arbitrate with THIS predicate: a data plane
/// refuses the whole snapshot on any pair it returns `true` for.
pub(crate) fn ambiguous_path_host_overlap(a: &[String], b: &[String]) -> bool {
    // Empty = catch-all. The catch-all tier sits behind exact and wildcard
    // routes, but two same-path catch-all/specific routes are still ambiguous
    // for configuration ownership and should fail closed.
    if a.is_empty() || b.is_empty() {
        return true;
    }

    // Avoid per-pair HashSet heap allocations for the common small-host-list
    // case; the loop below checks exact equality directly.
    if a.len().saturating_mul(b.len()) > 64 {
        let a_set: HashSet<&str> = a.iter().map(|s| s.as_str()).collect();
        let b_set: HashSet<&str> = b.iter().map(|s| s.as_str()).collect();
        if a_set.intersection(&b_set).next().is_some() {
            return true;
        }
    }

    for host_a in a {
        for host_b in b {
            if host_a == host_b {
                return true;
            }
            let wildcard_a = host_a.starts_with("*.");
            let wildcard_b = host_b.starts_with("*.");
            if wildcard_a != wildcard_b {
                // Exact-host routes are checked before wildcard-host routes in
                // RouterCache, so this overlap is deterministic.
                continue;
            }
            if wildcard_matches(host_a, host_b) || wildcard_matches(host_b, host_a) {
                return true;
            }
        }
    }

    false
}

thread_local! {
    /// Proxy pairs route-conflict validation examined on this thread, so a
    /// test can prove distinct hosts are not compared pairwise (issue #8264).
    /// Thread-local so parallel tests cannot perturb the count.
    static ROUTE_CONFLICT_PAIR_CHECKS: Cell<u64> = const { Cell::new(0) };

    /// Work [`RouteHostIndex`] did on this thread to propose those pairs:
    /// wildcard suffixes hashed plus list entries visited (issue #8264).
    static ROUTE_CONFLICT_INDEX_STEPS: Cell<u64> = const { Cell::new(0) };

    /// Upstream TLS projections run on this thread, so a test can prove one
    /// configuration apply projects once (issue #8277).
    static UPSTREAM_TLS_PROJECTIONS: Cell<u64> = const { Cell::new(0) };
}

/// Number of proxy pairs route-conflict validation examined on the calling
/// thread since it started.
#[doc(hidden)]
pub fn route_conflict_pair_checks_for_test() -> u64 {
    ROUTE_CONFLICT_PAIR_CHECKS.with(Cell::get)
}

/// Number of wildcard suffixes the route-conflict host index hashed plus list
/// entries it visited on the calling thread since it started.
#[doc(hidden)]
pub fn route_conflict_index_steps_for_test() -> u64 {
    ROUTE_CONFLICT_INDEX_STEPS.with(Cell::get)
}

fn note_route_conflict_index_steps(steps: usize) {
    ROUTE_CONFLICT_INDEX_STEPS.with(|count| count.set(count.get().saturating_add(steps as u64)));
}

/// Number of [`GatewayConfig::resolve_upstream_tls`] runs on the calling
/// thread since it started.
#[doc(hidden)]
pub fn upstream_tls_projections_for_test() -> u64 {
    UPSTREAM_TLS_PROJECTIONS.with(Cell::get)
}

/// Which host-overlap predicate a [`RouteHostIndex`] proposes pairs for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostOverlapRule {
    /// [`ambiguous_path_host_overlap`]: a wildcard never conflicts with an
    /// exact host.
    SamePath,
    /// [`hosts_overlap`]: a wildcard conflicts with every host it covers.
    HostOnly,
}

/// Host index over one route-conflict bucket (issue #8264).
///
/// Proposes, for each proxy, the later proxies in the bucket whose host lists
/// can overlap its own, so a bucket of distinct hosts costs its host count and
/// not its pair count. A proposed pair is a candidate only: the caller still
/// applies the exemptions and the overlap predicate. What must hold is the
/// other direction, that every pair the predicate accepts is proposed:
///
/// - an empty host list overlaps everything (`match_all`);
/// - equal host strings overlap (`owners`), compared byte for byte as the
///   predicates do;
/// - `*.suffix` overlaps the hosts [`wildcard_matches`] accepts, which are
///   exactly those [`wildcard_suffix_of_length`] yields `suffix` for.
///   `wildcards` finds the patterns covering a host and `covered` the hosts
///   under a pattern.
///
/// Validation reaches this before an oversized host or an excessive host count
/// is refused, so the index must not cost far more than the pairwise scan it
/// replaces, whatever the input:
///
/// - a proxy with a host over [`MAX_HOST_LENGTH`] is never hashed. It is in
///   `match_all`, so the predicate decides every pair it is part of;
/// - a host is hashed only at the lengths configured wildcards have, and a
///   bucket with many such lengths for its proxy count is not indexed at all
///   ([`Self::MIN_PROXIES_PER_WILDCARD_LENGTH`]);
/// - a proxy is listed once per key and each list is walked once per proxy,
///   however often the proxy repeats a host.
///
/// Proxies are positions in the bucket and every list is ascending.
struct RouteHostIndex<'a> {
    hosts: Vec<&'a [String]>,
    rule: HostOverlapRule,
    /// Every pair is proposed and the maps below are empty.
    scan_all: bool,
    match_all: HostPositions,
    owners: HashMap<&'a str, HostPositions>,
    wildcards: HashMap<&'a str, HostPositions>,
    covered: HashMap<&'a str, HostPositions>,
    /// The distinct lengths of the keys of `wildcards`.
    wildcard_lengths: Vec<usize>,
    /// The proxy each position was last proposed for, to propose it once.
    proposed_for: Vec<Option<usize>>,
}

/// The proxies of a [`RouteHostIndex`] bucket that share one key.
#[derive(Default)]
struct HostPositions {
    /// Ascending, without duplicates.
    positions: Vec<usize>,
    /// The proxy this list was last walked for, to walk it once.
    walked_for: Option<usize>,
}

impl HostPositions {
    /// Record `position`, which is not below any recorded one.
    fn record(&mut self, position: usize) {
        if self.positions.last() != Some(&position) {
            self.positions.push(position);
        }
    }
}

impl<'a> RouteHostIndex<'a> {
    /// Index a bucket only when it has at least this many proxies for each
    /// distinct wildcard length. A host costs up to one hash per length while
    /// the index is built and one when it is queried; a scan compares it with
    /// every other proxy.
    const MIN_PROXIES_PER_WILDCARD_LENGTH: usize = 8;

    fn new(group: &[&'a Proxy], rule: HostOverlapRule) -> Self {
        let mut index = Self {
            hosts: group.iter().map(|proxy| proxy.hosts.as_slice()).collect(),
            rule,
            scan_all: false,
            match_all: HostPositions::default(),
            owners: HashMap::new(),
            wildcards: HashMap::new(),
            covered: HashMap::new(),
            wildcard_lengths: Vec::new(),
            proposed_for: vec![None; group.len()],
        };
        for (position, hosts) in index.hosts.iter().copied().enumerate() {
            if hosts.is_empty() || hosts.iter().any(|host| host.len() > MAX_HOST_LENGTH) {
                index.match_all.record(position);
                continue;
            }
            for host in hosts {
                index.owners.entry(host).or_default().record(position);
                if let Some(suffix) = host.strip_prefix("*.") {
                    index.wildcards.entry(suffix).or_default().record(position);
                }
            }
        }
        index.wildcard_lengths = index.wildcards.keys().map(|suffix| suffix.len()).collect();
        index.wildcard_lengths.sort_unstable();
        index.wildcard_lengths.dedup();
        if index.wildcard_lengths.len() * Self::MIN_PROXIES_PER_WILDCARD_LENGTH > group.len() {
            index.scan_all = true;
            index.owners.clear();
            index.wildcards.clear();
            index.wildcard_lengths.clear();
        }
        let mut steps = 0;
        if !index.wildcard_lengths.is_empty() {
            for (position, hosts) in index.hosts.iter().copied().enumerate() {
                if index.match_all.positions.binary_search(&position).is_ok() {
                    continue;
                }
                for host in hosts {
                    if !rule.wildcards_apply_to(host) {
                        continue;
                    }
                    for &length in &index.wildcard_lengths {
                        let Some(suffix) = wildcard_suffix_of_length(host, length) else {
                            continue;
                        };
                        steps += 1;
                        if index.wildcards.contains_key(suffix) {
                            index.covered.entry(suffix).or_default().record(position);
                        }
                    }
                }
            }
        }
        note_route_conflict_index_steps(steps);
        index
    }

    /// Replace `later` with the ascending positions after `position` whose
    /// hosts can overlap those of `position`, each at most once.
    fn later_candidates(&mut self, position: usize, later: &mut Vec<usize>) {
        later.clear();
        if self.scan_all || self.match_all.positions.binary_search(&position).is_ok() {
            later.extend(position + 1..self.hosts.len());
        } else {
            let mut steps = 0;
            let proposed_for = &mut self.proposed_for;
            let mut propose = |list: Option<&mut HostPositions>| {
                let Some(list) = list else {
                    return;
                };
                if list.walked_for == Some(position) {
                    return;
                }
                list.walked_for = Some(position);
                let first_later = list.positions.partition_point(|&other| other <= position);
                for &other in &list.positions[first_later..] {
                    steps += 1;
                    if proposed_for[other] != Some(position) {
                        proposed_for[other] = Some(position);
                        later.push(other);
                    }
                }
            };
            let mut suffixes = 0;
            propose(Some(&mut self.match_all));
            for host in self.hosts[position] {
                propose(self.owners.get_mut(host.as_str()));
                if self.wildcard_lengths.is_empty() || !self.rule.wildcards_apply_to(host) {
                    continue;
                }
                for &length in &self.wildcard_lengths {
                    if let Some(suffix) = wildcard_suffix_of_length(host, length) {
                        suffixes += 1;
                        propose(self.wildcards.get_mut(suffix));
                    }
                }
                if let Some(suffix) = host.strip_prefix("*.") {
                    propose(self.covered.get_mut(suffix));
                }
            }
            later.sort_unstable();
            note_route_conflict_index_steps(steps + suffixes);
        }
        ROUTE_CONFLICT_PAIR_CHECKS
            .with(|count| count.set(count.get().saturating_add(later.len() as u64)));
    }
}

impl HostOverlapRule {
    /// Whether a wildcard pattern can conflict with `host` under this rule.
    fn wildcards_apply_to(self, host: &str) -> bool {
        match self {
            Self::SamePath => host.starts_with("*."),
            Self::HostOnly => true,
        }
    }
}

/// The `suffix` of `length` bytes for which
/// [`wildcard_matches`]`("*.{suffix}", host)` holds, if there is one: it must
/// follow a `.` of `host` that has at least one byte before it.
fn wildcard_suffix_of_length(host: &str, length: usize) -> Option<&str> {
    let dot = host.len().checked_sub(length.checked_add(1)?)?;
    (dot > 0 && host.as_bytes()[dot] == b'.').then(|| &host[dot + 1..])
}

// ---- Field-level validation ----

/// Human-readable JSON value type name for error messages.
fn elem_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Check if a string contains ASCII control characters (excluding common whitespace).
/// Rejects null bytes, backspace, escape, etc. that could cause log injection.
fn contains_control_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r')
}

/// Admission-only check for a backend path prefix (`backend_path`, an upstream
/// target's `path`). The proxy appends the forwarded path to it as text, so a
/// `?`, `#` or whitespace would put the forwarded path into the backend query,
/// drop it, or break the request line (issue #7678). Operator entry points
/// refuse such a value; database/CP/DP loads keep loading stored rows.
pub(crate) fn backend_path_prefix_error(field_name: &str, value: &str) -> Option<String> {
    // Backticks, not quotes: the startup/`validate` diagnostic sanitizer
    // withholds every quoted span, which would hide the rule (issue #7720).
    (!is_backend_path_prefix(value)).then(|| {
        format!(
            "{field_name} must be a path prefix: it must not contain `?`, `#` or whitespace \
             (query strings and fragments are not supported)"
        )
    })
}

/// The one predicate behind [`backend_path_prefix_error`] (admission refuses)
/// and the stored-row load warnings ([`Proxy::warn_stored_backend_path_not_a_prefix`],
/// [`Upstream::warn_stored_target_paths_not_a_prefix`]), so the two never
/// classify a value differently (issue #7678).
fn is_backend_path_prefix(value: &str) -> bool {
    !(value.contains(['?', '#']) || value.chars().any(char::is_whitespace))
}

/// Validate a string field length and reject control characters.
/// Returns `Err(message)` if the value exceeds `max_len` UTF-8 bytes or
/// contains control characters. The bound is in bytes (storage widths are
/// byte-bounded), so the message says bytes: a 200-character non-ASCII value
/// can exceed a 255 limit (issue #7666).
fn validate_string_field(field_name: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.len() > max_len {
        return Err(format!(
            "{} must not exceed {} bytes (UTF-8) (got {} bytes)",
            field_name,
            max_len,
            value.len()
        ));
    }
    if contains_control_chars(value) {
        return Err(format!(
            "{} must not contain control characters",
            field_name
        ));
    }
    Ok(())
}

/// RFC 9110 token syntax used by HTTP field names and RFC 6265 cookie names.
/// Keeping this at config admission prevents a persisted `hash_on` value from
/// becoming an invalid request-header lookup or an attribute-confused
/// gateway-authored `Set-Cookie` line.
pub(crate) fn is_valid_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'a'..=b'z'
                    | b'|'
                    | b'~'
            )
        })
}

fn validate_hash_on_field(field_name: &str, value: &str, errors: &mut Vec<String>) {
    if let Err(error) = validate_string_field(field_name, value, MAX_HASH_ON_LENGTH) {
        errors.push(error);
    }

    let trimmed = value.trim();
    if value != trimmed {
        errors.push(format!(
            "{field_name} must not contain leading or trailing whitespace"
        ));
        return;
    }
    if trimmed.is_empty() || trimmed == "ip" {
        return;
    }

    let (kind, name) = if let Some(name) = trimmed.strip_prefix("header:") {
        ("header", name)
    } else if let Some(name) = trimmed.strip_prefix("cookie:") {
        ("cookie", name)
    } else {
        errors.push(format!(
            "{field_name} must be 'ip', 'header:<name>', or 'cookie:<name>'"
        ));
        return;
    };

    if name.is_empty() {
        errors.push(format!(
            "{field_name} `{kind}:` requires a non-empty {kind} name"
        ));
    } else if !is_valid_http_token(name) {
        errors.push(format!(
            "{field_name} `{kind}:` name must contain only ASCII HTTP token characters"
        ));
    }
}

fn valid_hash_on_cookie_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|byte| byte <= 0x1f || byte == 0x7f || byte == b';')
}

fn valid_hash_on_cookie_domain(domain: &str) -> bool {
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    !domain.is_empty()
        && !domain.ends_with('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
        })
}

pub(crate) fn validate_tls_material_source_field(
    field_name: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
) -> Result<(), String> {
    validate_tls_material_source_field_with_node_policy(field_name, value, kind, true)
}

/// [`validate_tls_material_source_field`] with a switch for the checks that
/// consult this node: a `pkcs11://` source's module resolution reads this
/// node's PKCS#11 module environment and file system. `node_policy = false`
/// skips that resolution (issue #7858); every syntax and length check runs.
fn validate_tls_material_source_field_with_node_policy(
    field_name: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
    node_policy: bool,
) -> Result<(), String> {
    let source = crate::tls::source::CertSource::parse(value, kind);
    if source.is_system_trust_roots() {
        return validate_system_trust_roots_source_field(field_name, value, kind);
    }
    if let crate::tls::source::CertSource::Uri(uri) = &source
        && uri.scheme == crate::tls::source::SourceScheme::Pkcs11
        && (node_policy || cfg!(not(feature = "pkcs11")))
    {
        #[cfg(feature = "pkcs11")]
        crate::tls::pkcs11::validate_module_source_uri(uri)
            .map_err(|error| format!("{field_name}: {error}"))?;
        #[cfg(not(feature = "pkcs11"))]
        validate_pkcs11_key_source(field_name, uri)?;
    }
    validate_tls_source_field_kind(field_name, value, kind)?;
    if let Some(path) = crate::tls::source::tenant_file_reference_path(value)
        .map_err(|error| format!("{field_name}: {error}"))?
    {
        // The runtime constraint encodes the original path and options; it
        // must not shrink the existing admission limit for Unicode/reserved bytes.
        validate_string_field(field_name, value, MAX_FILE_PATH_LENGTH * 3 + 256)?;
        return validate_string_field(field_name, &path.to_string_lossy(), MAX_FILE_PATH_LENGTH);
    }
    match source {
        crate::tls::source::CertSource::InlinePem(_) => {
            validate_string_field(field_name, value, MAX_TLS_INLINE_PEM_LENGTH)
        }
        _ => validate_string_field(field_name, value, MAX_FILE_PATH_LENGTH),
    }
}

/// Reject a TLS source whose explicit material selectors — a `?kind=` hint,
/// a fragment or data key, or a `managed://`/`acme://` collection — contradict
/// the material kind `field_name` expects (issue #5959). Pure: nothing is
/// loaded, so the rejection happens at admission even where material is only
/// resolved later (DP, mesh, listener startup).
pub(crate) fn validate_tls_source_field_kind(
    field_name: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
) -> Result<(), String> {
    let source = crate::tls::source::CertSource::parse(value, kind);
    crate::tls::source::validate_source_field_kind(&source, kind)
        .map_err(|error| format!("`{field_name}`: {error}"))
}

/// True when `value`'s explicit material selectors agree with `kind`.
///
/// Content validation (load + parse + expiry) skips a source the static
/// [`validate_tls_material_source_field`] pass already rejected for its
/// selectors, so one misconfiguration is reported once rather than twice.
fn tls_source_selectors_match(value: &str, kind: crate::tls::source::MaterialKind) -> bool {
    let source = crate::tls::source::CertSource::parse(value, kind);
    crate::tls::source::validate_source_field_kind(&source, kind).is_ok()
}

/// Admit `system://` only in its exact canonical spelling, and only where
/// selecting a *trust store* is meaningful.
///
/// The value is a security decision, not a path, so a near-miss must not be
/// accepted and silently reinterpreted: `system://corp-ca.pem` looks like it
/// pins a bundle but would select the built-in roots, and `system://` on a
/// client cert/key field selects nothing at all.
fn validate_system_trust_roots_source_field(
    field_name: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
) -> Result<(), String> {
    if kind != crate::tls::source::MaterialKind::CaBundle {
        return Err(format!(
            "`{field_name}` must not be `{}`: the system trust-roots source selects CA trust \
             anchors and is only valid on a CA bundle field",
            crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE
        ));
    }
    if value != crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE {
        return Err(format!(
            "`{field_name}` system trust-roots source must be exactly `{}` with no path or query \
             options (got {value:?})",
            crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE
        ));
    }
    Ok(())
}

/// Reject an explicit system-trust-roots selection paired with the verification
/// opt-out. `system://` means "verify against the platform roots"; combining it
/// with `verify_server_cert: false` is a contradiction that would otherwise
/// silently resolve in favour of not verifying at all.
pub(crate) fn validate_system_trust_roots_verify_pairing(
    ca_field: &str,
    verify_field: &str,
    ca_value: Option<&str>,
    verify_server_cert: bool,
) -> Option<String> {
    let selects_system = ca_value.is_some_and(crate::tls::source::is_system_trust_roots_source);
    if selects_system && !verify_server_cert {
        return Some(format!(
            "`{verify_field}` cannot be false when `{ca_field}` is `{}` — the system trust-roots \
             source requires server certificate verification",
            crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE
        ));
    }
    None
}

/// Reject pairing a client-CA bundle with the admin listener no-verify opt-out.
/// Configuring a client CA means the admin HTTPS listener requires client
/// certificates; disabling verification contradicts that and would otherwise
/// silently accept anonymous TLS connections while logs claim mTLS is available.
pub(crate) fn validate_admin_tls_no_verify_client_ca_pairing(
    client_ca_field: &str,
    no_verify_field: &str,
    client_ca_bundle_path: Option<&str>,
    no_verify: bool,
) -> Option<String> {
    if client_ca_bundle_path.is_some() && no_verify {
        return Some(format!(
            "{no_verify_field} cannot be true when {client_ca_field} is set — a configured \
             client CA bundle requires client certificate verification on the admin listener"
        ));
    }
    None
}

/// Reject an explicit system-trust-roots selection paired with Istio's
/// `insecureSkipVerify` opt-out. This is the same trust invariant as
/// [`validate_system_trust_roots_verify_pairing`], expressed in the polarity
/// used by `DestinationRule.trafficPolicy.tls`.
pub(crate) fn validate_system_trust_roots_skip_verify_pairing(
    ca_field: &str,
    skip_verify_field: &str,
    ca_value: Option<&str>,
    insecure_skip_verify: bool,
) -> Option<String> {
    let selects_system = ca_value.is_some_and(crate::tls::source::is_system_trust_roots_source);
    if selects_system && insecure_skip_verify {
        return Some(format!(
            "`{skip_verify_field}` cannot be true when `{ca_field}` is `{}` — the system \
             trust-roots source requires server certificate verification",
            crate::tls::source::SYSTEM_TRUST_ROOTS_SOURCE
        ));
    }
    None
}

/// Validate that a PEM certificate source is readable and every declared
/// certificate record parses successfully.
pub fn validate_pem_cert_file(field_name: &str, path: &str) -> Result<(), String> {
    let source =
        crate::tls::source::CertSource::parse(path, crate::tls::source::MaterialKind::Cert);
    let material = match crate::tls::source::load_material_blocking(
        &source,
        crate::tls::source::MaterialKind::Cert,
    ) {
        Ok(material) => material,
        Err(crate::tls::source::MaterialError::UnsupportedScheme { .. }) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "`{}`: failed to load certificate source {:?}: {}",
                field_name,
                source.redacted_source_id(),
                e
            ));
        }
    };
    crate::tls::parse_pem_certificate_bundle(
        material.bytes.expose_secret(),
        field_name,
        &material.display_source_id,
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Validate that a PEM CA source is readable and every declared certificate is
/// admissible as a trust anchor. Syntax-only success is insufficient for a
/// selected exclusive custom store.
pub fn validate_pem_ca_file(field_name: &str, path: &str) -> Result<(), String> {
    let source =
        crate::tls::source::CertSource::parse(path, crate::tls::source::MaterialKind::CaBundle);
    let material = match crate::tls::source::load_material_blocking(
        &source,
        crate::tls::source::MaterialKind::CaBundle,
    ) {
        Ok(material) => material,
        Err(crate::tls::source::MaterialError::UnsupportedScheme { .. }) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "`{}`: failed to load CA source {:?}: {}",
                field_name,
                source.redacted_source_id(),
                e
            ));
        }
    };
    crate::tls::root_cert_store_from_pem_bundle(
        material.bytes.expose_secret(),
        field_name,
        &material.display_source_id,
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Validate that a private key source is usable for backend mTLS.
///
/// Materializable sources must contain a PEM private key. PKCS#11 sources are
/// validated through the token when the `pkcs11` feature is enabled.
pub fn validate_pem_key_file(field_name: &str, path: &str) -> Result<(), String> {
    let source = crate::tls::source::CertSource::parse(path, crate::tls::source::MaterialKind::Key);
    if let crate::tls::source::CertSource::Uri(uri) = &source
        && uri.scheme == crate::tls::source::SourceScheme::Pkcs11
    {
        return validate_pkcs11_key_source(field_name, uri);
    }
    let material = match crate::tls::source::load_material_blocking(
        &source,
        crate::tls::source::MaterialKind::Key,
    ) {
        Ok(material) => material,
        Err(crate::tls::source::MaterialError::UnsupportedScheme { .. }) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "`{}`: failed to load key source {:?}: {}",
                field_name,
                source.redacted_source_id(),
                e
            ));
        }
    };
    crate::tls::parse_pem_private_key(
        material.bytes.expose_secret(),
        field_name,
        &material.display_source_id,
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Parse an inline PEM TLS source (no I/O, no clock, no node policy) for
/// node-independent validation (issue #7858). Any other source is node-local
/// and passes here: whether a file, provider or managed entry resolves depends
/// on the node.
///
/// The PEM is parsed in place rather than through the material loader and the
/// shared certificate-bundle parser, which apply this node's
/// `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES` and FIPS key policy; the
/// node-independent bound is the `MAX_TLS_INLINE_PEM_LENGTH` field length,
/// which `validate_tls_material_source_field` already enforces. Every
/// certificate record must decode as X.509 and a CA bundle must be admissible
/// as trust roots. Validity dates are not checked: they change with time alone.
fn validate_inline_tls_material(
    field_name: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
) -> Result<(), String> {
    if !matches!(
        crate::tls::source::CertSource::parse(value, kind),
        crate::tls::source::CertSource::InlinePem(_)
    ) || !tls_source_selectors_match(value, kind)
    {
        return Ok(());
    }
    const INLINE_SOURCE_ID: &str = "inline-pem:<redacted>";
    match kind {
        crate::tls::source::MaterialKind::Cert => {
            inline_certificate_records(field_name, value).map(|_| ())
        }
        crate::tls::source::MaterialKind::Key => {
            crate::tls::parse_pem_private_key(value.as_bytes(), field_name, INLINE_SOURCE_ID)
                .map(|_| ())
                .map_err(|error| error.to_string())
        }
        crate::tls::source::MaterialKind::CaBundle => {
            let records = inline_certificate_records(field_name, value)?;
            crate::tls::root_cert_store_from_certificates(records, field_name, INLINE_SOURCE_ID)
                .map(|_| ())
                .map_err(|error| error.to_string())
        }
        _ => Ok(()),
    }
}

/// Decode every PEM certificate record of an inline source and check that it
/// is X.509, without consulting validity dates or this node's FIPS policy.
fn inline_certificate_records(
    field_name: &str,
    value: &str,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    let mut records = Vec::new();
    for (index, record) in
        rustls::pki_types::CertificateDer::pem_slice_iter(value.as_bytes()).enumerate()
    {
        let der = record.map_err(|_| {
            format!(
                "`{field_name}`: inline certificate record #{} is malformed",
                index + 1
            )
        })?;
        if x509_parser::parse_x509_certificate(der.as_ref()).is_err() {
            return Err(format!(
                "`{field_name}`: inline certificate record #{} is not a valid X.509 certificate",
                index + 1
            ));
        }
        records.push(der);
    }
    if records.is_empty() {
        return Err(format!(
            "`{field_name}`: no PEM certificates (no CERTIFICATE records) found in the inline \
             source"
        ));
    }
    Ok(records)
}

/// Inline backend TLS material checks shared by the proxy and upstream
/// node-independent field validators.
fn validate_inline_backend_tls_material(
    client_cert: Option<&str>,
    client_key: Option<&str>,
    server_ca: Option<&str>,
    errors: &mut Vec<String>,
) {
    for (field_name, value, kind) in [
        (
            "backend_tls_client_cert_path",
            client_cert,
            crate::tls::source::MaterialKind::Cert,
        ),
        (
            "backend_tls_client_key_path",
            client_key,
            crate::tls::source::MaterialKind::Key,
        ),
        (
            "backend_tls_server_ca_cert_path",
            server_ca,
            crate::tls::source::MaterialKind::CaBundle,
        ),
    ] {
        if let Some(value) = value
            && let Err(error) = validate_inline_tls_material(field_name, value, kind)
        {
            errors.push(error);
        }
    }
}

/// Which whole-config field checks run and which load warnings they emit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FieldCheckScope {
    /// Database, CP and DP loads and the pre-swap guard: every check,
    /// including node-local TLS material and egress policy, plus the #5454
    /// `allowed_ws_origins` grandfathering warning.
    Load,
    /// Operator admission (Admin API restore): every check, without the
    /// grandfathering warning, because admission refuses those values.
    Admission,
    /// Only checks whose result is the same on every node (issue #7858).
    NodeIndependent,
}

fn tls_validation_cache_key(kind: crate::tls::source::MaterialKind, path: &str) -> String {
    format!("{}:{path}", kind.as_str())
}

#[cfg(feature = "pkcs11")]
fn validate_pkcs11_key_source(
    field_name: &str,
    uri: &crate::tls::source::CertSourceUri,
) -> Result<(), String> {
    crate::tls::pkcs11::validate_key_source_uri(uri).map_err(|error| {
        format!(
            "`{}`: failed to validate PKCS#11 key source {:?}: {}",
            field_name,
            uri.source_id(),
            error
        )
    })
}

#[cfg(not(feature = "pkcs11"))]
fn validate_pkcs11_key_source(
    field_name: &str,
    uri: &crate::tls::source::CertSourceUri,
) -> Result<(), String> {
    Err(format!(
        "`{}`: PKCS#11 key source {:?} requires building ferrum-edge with the `pkcs11` Cargo \
         feature",
        field_name,
        uri.source_id()
    ))
}

/// Failure class for a country MMDB dependency.
///
/// A node-local file that is absent or unreadable remains eligible for the
/// configured request-time lookup-failure policy. A file that was read but is
/// corrupt, the wrong MaxMind product, or incompatible with country lookups is
/// rejected instead of being published as an apparently working policy.
#[derive(Clone, Debug)]
pub enum CountryMmdbLoadError {
    Unavailable(String),
    Invalid(String),
}

type CountryMmdbReader = maxminddb::Reader<Vec<u8>>;
type CountryMmdbDigest = [u8; 32];

#[derive(Debug, Eq, PartialEq)]
struct CountryMmdbFileVersion {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    changed_seconds: i64,
    #[cfg(unix)]
    changed_nanoseconds: i64,
}

impl CountryMmdbFileVersion {
    fn from_metadata(path: &str, metadata: &std::fs::Metadata) -> Self {
        Self {
            path: PathBuf::from(path),
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            device: std::os::unix::fs::MetadataExt::dev(metadata),
            #[cfg(unix)]
            inode: std::os::unix::fs::MetadataExt::ino(metadata),
            #[cfg(unix)]
            changed_seconds: std::os::unix::fs::MetadataExt::ctime(metadata),
            #[cfg(unix)]
            changed_nanoseconds: std::os::unix::fs::MetadataExt::ctime_nsec(metadata),
        }
    }
}

/// Immutable, fully validated country MMDB snapshot shared by live plugins.
pub struct CountryMmdbSnapshot {
    reader: CountryMmdbReader,
    size_bytes: u64,
}

impl CountryMmdbSnapshot {
    pub(crate) fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl std::ops::Deref for CountryMmdbSnapshot {
    type Target = maxminddb::Reader<Vec<u8>>;

    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}

struct CountryMmdbGenerationHandoff {
    expected_paths: HashSet<PathBuf>,
    snapshots: HashMap<PathBuf, Arc<CountryMmdbSnapshot>>,
    failures: HashMap<PathBuf, CountryMmdbLoadError>,
    aggregate_budget: CountryMmdbAggregateBudget,
}

#[derive(Default)]
struct CountryMmdbAggregateBudget {
    // The content cache retains one snapshot per digest, so aggregate
    // accounting uses that same stable identity. Equivalent path spellings
    // (relative/absolute, symlink aliases, or redundant components) cannot
    // double-charge bytes that ultimately resolve to one immutable snapshot.
    admitted_snapshots: HashMap<CountryMmdbDigest, u64>,
    admitted_bytes: u64,
}

impl CountryMmdbAggregateBudget {
    fn admit(
        &mut self,
        path: &str,
        digest: CountryMmdbDigest,
        size: u64,
    ) -> Result<(), CountryMmdbLoadError> {
        if let Some(admitted_size) = self.admitted_snapshots.get(&digest) {
            if *admitted_size == size {
                return Ok(());
            }
            return Err(CountryMmdbLoadError::Invalid(format!(
                "MaxMind database content for {path:?} changed size from {admitted_size} to \
                 {size} bytes during aggregate admission"
            )));
        }

        let next_bytes = self.admitted_bytes.checked_add(size).ok_or_else(|| {
            CountryMmdbLoadError::Invalid(format!(
                "MaxMind database aggregate snapshot size overflow while admitting {path:?}"
            ))
        })?;
        if next_bytes > MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES {
            return Err(CountryMmdbLoadError::Invalid(format!(
                "MaxMind database aggregate snapshot budget exceeded: loading {path:?} ({size} \
                 bytes) would bring this generation/load session to {next_bytes} bytes; maximum \
                 aggregate size is {MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES} bytes"
            )));
        }

        self.admitted_snapshots.insert(digest, size);
        self.admitted_bytes = next_bytes;
        Ok(())
    }
}

fn validate_country_mmdb_snapshot_peak(
    path: &str,
    live_bytes: u64,
    inflight_bytes: u64,
    candidate_bytes: u64,
) -> Result<u64, CountryMmdbLoadError> {
    let retained_bytes = live_bytes.checked_add(inflight_bytes).ok_or_else(|| {
        CountryMmdbLoadError::Invalid(
            "MaxMind database retained snapshot size overflow".to_string(),
        )
    })?;
    let peak_bytes = retained_bytes.checked_add(candidate_bytes).ok_or_else(|| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database peak snapshot size overflow while admitting {path:?}"
        ))
    })?;
    if peak_bytes > MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database peak snapshot budget exceeded: loading {path:?} ({candidate_bytes} \
             bytes) while retaining {live_bytes} live and {inflight_bytes} in-flight bytes would \
             require {peak_bytes} bytes; maximum aggregate size is \
             {MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES} bytes. If this changes a live database, it \
             cannot be hot-replaced under the bounded overlap budget and requires a gateway \
             restart after the replacement is installed; otherwise the resulting configuration \
             itself exceeds the aggregate budget"
        )));
    }
    Ok(peak_bytes)
}

#[derive(Default)]
struct CountryMmdbCache {
    by_digest: HashMap<CountryMmdbDigest, Weak<CountryMmdbSnapshot>>,
    /// Candidate buffers that passed peak admission but have not yet become
    /// content-addressed snapshots. Tracking them globally prevents concurrent
    /// reloads from each admitting against the same live-only baseline.
    inflight_snapshot_bytes: u64,
    /// Generation-owned strong references bridge dependency validation to the
    /// immediately following plugin-cache build. A failed validation pipeline
    /// aborts its generation; an accepted generation supersedes the previous
    /// unclaimed generation atomically, and construction claims every snapshot
    /// into a build-scoped session.
    validation_handoffs: HashMap<u64, CountryMmdbGenerationHandoff>,
    active_validation_generations: HashSet<u64>,
    accepted_validation_generation: Option<u64>,
    next_validation_generation: u64,
}

impl CountryMmdbCache {
    fn retain_live(&mut self) {
        self.by_digest.retain(|_, reader| reader.strong_count() > 0);
    }

    fn get_by_digest(&self, digest: &CountryMmdbDigest) -> Option<Arc<CountryMmdbSnapshot>> {
        self.by_digest.get(digest).and_then(Weak::upgrade)
    }

    fn live_snapshot_bytes(&self) -> Result<u64, CountryMmdbLoadError> {
        self.by_digest
            .values()
            .filter_map(Weak::upgrade)
            .try_fold(0_u64, |total, snapshot| {
                total.checked_add(snapshot.size_bytes()).ok_or_else(|| {
                    CountryMmdbLoadError::Invalid(
                        "MaxMind database live snapshot size overflow".to_string(),
                    )
                })
            })
    }

    fn reserve_snapshot_allocation(
        &mut self,
        path: &str,
        candidate_bytes: u64,
    ) -> Result<(), CountryMmdbLoadError> {
        let live_bytes = self.live_snapshot_bytes()?;
        validate_country_mmdb_snapshot_peak(
            path,
            live_bytes,
            self.inflight_snapshot_bytes,
            candidate_bytes,
        )?;
        self.inflight_snapshot_bytes = self
            .inflight_snapshot_bytes
            .checked_add(candidate_bytes)
            .ok_or_else(|| {
                CountryMmdbLoadError::Invalid(
                    "MaxMind database in-flight snapshot size overflow".to_string(),
                )
            })?;
        Ok(())
    }

    fn release_snapshot_allocation(&mut self, candidate_bytes: u64) {
        if let Some(remaining) = self.inflight_snapshot_bytes.checked_sub(candidate_bytes) {
            self.inflight_snapshot_bytes = remaining;
        } else {
            tracing::error!(
                candidate_bytes,
                inflight_bytes = self.inflight_snapshot_bytes,
                "MaxMind database snapshot allocation accounting underflow"
            );
            self.inflight_snapshot_bytes = 0;
        }
    }

    fn prepare_snapshot_return(
        &mut self,
        path: &str,
        snapshot: Arc<CountryMmdbSnapshot>,
        validation_generation: Option<u64>,
    ) -> Arc<CountryMmdbSnapshot> {
        if let Some(generation) = validation_generation
            && let Some(handoff) = self.validation_handoffs.get_mut(&generation)
        {
            handoff
                .snapshots
                .insert(PathBuf::from(path), Arc::clone(&snapshot));
        }

        snapshot
    }

    fn admit_validation_snapshot(
        &mut self,
        generation: u64,
        path: &str,
        digest: CountryMmdbDigest,
        size: u64,
    ) -> Result<(), CountryMmdbLoadError> {
        let handoff = self
            .validation_handoffs
            .get_mut(&generation)
            .ok_or_else(|| {
                CountryMmdbLoadError::Invalid(
                    "MaxMind database validation generation is no longer active".to_string(),
                )
            })?;
        handoff.aggregate_budget.admit(path, digest, size)
    }

    fn record_validation_failure(
        &mut self,
        generation: u64,
        path: &str,
        error: CountryMmdbLoadError,
    ) -> Result<(), CountryMmdbLoadError> {
        let handoff = self
            .validation_handoffs
            .get_mut(&generation)
            .ok_or_else(|| {
                CountryMmdbLoadError::Invalid(
                    "MaxMind database validation generation is no longer active".to_string(),
                )
            })?;
        handoff.failures.insert(PathBuf::from(path), error);
        Ok(())
    }

    fn abort_validation_generation(&mut self, generation: u64) {
        self.active_validation_generations.remove(&generation);
        self.validation_handoffs.remove(&generation);
        if self.accepted_validation_generation == Some(generation) {
            self.accepted_validation_generation = None;
        }
    }

    fn commit_validation_generation(&mut self, generation: u64) {
        self.active_validation_generations.remove(&generation);
        if let Some(previous) = self.accepted_validation_generation.replace(generation)
            && previous != generation
        {
            self.validation_handoffs.remove(&previous);
        }
        let active_generations = &self.active_validation_generations;
        self.validation_handoffs.retain(|candidate, _| {
            *candidate == generation || active_generations.contains(candidate)
        });
    }

    fn claim_validation_handoffs(
        &mut self,
        paths: &HashSet<PathBuf>,
    ) -> Option<CountryMmdbGenerationHandoff> {
        let generation = self.accepted_validation_generation.take()?;
        let matching_generation = self
            .validation_handoffs
            .get(&generation)
            .is_some_and(|handoff| &handoff.expected_paths == paths);
        if !matching_generation {
            self.accepted_validation_generation = Some(generation);
            return None;
        }
        self.validation_handoffs.remove(&generation)
    }
}

/// RAII reservation for one not-yet-published MMDB snapshot buffer. Error
/// paths release the global peak-memory charge automatically; successful
/// publication converts the reservation to a weak-cache entry while holding
/// the same cache lock.
struct CountryMmdbAllocationReservation {
    size_bytes: u64,
    active: bool,
}

impl CountryMmdbAllocationReservation {
    fn reserve(path: &str, size_bytes: u64) -> Result<Self, CountryMmdbLoadError> {
        let mut cache = country_mmdb_snapshot_cache().lock().map_err(|_| {
            CountryMmdbLoadError::Invalid(
                "MaxMind database snapshot cache is unavailable".to_string(),
            )
        })?;
        cache.retain_live();
        cache.reserve_snapshot_allocation(path, size_bytes)?;
        Ok(Self {
            size_bytes,
            active: true,
        })
    }

    fn release_with_cache(&mut self, cache: &mut CountryMmdbCache) {
        if self.active {
            cache.release_snapshot_allocation(self.size_bytes);
            self.active = false;
        }
    }
}

impl Drop for CountryMmdbAllocationReservation {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match country_mmdb_snapshot_cache().lock() {
            Ok(mut cache) => self.release_with_cache(&mut cache),
            Err(poisoned) => {
                let mut cache = poisoned.into_inner();
                self.release_with_cache(&mut cache);
            }
        }
    }
}

fn country_mmdb_snapshot_cache() -> &'static Mutex<CountryMmdbCache> {
    static CACHE: OnceLock<Mutex<CountryMmdbCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(CountryMmdbCache::default()))
}

fn lock_country_mmdb_cache_recovering_poison(
    cache: &Mutex<CountryMmdbCache>,
) -> std::sync::MutexGuard<'_, CountryMmdbCache> {
    match cache.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// RAII owner for one plugin-file validation generation. The pipeline commits
/// only after every later validation step succeeds; any early return drops the
/// guard and releases every strong MMDB handoff owned by the rejected config.
pub(crate) struct CountryMmdbValidationGeneration {
    id: u64,
    committed: bool,
}

impl CountryMmdbValidationGeneration {
    pub(crate) fn begin(expected_paths: HashSet<PathBuf>) -> Result<Self, String> {
        let mut cache = country_mmdb_snapshot_cache()
            .lock()
            .map_err(|_| "MaxMind database snapshot cache is unavailable".to_string())?;
        cache.next_validation_generation = cache.next_validation_generation.wrapping_add(1);
        if cache.next_validation_generation == 0 {
            cache.next_validation_generation = 1;
        }
        let id = cache.next_validation_generation;
        cache.active_validation_generations.insert(id);
        cache.validation_handoffs.insert(
            id,
            CountryMmdbGenerationHandoff {
                expected_paths,
                snapshots: HashMap::new(),
                failures: HashMap::new(),
                aggregate_budget: CountryMmdbAggregateBudget::default(),
            },
        );
        Ok(Self {
            id,
            committed: false,
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn commit(mut self) -> Result<(), String> {
        let mut cache = country_mmdb_snapshot_cache()
            .lock()
            .map_err(|_| "MaxMind database snapshot cache is unavailable".to_string())?;
        cache.commit_validation_generation(self.id);
        self.committed = true;
        Ok(())
    }
}

impl Drop for CountryMmdbValidationGeneration {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut cache = lock_country_mmdb_cache_recovering_poison(country_mmdb_snapshot_cache());
        cache.abort_validation_generation(self.id);
    }
}

/// Discard a specific committed-but-unclaimed MMDB validation handoff when its
/// candidate config is rejected, unchanged, or fenced out before plugin-cache
/// staging can consume it. Scoped strictly to `generation` so a rejected
/// candidate can never delete a newer concurrent candidate's handoff.
pub(crate) fn discard_unclaimed_country_mmdb_validation_handoff(generation: Option<u64>) {
    let Some(generation) = generation else {
        return;
    };
    let mut cache = lock_country_mmdb_cache_recovering_poison(country_mmdb_snapshot_cache());
    if cache.accepted_validation_generation == Some(generation) {
        cache.accepted_validation_generation = None;
        cache.validation_handoffs.remove(&generation);
    }
}

/// One plugin-cache build's MMDB ownership. The accepted validation generation
/// seeds this per-path map, so every geo instance consumes the exact snapshot
/// that passed dependency validation without another read or record scan.
#[derive(Default)]
struct CountryMmdbLoadSessionState {
    snapshots: HashMap<PathBuf, Arc<CountryMmdbSnapshot>>,
    failures: HashMap<PathBuf, CountryMmdbLoadError>,
    aggregate_budget: CountryMmdbAggregateBudget,
}

pub(crate) struct CountryMmdbLoadSession {
    state: Mutex<CountryMmdbLoadSessionState>,
    refresh_country_mmdb_plugins: bool,
    allow_synchronous_load: bool,
    /// Last-known-good snapshots from the live plugin-cache generation, keyed
    /// by the `db_path` each was loaded from. Only a node-local refresh
    /// populates this: it is the one path where the configuration source (CP)
    /// deliberately skipped node-local validation, so a file that is merely
    /// *temporarily* unavailable on this node must not silently downgrade an
    /// already-enforcing geo instance to its `on_lookup_failure` fallback.
    retained_snapshots: HashMap<PathBuf, Arc<CountryMmdbSnapshot>>,
}

impl Default for CountryMmdbLoadSession {
    fn default() -> Self {
        Self {
            state: Mutex::new(CountryMmdbLoadSessionState::default()),
            refresh_country_mmdb_plugins: false,
            allow_synchronous_load: true,
            retained_snapshots: HashMap::new(),
        }
    }
}

impl CountryMmdbLoadSession {
    pub(crate) fn claim(paths: &HashSet<PathBuf>) -> Result<Self, String> {
        let handoff = {
            let mut cache = country_mmdb_snapshot_cache()
                .lock()
                .map_err(|_| "MaxMind database snapshot cache is unavailable".to_string())?;
            cache.retain_live();
            cache.claim_validation_handoffs(paths)
        };
        let refresh_country_mmdb_plugins = handoff.is_some();
        let state = handoff
            .map(|handoff| CountryMmdbLoadSessionState {
                snapshots: handoff.snapshots,
                failures: handoff.failures,
                aggregate_budget: handoff.aggregate_budget,
            })
            .unwrap_or_default();
        Ok(Self {
            state: Mutex::new(state),
            refresh_country_mmdb_plugins,
            allow_synchronous_load: true,
            retained_snapshots: HashMap::new(),
        })
    }

    /// Claim an off-thread validation handoff for an incremental cache stage.
    /// If cache construction reaches an unvalidated path, fail closed instead
    /// of synchronously opening and scanning an MMDB on the async caller.
    pub(crate) fn claim_preloaded(paths: &HashSet<PathBuf>) -> Result<Self, String> {
        let mut session = Self::claim(paths)?;
        session.allow_synchronous_load = false;
        Ok(session)
    }

    /// Build a load session for a node-local refresh when the configuration
    /// source intentionally skipped file validation (DP full snapshots). Any
    /// matching handoff is still consumed, but its absence must not suppress
    /// the refresh: each path is loaded directly under the same aggregate
    /// budget before the replacement cache generation can publish.
    ///
    /// `retained_snapshots` carries the live generation's already-validated
    /// snapshots keyed by `db_path`. A path that is temporarily unreadable on
    /// this node falls back to its retained snapshot instead of producing a
    /// reader-less instance, so an enforcing geo gate survives a transient file
    /// outage. A *readable but invalid* file still rejects the generation, and
    /// a path with no retained entry — a first load, or a `db_path` the
    /// configuration just repointed — keeps the documented
    /// `on_lookup_failure` fallback.
    pub(crate) fn for_node_local_refresh(
        paths: &HashSet<PathBuf>,
        retained_snapshots: HashMap<PathBuf, Arc<CountryMmdbSnapshot>>,
    ) -> Result<Self, String> {
        let mut session = Self::claim(paths)?;
        session.refresh_country_mmdb_plugins = true;
        session.retained_snapshots = retained_snapshots;
        Ok(session)
    }

    pub(crate) fn refresh_country_mmdb_plugins(&self) -> bool {
        self.refresh_country_mmdb_plugins
    }

    pub(crate) fn load(
        &self,
        path: &str,
    ) -> Result<Arc<CountryMmdbSnapshot>, CountryMmdbLoadError> {
        let path = path.trim();
        let path_key = PathBuf::from(path);
        let mut state = self.state.lock().map_err(|_| {
            CountryMmdbLoadError::Invalid(
                "MaxMind database build-session cache is unavailable".to_string(),
            )
        })?;
        if let Some(snapshot) = state.snapshots.get(&path_key) {
            return Ok(Arc::clone(snapshot));
        }
        if let Some(error) = state.failures.get(&path_key).cloned() {
            return match self.retain_last_known_good(&mut state, &path_key, path, &error) {
                Some(snapshot) => Ok(snapshot),
                None => Err(error),
            };
        }
        if !self.allow_synchronous_load {
            return Err(CountryMmdbLoadError::Invalid(format!(
                "MaxMind database file {path:?} was not preloaded before incremental plugin-cache \
                 staging"
            )));
        }

        let loaded = match load_validated_country_mmdb_inner(
            path,
            None,
            Some(&mut state.aggregate_budget),
        ) {
            Ok(loaded) => loaded,
            Err(error) => {
                return match self.retain_last_known_good(&mut state, &path_key, path, &error) {
                    Some(snapshot) => Ok(snapshot),
                    None => Err(error),
                };
            }
        };
        Ok(Arc::clone(
            state.snapshots.entry(path_key).or_insert(loaded),
        ))
    }

    /// Substitute the live generation's snapshot for a path that is
    /// *temporarily unavailable* on this node, memoizing it so every geo
    /// instance sharing the path resolves identically within one build and the
    /// operator warning is emitted at most once per path per refresh.
    ///
    /// Returns `None` — leaving the caller to propagate the original error —
    /// for a `CountryMmdbLoadError::Invalid`, which is a readable but corrupt,
    /// wrong-type, or budget-exceeding database and must still reject the
    /// generation, and for any path with no retained snapshot.
    fn retain_last_known_good(
        &self,
        state: &mut CountryMmdbLoadSessionState,
        path_key: &Path,
        path: &str,
        error: &CountryMmdbLoadError,
    ) -> Option<Arc<CountryMmdbSnapshot>> {
        if !matches!(error, CountryMmdbLoadError::Unavailable(_)) {
            return None;
        }
        let retained = self.retained_snapshots.get(path_key)?;
        tracing::warn!(
            db_path = %sanitize_startup_cause(format!("{:?}", path.to_string()), &[]),
            error = %sanitize_startup_cause(error, &[]),
            plugin = "geo_restriction",
            retained_snapshot_bytes = retained.size_bytes(),
            "MaxMind database temporarily unavailable during node-local refresh; retaining the last known good snapshot so geo enforcement is not downgraded to the on_lookup_failure fallback"
        );
        let snapshot = Arc::clone(retained);
        state
            .snapshots
            .insert(path_key.to_path_buf(), Arc::clone(&snapshot));
        Some(snapshot)
    }
}

impl std::fmt::Display for CountryMmdbLoadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(message) | Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

fn is_supported_country_mmdb_type(database_type: &str) -> bool {
    matches!(
        database_type,
        "GeoIP2-Country"
            | "GeoLite2-Country"
            | "GeoIP2-City"
            | "GeoLite2-City"
            | "GeoIP2-Enterprise"
    )
}

fn is_mmdb_country_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn is_supported_mmdb_country_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    let normalized = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
    SUPPORTED_GEO_COUNTRY_CODES
        .as_chunks::<2>()
        .0
        .contains(&normalized)
}

#[cfg(unix)]
fn open_country_mmdb_path(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .read(true)
        // A regular-file path can be replaced with a FIFO/device after the
        // pre-open metadata check. Non-blocking open makes that race safe; the
        // opened-handle file-type/identity checks below still reject it.
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(not(unix))]
fn open_country_mmdb_path(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn verify_country_mmdb_path_still_matches(
    path: &str,
    opened_version: &CountryMmdbFileVersion,
) -> Result<(), CountryMmdbLoadError> {
    let path_metadata = std::fs::metadata(path).map_err(|error| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path {path:?} could not be re-statted after loading: {error}"
        ))
    })?;
    let path_version = CountryMmdbFileVersion::from_metadata(path, &path_metadata);
    if !path_metadata.is_file() || &path_version != opened_version {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} changed while it was being loaded"
        )));
    }
    Ok(())
}

/// Platforms without a stable std file-identity API re-open the configured
/// path and stream its digest without retaining a second snapshot buffer. A
/// metadata-equivalent atomic replacement therefore cannot preserve stale
/// bytes in the candidate generation.
#[cfg(not(unix))]
fn verify_country_mmdb_path_digest(
    path: &str,
    opened_version: &CountryMmdbFileVersion,
    expected_digest: &CountryMmdbDigest,
) -> Result<(), CountryMmdbLoadError> {
    use crate::fips::approved::Sha256;
    use std::io::Read as _;

    let mut path_file = std::fs::File::open(path).map_err(|error| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path {path:?} could not be re-opened after loading: {error}"
        ))
    })?;
    let metadata_before = path_file.metadata().map_err(|error| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path {path:?} metadata not readable during portable identity \
             verification: {error}"
        ))
    })?;
    let path_version_before = CountryMmdbFileVersion::from_metadata(path, &metadata_before);
    if !metadata_before.is_file() || &path_version_before != opened_version {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} changed before portable identity verification"
        )));
    }

    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total_bytes = 0_u64;
    {
        let mut bounded_reader = (&mut path_file).take(opened_version.len + 1);
        loop {
            let read = bounded_reader.read(&mut buffer).map_err(|error| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database path {path:?} not readable during portable identity \
                     verification: {error}"
                ))
            })?;
            if read == 0 {
                break;
            }
            total_bytes = total_bytes.checked_add(read as u64).ok_or_else(|| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database path {path:?} size overflow during portable identity \
                     verification"
                ))
            })?;
            if total_bytes > opened_version.len {
                return Err(CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database path target {path:?} grew during portable identity \
                     verification"
                )));
            }
            hasher.update(&buffer[..read]);
        }
    }
    if total_bytes != opened_version.len {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} changed size during portable identity \
             verification"
        )));
    }

    let metadata_after = path_file.metadata().map_err(|error| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path {path:?} metadata not readable after portable identity \
             verification: {error}"
        ))
    })?;
    let path_version_after = CountryMmdbFileVersion::from_metadata(path, &metadata_after);
    if &path_version_after != opened_version {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} changed during portable identity verification"
        )));
    }
    verify_country_mmdb_path_still_matches(path, opened_version)?;

    let observed_digest: CountryMmdbDigest = hasher.finalize();
    if &observed_digest != expected_digest {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} was replaced while it was being loaded"
        )));
    }
    Ok(())
}

/// Load and comprehensively validate a MaxMind country-capable database into
/// an owned immutable buffer.
///
/// Owning the bytes keeps live readers independent from external in-place file
/// rewrites and truncation. Verification traverses the complete search tree and
/// data section, while the record scan proves that the advertised product is
/// structurally compatible with the fields used by `geo_restriction`. Every
/// load digests the bounded contents because portable filesystem metadata does
/// not prove content identity. A weak content-addressed cache then skips repeat
/// verification and record enumeration for identical bytes.
pub fn load_validated_country_mmdb(
    path: &str,
) -> Result<Arc<CountryMmdbSnapshot>, CountryMmdbLoadError> {
    load_validated_country_mmdb_inner(path, None, None)
}

fn load_validated_country_mmdb_inner(
    path: &str,
    validation_generation: Option<u64>,
    aggregate_budget: Option<&mut CountryMmdbAggregateBudget>,
) -> Result<Arc<CountryMmdbSnapshot>, CountryMmdbLoadError> {
    use crate::fips::approved::Sha256;
    use std::io::{Read as _, Seek as _, SeekFrom};

    // Reject FIFOs, devices, sockets, and directories before opening. On Unix
    // the open itself is also non-blocking so a regular path replaced after
    // this check cannot wedge startup/reload before the opened-handle fstat.
    let path_metadata_before_open = std::fs::metadata(path).map_err(|e| {
        CountryMmdbLoadError::Unavailable(format!(
            "MaxMind database file {path:?} not accessible before open: {e}"
        ))
    })?;
    if !path_metadata_before_open.is_file() {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "{path:?} exists but is not a regular file"
        )));
    }
    let path_version_before_open =
        CountryMmdbFileVersion::from_metadata(path, &path_metadata_before_open);

    let mut file = open_country_mmdb_path(path).map_err(|e| {
        CountryMmdbLoadError::Unavailable(format!(
            "MaxMind database file {path:?} not accessible: {e}"
        ))
    })?;
    let metadata = file.metadata().map_err(|e| {
        CountryMmdbLoadError::Unavailable(format!(
            "MaxMind database file {path:?} metadata not readable: {e}"
        ))
    })?;
    if !metadata.is_file() {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "{path:?} exists but is not a regular file"
        )));
    }
    let file_version = CountryMmdbFileVersion::from_metadata(path, &metadata);
    if file_version != path_version_before_open {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database path target {path:?} changed before it was opened"
        )));
    }

    if metadata.len() > MAX_COUNTRY_MMDB_SIZE_BYTES {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} is {} bytes; maximum supported size is {} bytes",
            metadata.len(),
            MAX_COUNTRY_MMDB_SIZE_BYTES
        )));
    }
    // Stream the content identity before allocating a candidate snapshot. An
    // unchanged reload can then reuse its live content-addressed snapshot with
    // only a fixed-size digest buffer, while changed content must pass the
    // global live + in-flight + candidate peak-memory admission below.
    let mut hasher = Sha256::new();
    let mut digest_buffer = [0_u8; 16 * 1024];
    let mut digested_bytes = 0_u64;
    {
        let mut bounded_reader = (&mut file).take(metadata.len() + 1);
        loop {
            let read = bounded_reader.read(&mut digest_buffer).map_err(|e| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} could not be hashed consistently: {e}"
                ))
            })?;
            if read == 0 {
                break;
            }
            digested_bytes = digested_bytes.checked_add(read as u64).ok_or_else(|| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} size overflow while hashing"
                ))
            })?;
            if digested_bytes > metadata.len() {
                return Err(CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} grew while it was being hashed"
                )));
            }
            hasher.update(&digest_buffer[..read]);
        }
    }
    if digested_bytes != metadata.len() {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} changed size while it was being hashed"
        )));
    }
    let metadata_after_digest = file.metadata().map_err(|e| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} metadata not readable after hashing: {e}"
        ))
    })?;
    if CountryMmdbFileVersion::from_metadata(path, &metadata_after_digest) != file_version {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} changed while it was being hashed"
        )));
    }
    verify_country_mmdb_path_still_matches(path, &file_version)?;

    let digest: CountryMmdbDigest = hasher.finalize();
    #[cfg(not(unix))]
    verify_country_mmdb_path_digest(path, &file_version, &digest)?;
    // Charge the same content identity used by the snapshot cache. This runs
    // after a bounded, fixed-buffer digest and before any candidate Vec
    // allocation, so equivalent path spellings deduplicate without weakening
    // the aggregate memory gate or introducing path-canonicalization TOCTOU.
    if let Some(aggregate_budget) = aggregate_budget {
        aggregate_budget.admit(path, digest, metadata.len())?;
    } else if let Some(generation) = validation_generation {
        let mut cache = country_mmdb_snapshot_cache().lock().map_err(|_| {
            CountryMmdbLoadError::Invalid(
                "MaxMind database snapshot cache is unavailable".to_string(),
            )
        })?;
        cache.admit_validation_snapshot(generation, path, digest, metadata.len())?;
    }
    {
        let mut cache = country_mmdb_snapshot_cache().lock().map_err(|_| {
            CountryMmdbLoadError::Invalid(
                "MaxMind database snapshot cache is unavailable".to_string(),
            )
        })?;
        cache.retain_live();
        if let Some(reader) = cache.get_by_digest(&digest) {
            return Ok(cache.prepare_snapshot_return(path, reader, validation_generation));
        }
    }

    let mut allocation_reservation =
        CountryMmdbAllocationReservation::reserve(path, metadata.len())?;
    let initial_capacity = usize::try_from(metadata.len()).map_err(|_| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} is too large for this platform"
        ))
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|e| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} could not be rewound after hashing: {e}"
        ))
    })?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(initial_capacity).map_err(|e| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} cannot reserve its bounded snapshot buffer: {e}"
        ))
    })?;
    {
        let mut bounded_reader = (&mut file).take(metadata.len() + 1);
        bounded_reader.read_to_end(&mut bytes).map_err(|e| {
            CountryMmdbLoadError::Invalid(format!(
                "MaxMind database file {path:?} could not be read consistently: {e}"
            ))
        })?;
    }
    if bytes.len() as u64 != metadata.len() {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} changed size while it was being loaded"
        )));
    }
    let metadata_after_read = file.metadata().map_err(|e| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} metadata not readable after load: {e}"
        ))
    })?;
    if CountryMmdbFileVersion::from_metadata(path, &metadata_after_read) != file_version {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} changed while it was being loaded"
        )));
    }
    verify_country_mmdb_path_still_matches(path, &file_version)?;

    let loaded_digest: CountryMmdbDigest = Sha256::digest(&bytes);
    if loaded_digest != digest {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} changed between identity and snapshot reads"
        )));
    }
    #[cfg(not(unix))]
    verify_country_mmdb_path_digest(path, &file_version, &digest)?;

    let reader = maxminddb::Reader::from_source(bytes).map_err(|_| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} is not a valid readable .mmdb"
        ))
    })?;

    reader.verify().map_err(|_| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} failed comprehensive verification"
        ))
    })?;

    if !is_supported_country_mmdb_type(&reader.metadata().database_type) {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} has unsupported database type {:?}; expected a \
             GeoIP2/GeoLite2 Country or City database, or GeoIP2 Enterprise",
            reader.metadata().database_type
        )));
    }

    let mut found_country_code = false;
    let networks = reader.networks(Default::default()).map_err(|_| {
        CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} cannot enumerate country records"
        ))
    })?;
    for network in networks {
        let lookup = network.map_err(|_| {
            CountryMmdbLoadError::Invalid(format!(
                "MaxMind database file {path:?} contains an invalid network record"
            ))
        })?;
        let country: Option<&str> = lookup
            .decode_path(&maxminddb::path!["country", "iso_code"])
            .map_err(|_| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} has an incompatible country record"
                ))
            })?;
        let registered_country: Option<&str> = lookup
            .decode_path(&maxminddb::path!["registered_country", "iso_code"])
            .map_err(|_| {
                CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} has an incompatible registered-country \
                     record"
                ))
            })?;

        for code in [country, registered_country].into_iter().flatten() {
            if !is_mmdb_country_code(code) {
                return Err(CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} contains an invalid country code {code:?}"
                )));
            }
            if !is_supported_mmdb_country_code(code) {
                return Err(CountryMmdbLoadError::Invalid(format!(
                    "MaxMind database file {path:?} contains unsupported country code {code:?}"
                )));
            }
            found_country_code = true;
        }
    }

    if !found_country_code {
        return Err(CountryMmdbLoadError::Invalid(format!(
            "MaxMind database file {path:?} contains no country or registered-country ISO codes"
        )));
    }

    let reader = Arc::new(CountryMmdbSnapshot {
        reader,
        size_bytes: metadata.len(),
    });
    let mut cache = country_mmdb_snapshot_cache().lock().map_err(|_| {
        CountryMmdbLoadError::Invalid("MaxMind database snapshot cache is unavailable".to_string())
    })?;
    cache.retain_live();
    if let Some(cached) = cache.get_by_digest(&digest) {
        // The concurrently published snapshot wins. Drop our duplicate owned
        // buffer before releasing its reservation so another loader cannot
        // admit against bytes that are still physically retained.
        drop(reader);
        allocation_reservation.release_with_cache(&mut cache);
        return Ok(cache.prepare_snapshot_return(path, cached, validation_generation));
    }
    cache.by_digest.insert(digest, Arc::downgrade(&reader));
    allocation_reservation.release_with_cache(&mut cache);
    Ok(cache.prepare_snapshot_return(path, reader, validation_generation))
}

/// Validate that a MaxMind `.mmdb` database file exists, is fully intact, and
/// contains a supported country record shape. Per-mode callers decide whether
/// a failure is fatal (file mode) or a warning/fallback (database mode). CP
/// skips node-local files; DP invokes the same validation during node-local
/// plugin refresh and rejects readable invalid candidates.
pub fn validate_mmdb_file(field_name: &str, path: &str) -> Result<(), String> {
    load_validated_country_mmdb(path)
        .map(|_| ())
        .map_err(|error| format!("{field_name}: {error}"))
}

fn validate_mmdb_file_for_generation(
    field_name: &str,
    path: &str,
    generation: &CountryMmdbValidationGeneration,
) -> Result<(), String> {
    match load_validated_country_mmdb_inner(path, Some(generation.id()), None) {
        Ok(_) => Ok(()),
        Err(error) => {
            let mut cache = country_mmdb_snapshot_cache()
                .lock()
                .map_err(|_| "MaxMind database snapshot cache is unavailable".to_string())?;
            cache
                .record_validation_failure(generation.id(), path, error.clone())
                .map_err(|record_error| record_error.to_string())?;
            Err(format!("{field_name}: {error}"))
        }
    }
}

/// Shared FileDescriptorSet load used by mode-aware plugin file-dependency
/// validation. Distinguishes absent/unreadable from present-but-invalid so
/// each plugin family can emit its own redacted diagnostic while the bytes
/// are still read and decoded only once per path.
#[derive(Clone, Copy)]
enum SharedProtobufDescriptorLoadError {
    Unavailable,
    Invalid,
}

impl SharedProtobufDescriptorLoadError {
    fn body_validator_message(self) -> &'static str {
        match self {
            Self::Unavailable => "body_validator: failed to read protobuf descriptor file",
            Self::Invalid => "body_validator: failed to parse protobuf descriptor",
        }
    }

    fn ai_response_guard_message(self) -> &'static str {
        match self {
            Self::Unavailable => "ai_response_guard: failed to read protobuf descriptor file",
            Self::Invalid => "ai_response_guard: failed to parse protobuf descriptor",
        }
    }

    fn ai_transcript_audit_message(self) -> &'static str {
        match self {
            Self::Unavailable => "ai_transcript_audit: failed to read protobuf descriptor file",
            Self::Invalid => "ai_transcript_audit: failed to parse protobuf descriptor",
        }
    }
}

fn load_shared_protobuf_descriptor_pool(
    path: &str,
) -> Result<prost_reflect::DescriptorPool, SharedProtobufDescriptorLoadError> {
    let bytes = std::fs::read(path).map_err(|_| SharedProtobufDescriptorLoadError::Unavailable)?;
    prost_reflect::DescriptorPool::decode(bytes.as_slice())
        .map_err(|_| SharedProtobufDescriptorLoadError::Invalid)
}

// Testing-policy exception: peak-budget, digest-identity, and poisoned-lock
// bookkeeping is private by design and cannot be exercised externally without
// widening the runtime API. Public MMDB behavior remains covered externally.
#[cfg(test)]
mod country_mmdb_admission_tests {
    use super::*;

    #[test]
    fn aggregate_budget_rejects_before_exceeding_the_generation_limit() {
        let mut budget = CountryMmdbAggregateBudget::default();
        budget
            .admit(
                "first.mmdb",
                [1; 32],
                MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES - 1,
            )
            .expect("the first snapshot fits");

        let error = budget
            .admit("second.mmdb", [2; 32], 2)
            .expect_err("the aggregate must reject before retaining a second snapshot");
        assert!(
            error
                .to_string()
                .contains("aggregate snapshot budget exceeded")
        );
        assert_eq!(
            budget.admitted_bytes,
            MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES - 1
        );
        assert!(!budget.admitted_snapshots.contains_key(&[2; 32]));
    }

    #[test]
    fn aggregate_budget_deduplicates_equivalent_path_spellings_by_digest() {
        let mut budget = CountryMmdbAggregateBudget::default();
        let snapshot_size = (MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES / 2) + 1;
        budget
            .admit("country.mmdb", [1; 32], snapshot_size)
            .expect("the first snapshot fits");
        budget
            .admit("./country.mmdb", [1; 32], snapshot_size)
            .expect("the same content must not be charged twice");

        assert_eq!(budget.admitted_bytes, snapshot_size);
        assert_eq!(budget.admitted_snapshots.len(), 1);
        assert!(budget.admit("other.mmdb", [2; 32], snapshot_size).is_err());
    }

    #[test]
    fn peak_budget_diagnoses_large_live_snapshot_as_restart_required() {
        let snapshot_size = (MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES / 2) + 1;
        let error =
            validate_country_mmdb_snapshot_peak("country.mmdb", snapshot_size, 0, snapshot_size)
                .expect_err("two overlapping large snapshots exceed the peak bound");

        assert!(error.to_string().contains("requires a gateway restart"));
    }

    #[test]
    fn poisoned_cache_lock_is_recovered_for_generation_cleanup() {
        let cache = Mutex::new(CountryMmdbCache::default());
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = cache.lock().expect("cache lock");
            guard.active_validation_generations.insert(7);
            panic!("poison the private cache lock");
        }));
        assert!(panic.is_err());

        let mut guard = lock_country_mmdb_cache_recovering_poison(&cache);
        guard.abort_validation_generation(7);
        assert!(!guard.active_validation_generations.contains(&7));
    }

    #[cfg(unix)]
    #[test]
    fn path_restat_rejects_an_atomic_replacement_of_the_opened_file() {
        let directory = tempfile::TempDir::new().expect("temporary directory");
        let path = directory.path().join("country.mmdb");
        let replacement = directory.path().join("replacement.mmdb");
        std::fs::write(&path, b"opened snapshot").expect("write original");
        std::fs::write(&replacement, b"new path target").expect("write replacement");

        let opened_file = std::fs::File::open(&path).expect("open original path target");
        let path_text = path.to_str().expect("temporary path is UTF-8");
        let opened_version = CountryMmdbFileVersion::from_metadata(
            path_text,
            &opened_file.metadata().expect("opened metadata"),
        );
        std::fs::rename(&replacement, &path).expect("atomically replace configured path");

        let error = verify_country_mmdb_path_still_matches(path_text, &opened_version)
            .expect_err("the configured path must still target the opened inode");
        assert!(error.to_string().contains("path target"));
    }
}

/// Validate a u64 field is within a range.
fn validate_u64_range(field_name: &str, value: u64, min: u64, max: u64) -> Result<(), String> {
    if value < min || value > max {
        return Err(format!(
            "`{}` must be between {} and {} (got \"{}\")",
            field_name, min, max, value
        ));
    }
    Ok(())
}

/// Validate a u32 field is within a range.
fn validate_u32_range(field_name: &str, value: u32, min: u32, max: u32) -> Result<(), String> {
    if value < min || value > max {
        return Err(format!(
            "`{}` must be between {} and {} (got \"{}\")",
            field_name, min, max, value
        ));
    }
    Ok(())
}

/// Nest a child validator diagnostic under its parent field path.
///
/// Child validators render their own field name in backticks
/// (`` `max_retries` must be between ... ``). The parent path is spliced
/// inside that span so the rendered diagnostic names the full schema path
/// (`` `retry.max_retries` ``) instead of splitting it around the backtick
/// (`` retry.`max_retries` ``). Diagnostics that do not open with a
/// backticked field name are prefixed verbatim.
fn nest_field_diagnostic(parent: &str, diagnostic: &str) -> String {
    match diagnostic.strip_prefix('`') {
        Some(rest) => format!("`{}.{}", parent, rest),
        None => format!("{}.{}", parent, diagnostic),
    }
}

/// Validate a list of HTTP status codes.
fn validate_status_codes(field_name: &str, codes: &[u16]) -> Result<(), String> {
    if codes.len() > MAX_STATUS_CODES {
        return Err(format!(
            "{} must not have more than {} entries (got {})",
            field_name,
            MAX_STATUS_CODES,
            codes.len()
        ));
    }
    for &code in codes {
        if !(100..=599).contains(&code) {
            return Err(format!(
                "`{}` contains invalid HTTP status code \"{}\" (must be 100-599)",
                field_name, code
            ));
        }
    }
    Ok(())
}

impl Proxy {
    /// The anchored pattern the route table compiles for a regex
    /// `listen_path`, or `None` for every other proxy.
    pub(crate) fn anchored_regex_listen_path(&self) -> Option<String> {
        if self.dispatch_kind.is_stream() {
            return None;
        }
        let pattern = self.listen_path.as_deref()?.strip_prefix('~')?;
        (!pattern.is_empty()).then(|| anchor_regex_pattern(pattern))
    }

    /// Resolve the pre-computed dispatch classification and canonicalize the
    /// stored backend scheme when HTTP-family defaults apply.
    fn resolve_dispatch_kind_fields(&mut self) {
        let scheme = self.effective_scheme();
        self.dispatch_kind = DispatchKind::from(scheme);
        // Canonicalize the stored field for HTTP-family proxies so logging,
        // pool keys, and incremental serialization read a concrete scheme.
        // Proxies that need an explicit scheme are deliberately left as
        // `None` so validation can emit a clear "missing scheme" error.
        if self.backend_scheme.is_none() && !self.dispatch_kind.is_stream() {
            self.backend_scheme = Some(scheme);
        }
    }

    /// Effective WebSocket relay idle timeout in seconds for this proxy: the
    /// per-proxy override when set, otherwise the global default
    /// (`FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS`). `0` means disabled. Mirrors the
    /// `tcp_idle_timeout_seconds.unwrap_or(global)` resolution used by the TCP relay.
    #[inline]
    pub fn effective_websocket_idle_timeout_seconds(&self, global_default: u64) -> u64 {
        self.websocket_idle_timeout_seconds
            .unwrap_or(global_default)
    }

    /// Whether the reqwest-backed HTTP backend client for this (effective)
    /// proxy must be restricted to HTTP/1.1 on the wire — i.e. the
    /// DestinationRule `connectionPool.http.h2UpgradePolicy` resolved to
    /// `DO_NOT_UPGRADE`.
    ///
    /// `DoNotUpgrade` first makes the dispatch fork skip the direct-H2 pool
    /// (`should_dispatch_direct_h2`), routing the request through the reqwest
    /// pool. But for a TLS backend that advertises h2, the reqwest client must
    /// ALSO not ALPN-negotiate h2, or `DO_NOT_UPGRADE` would not actually
    /// prevent HTTP/2. So the reqwest client built for such a dial restricts
    /// its rustls ALPN to `http/1.1` (and additionally sets reqwest's
    /// `http1_only()` preference). Because that produces a DIFFERENT client
    /// from the default (h2-capable) one, this discriminator is part of the
    /// reqwest pool key — a protocol/ALPN distinction (legitimate pool-key
    /// content per `.claude/rules/proxy-protocols.md`), NOT a policy field.
    ///
    /// `Default` / `Upgrade` / absent all return `false` (probe-driven; the
    /// h2c-plaintext case is already H1-only via reqwest's lack of h2c).
    pub fn forces_backend_http1_only(&self) -> bool {
        matches!(self.h2_upgrade_policy, Some(H2UpgradePolicy::DoNotUpgrade))
    }

    /// Normalize proxy fields to their canonical in-memory form.
    ///
    /// Also populates `dispatch_kind` from `backend_scheme` so per-proxy call
    /// sites (admin CRUD validation, incremental config apply, single-row DB
    /// reads) get a correct dispatch classification without depending on the
    /// `GatewayConfig::resolve_dispatch_kind` batch pass.
    pub fn normalize_fields(&mut self) {
        for host in &mut self.hosts {
            *host = host.to_lowercase();
        }
        // RFC 1035: DNS names are case-insensitive. Normalize backend_host so
        // downstream consumers (DNS cache, connection pool keys) never create
        // duplicate entries for mixed-case variants of the same hostname.
        self.backend_host = self.backend_host.to_ascii_lowercase();

        if let Some(methods) = self.allowed_methods.as_mut() {
            for method in methods {
                *method = normalize_http_method_token(method);
            }
        }

        self.resolve_dispatch_kind_fields();

        // A UDP/DTLS proxy that names no amplification budget gets the finite
        // default rather than "unlimited". UDP has no handshake, so an
        // unbounded reply budget makes any small-request/large-response
        // backend a spoofed-source reflector. This is the single choke point
        // every configuration source passes through (file loaders, DB and
        // Mongo row parsing, admin CRUD, DP gRPC apply, mesh materialization,
        // the k8s reconciler), so the default cannot depend on who authored
        // the proxy. Operators who genuinely need unlimited replies set the
        // explicit `0` sentinel, which is preserved here. Non-UDP dispatch
        // kinds are untouched and still normalize to `None`.
        if self.dispatch_kind.is_udp() && self.udp_max_response_amplification_factor.is_none() {
            self.udp_max_response_amplification_factor =
                Some(crate::udp_amplification::DEFAULT_UDP_AMPLIFICATION_FACTOR);
        }

        // Compile L4 stream match predicates once so the accept path stays
        // allocation-free. Invalid criteria clear the compiled form; validation
        // surfaces the error separately so we never run with a partial matcher.
        self.compiled_stream_match = match self.stream_match.as_ref() {
            Some(criteria) if !criteria.is_empty() => criteria.compile().ok(),
            _ => None,
        };
    }

    /// The field finding for `backend_tls_verify_server_cert: false` on a
    /// plaintext scheme, where there is no TLS to verify. `None` when the flag
    /// is on or the scheme is TLS.
    pub(crate) fn plaintext_verify_opt_out_finding(&self) -> Option<String> {
        if self.backend_tls_verify_server_cert || self.effective_scheme().is_tls_backend() {
            return None;
        }
        let scheme = self.scheme_display();
        Some(format!(
            "backend_tls_verify_server_cert cannot be set to false when backend_scheme is \
             {scheme:?} — there is no TLS to verify on plaintext schemes"
        ))
    }

    /// Human-readable scheme for error messages. Returns `"<unset>"` before
    /// normalization has resolved the default, so errors point operators at
    /// the missing field without pretending a value exists.
    pub fn scheme_display(&self) -> &'static str {
        match self.backend_scheme {
            Some(s) => s.to_scheme_str(),
            None => "<unset>",
        }
    }

    /// Effective wire scheme — returns the operator-set scheme, or the
    /// normalization default (`Https` for HTTP family, `Tcp` sentinel when
    /// the family is unknown — validation will reject the latter).
    ///
    /// Called by `GatewayConfig::resolve_dispatch_kind()`; also usable by
    /// admin API preview logic that needs the effective scheme before the
    /// full normalize pass has run.
    #[inline]
    pub fn effective_scheme(&self) -> BackendScheme {
        self.backend_scheme.unwrap_or_else(|| {
            if self.needs_explicit_scheme() {
                // Sentinel — validation rejects these proxies when they omit
                // the scheme, so this value is never actually dispatched on.
                BackendScheme::Tcp
            } else {
                BackendScheme::Https
            }
        })
    }

    /// Whether only `backend_scheme` can tell which family this proxy belongs
    /// to. A `listen_port` is valid on both families and a `listen_path` only
    /// on HTTP proxies, so a port without a path could be either. A field that
    /// only stream proxies use contradicts the path, and the HTTP default would
    /// ignore what the field asks for.
    #[inline]
    fn needs_explicit_scheme(&self) -> bool {
        self.listen_port.is_some() && (self.listen_path.is_none() || self.sets_stream_only_field())
    }

    /// Whether a field that only stream proxies use differs from its default.
    /// The `Proxy` schema in `openapi.yaml` lists the same fields.
    fn sets_stream_only_field(&self) -> bool {
        self.frontend_tls
            || self.passthrough
            || self.stream_proxy_protocol == Some(true)
            || self.backend_proxy_protocol.is_some()
            || self.stream_match.is_some()
            || self.tcp_idle_timeout_seconds.is_some()
            || self.udp_idle_timeout_seconds != default_udp_idle_timeout()
            || self.udp_max_response_amplification_factor.is_some()
    }

    /// Whether this stream proxy participates in the **opaque-TLS SNI routing
    /// plane** — the listener group whose route is selected from the client's
    /// TLS `server_name` without ever terminating TLS.
    ///
    /// Two shapes qualify:
    ///
    /// * `passthrough: true` on any stream scheme. This is the historical
    ///   shape (TCP passthrough, DTLS passthrough, east-west SNI passthrough,
    ///   Gateway API `TLSRoute`, Istio VirtualService `tls[]`).
    /// * An ordinary `tcp` listener that terminates nothing
    ///   (`frontend_tls: false`, `backend_scheme: tcp`). Such a proxy already
    ///   relays client bytes verbatim, so a TLS client's ClientHello reaches
    ///   the backend untouched; declaring `hosts` makes that relay SNI-routed
    ///   instead of a port-wide catch-all (issue #3264).
    ///
    /// A `tcp`/`tcps` listener with `frontend_tls: true` routes by SNI on the
    /// other plane, see [`Self::joins_terminating_tls_sni_plane`]. On every
    /// other stream proxy `hosts` is not a route predicate and is rejected by
    /// `validate_stream_proxies` rather than silently ignored.
    #[inline]
    pub fn joins_opaque_tls_sni_plane(&self) -> bool {
        self.passthrough || (!self.frontend_tls && self.effective_scheme() == BackendScheme::Tcp)
    }

    /// Whether this stream proxy belongs to the **terminating-TLS SNI routing
    /// plane** (e.g. Gateway API `TLSRoute` Terminate mode): it terminates
    /// frontend TLS (`frontend_tls: true`, `passthrough: false`) on a TCP or
    /// TCPS stream listener, peeks ClientHello SNI non-destructively to select
    /// the route, verifies post-handshake `server_name()`, and relays decrypted
    /// bytes to the backend.
    #[inline]
    pub fn joins_terminating_tls_sni_plane(&self) -> bool {
        !self.passthrough
            && self.frontend_tls
            && matches!(
                self.effective_scheme(),
                BackendScheme::Tcp | BackendScheme::Tcps
            )
    }

    /// Whether this stream proxy can route by TLS ClientHello SNI (`hosts`),
    /// either on the opaque-TLS plane or the terminating-TLS plane.
    #[inline]
    pub fn joins_tls_sni_plane(&self) -> bool {
        self.joins_opaque_tls_sni_plane() || self.joins_terminating_tls_sni_plane()
    }

    /// Whether this proxy belongs to the **NodeWaypoint UDP destination
    /// routing plane** (issue #3861): a Ferrum-generated
    /// `__mesh-nw-udp-*` plain-UDP listener whose route is selected from the
    /// kernel-reported local destination address rather than from the numeric
    /// port.
    ///
    /// Several such proxies may legitimately share one `listen_port`: a
    /// `hostNetwork` NodeWaypoint can bind a port only once, but the
    /// Service-path steering rules rewrite nothing, so each datagram still
    /// carries the original ClusterIP as its local destination and selects
    /// exactly one owning route.
    ///
    /// DTLS listeners are deliberately excluded. A `DtlsServer` owns its socket
    /// and carries ONE frontend config, and it allocates handshake state per
    /// peer before any route could be chosen, so two DTLS Services on one port
    /// cannot be given exact per-route posture — materialization refuses that
    /// shape fail-closed instead of letting one claimant win.
    #[inline]
    pub fn joins_node_waypoint_udp_destination_plane(&self) -> bool {
        !self.passthrough
            && !self.frontend_tls
            && self.dispatch_kind.is_udp()
            && self
                .id
                .starts_with(crate::modes::mesh::MESH_NODE_WAYPOINT_UDP_PROXY_ID_PREFIX)
    }
}

impl Proxy {
    /// Copy this proxy for one backend dial, without what only routing, client
    /// admission, plugins, retries and the circuit breaker read.
    ///
    /// A load-balanced request needs its own copy to carry the selected
    /// target's address into the connection pools. The fields left empty here
    /// are the ones that grow with the route (hosts, plugin associations,
    /// labels, retry and method lists), and each of their strings was an
    /// allocation per request. Everything a pool key, a TLS or DNS decision or
    /// a request head is built from is kept. Read request policy from the
    /// routed proxy, never from this copy.
    ///
    /// Every field is listed, so a new one does not compile until it is
    /// decided here whether a dial needs it.
    pub(crate) fn clone_for_dial(&self) -> Self {
        Self {
            labels: BTreeMap::new(),
            id: self.id.clone(),
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            hosts: Vec::new(),
            listen_path: None,
            backend_scheme: self.backend_scheme,
            dispatch_kind: self.dispatch_kind,
            backend_host: self.backend_host.clone(),
            backend_port: self.backend_port,
            backend_path: self.backend_path.clone(),
            strip_listen_path: self.strip_listen_path,
            preserve_host_header: self.preserve_host_header,
            allow_path_parameters: self.allow_path_parameters,
            backend_connect_timeout_ms: self.backend_connect_timeout_ms,
            backend_read_timeout_ms: self.backend_read_timeout_ms,
            backend_write_timeout_ms: self.backend_write_timeout_ms,
            backend_tls_client_cert_path: self.backend_tls_client_cert_path.clone(),
            backend_tls_client_key_path: self.backend_tls_client_key_path.clone(),
            backend_tls_verify_server_cert: self.backend_tls_verify_server_cert,
            backend_tls_server_ca_cert_path: self.backend_tls_server_ca_cert_path.clone(),
            resolved_tls: self.resolved_tls.clone(),
            dispatch_port_overrides: self.dispatch_port_overrides.clone(),
            dispatch_port_override_fallback: self.dispatch_port_override_fallback.clone(),
            dns_override: self.dns_override.clone(),
            dns_cache_ttl_seconds: self.dns_cache_ttl_seconds,
            auth_mode: self.auth_mode.clone(),
            plugins: Vec::new(),
            pool_idle_timeout_seconds: self.pool_idle_timeout_seconds,
            pool_enable_http_keep_alive: self.pool_enable_http_keep_alive,
            pool_enable_http2: self.pool_enable_http2,
            pool_tcp_keepalive_seconds: self.pool_tcp_keepalive_seconds,
            pool_http2_keep_alive_interval_seconds: self.pool_http2_keep_alive_interval_seconds,
            pool_http2_keep_alive_timeout_seconds: self.pool_http2_keep_alive_timeout_seconds,
            pool_http2_initial_stream_window_size: self.pool_http2_initial_stream_window_size,
            pool_http2_initial_connection_window_size: self
                .pool_http2_initial_connection_window_size,
            pool_http2_adaptive_window: self.pool_http2_adaptive_window,
            pool_http2_max_frame_size: self.pool_http2_max_frame_size,
            pool_http2_max_concurrent_streams: self.pool_http2_max_concurrent_streams,
            pool_http3_connections_per_backend: self.pool_http3_connections_per_backend,
            h2_upgrade_policy: self.h2_upgrade_policy,
            pool_http1_max_pending_requests: self.pool_http1_max_pending_requests,
            pending_limit_scope: self.pending_limit_scope.clone(),
            upstream_id: self.upstream_id.clone(),
            upstream_subset: self.upstream_subset.clone(),
            api_spec_id: None,
            circuit_breaker: None,
            retry: None,
            response_body_mode: self.response_body_mode,
            listen_port: self.listen_port,
            frontend_tls: self.frontend_tls,
            passthrough: self.passthrough,
            udp_idle_timeout_seconds: self.udp_idle_timeout_seconds,
            udp_max_response_amplification_factor: self.udp_max_response_amplification_factor,
            tcp_idle_timeout_seconds: self.tcp_idle_timeout_seconds,
            stream_proxy_protocol: self.stream_proxy_protocol,
            backend_proxy_protocol: self.backend_proxy_protocol,
            stream_match: None,
            compiled_stream_match: None,
            websocket_idle_timeout_seconds: self.websocket_idle_timeout_seconds,
            websocket_permessage_deflate: self.websocket_permessage_deflate,
            allowed_methods: None,
            allowed_ws_origins: Vec::new(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Screen this proxy's literal-IP backend fields (`backend_host`,
    /// `dns_override`) against the backend egress policy. Hostnames are not
    /// resolvable at config time and are screened at DNS-resolution time
    /// instead. Returns prefix-free messages so each caller can attribute them.
    pub fn validate_backend_egress_ips(
        &self,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        // Stream (`tcp`/`udp`/`dtls`) backends resolve through `DnsCache::resolve`
        // (canonical literals only; everything else is real DNS, then the
        // resolved address is policy-screened), so a numeric host is a DNS name —
        // screen them with `stream_literal_ip`. HTTP-family backends are dialed
        // through `url`/reqwest, which canonicalizes non-canonical IPv4 spellings
        // into literals that skip the resolver — screen those with
        // `egress_literal_ip`.
        let parse_literal = |host: &str| {
            if self.effective_scheme().is_stream() {
                stream_literal_ip(host)
            } else {
                egress_literal_ip(host)
            }
        };
        if let Some(ip) = parse_literal(&self.backend_host)
            && let Some(reason) = backend_allow_ips.deny_reason(&ip)
        {
            errors.push(format!(
                "`backend_host` IP {ip:?} denied by backend egress policy: {reason}",
                ip = ip.to_string(),
            ));
        }
        if let Some(ref dns_override) = self.dns_override
            && let Some(ip) = parse_literal(dns_override)
            && let Some(reason) = backend_allow_ips.deny_reason(&ip)
        {
            errors.push(format!(
                "`dns_override` IP {ip:?} denied by backend egress policy: {reason}",
                ip = ip.to_string(),
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Whether `raw` is a literal WebSocket Origin `scheme://host[:port]` that
    /// the runtime matcher can normalize (`http`/`https`/`ws`/`wss`, no
    /// userinfo, path, query, or fragment). Used at admission so configured
    /// allow-list entries match what `websocket_origin_allowed` compares.
    pub fn is_literal_websocket_origin(raw: &str) -> bool {
        let Ok(parsed) = url::Url::parse(raw) else {
            return false;
        };
        if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
            return false;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return false;
        }
        match parsed.scheme() {
            "http" | "https" | "ws" | "wss" => parsed.host_str().is_some(),
            _ => false,
        }
    }

    /// Admission-only errors for `allowed_ws_origins` beyond empty-string
    /// checks: CORS-style `"*"` and entries that are not a literal origin.
    ///
    /// Admin API writes, restore, and file-mode load/reload (issue #7218)
    /// reject these. Database/CP/DP loads (`validate_all_fields`) must not
    /// treat them as rejecting errors: stored rows keep loading with a warning
    /// from [`Self::warn_legacy_allowed_ws_origins`] (#5454).
    pub fn allowed_ws_origins_admission_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (i, origin) in self.allowed_ws_origins.iter().enumerate() {
            match Self::legacy_allowed_ws_origin(origin) {
                None => {}
                Some(LegacyAllowedWsOrigin::Star) => errors.push(format!(
                    "allowed_ws_origins[{}] is '*': {}",
                    i, ALLOWED_WS_ORIGINS_STAR_GUIDANCE
                )),
                Some(LegacyAllowedWsOrigin::NotLiteralOrigin) => errors.push(format!(
                    "allowed_ws_origins[{}] must be a literal origin \
                     (scheme://host[:port]); {}",
                    i, ALLOWED_WS_ORIGINS_STAR_GUIDANCE
                )),
            }
        }
        errors
    }

    /// The one predicate behind both [`Self::allowed_ws_origins_admission_errors`]
    /// (admission refuses) and [`Self::warn_legacy_allowed_ws_origins`] (loads
    /// warn). Admin API restore skips the warning because it refuses exactly
    /// these entries, so the two must never classify an entry differently.
    /// Empty entries are left to the field validators.
    fn legacy_allowed_ws_origin(origin: &str) -> Option<LegacyAllowedWsOrigin> {
        let trimmed = origin.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed == "*" {
            Some(LegacyAllowedWsOrigin::Star)
        } else if !Self::is_literal_websocket_origin(origin) {
            Some(LegacyAllowedWsOrigin::NotLiteralOrigin)
        } else {
            None
        }
    }

    /// Warn when a `~regex` `listen_path` mentions `;` on a proxy without
    /// `allow_path_parameters`. Any request carrying a `;` path parameter is
    /// refused after route lookup (GHSA-fcqw-793q-wg5x), so the part of the
    /// pattern that needs one is unreachable. The pattern is not rejected,
    /// because `;` in a regex need not require a parameter. Never fails the
    /// load.
    pub fn warn_unreachable_regex_path_parameters(&self) {
        let Some(path) = self.listen_path.as_deref() else {
            return;
        };
        if self.allow_path_parameters || !path.starts_with('~') || !path.contains(';') {
            return;
        }
        tracing::warn!(
            proxy = %crate::startup::sanitize_startup_scalar(&self.id),
            namespace = %crate::startup::sanitize_startup_scalar(&self.namespace),
            "regex `listen_path` contains `;` on a proxy without `allow_path_parameters`; \
             requests carrying a `;` path parameter are refused, so that part of the \
             pattern is unreachable"
        );
    }

    /// Warn once when a loaded proxy still carries the CORS-style `"*"`
    /// footgun or a non-origin `allowed_ws_origins` entry. Never fails the load
    /// by itself. File mode refuses such a document in `file_loader` before
    /// the validation pipeline runs (issue #7218), and Admin API restore
    /// validates through
    /// [`GatewayConfig::validate_all_fields_for_admission_with_ip_policy`], so
    /// neither a file-mode load nor a refused restore emits this warning.
    pub fn warn_legacy_allowed_ws_origins(&self) {
        let has_legacy_entry = self
            .allowed_ws_origins
            .iter()
            .any(|origin| Self::legacy_allowed_ws_origin(origin).is_some());
        if !has_legacy_entry {
            return;
        }
        tracing::warn!(
            proxy = %crate::startup::sanitize_startup_scalar(&self.id),
            namespace = %crate::startup::sanitize_startup_scalar(&self.namespace),
            "{}",
            crate::startup::sanitize_startup_cause(
                format!(
                    "Proxy {:?} `allowed_ws_origins` contains `*` or a non-origin entry; {}; \
                     stored database/control-plane config is still loaded. Admin API writes, \
                     file-mode loads, and `ferrum-edge validate` reject this value.",
                    self.id, ALLOWED_WS_ORIGINS_STAR_GUIDANCE
                ),
                &[]
            )
        );
    }

    /// Validate all fields of a proxy for correctness and safe lengths.
    ///
    /// This validates field values only — uniqueness checks (listen_path conflicts,
    /// name uniqueness, upstream_id existence) are done separately in the admin handlers.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = match self.validate_fields_inner(
            None,
            crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS,
            true,
        ) {
            Ok(()) => Vec::new(),
            Err(errors) => errors,
        };
        errors.extend(self.allowed_ws_origins_admission_errors());
        errors.extend(self.backend_path_admission_error());
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Admission-only `backend_path` check (issue #7678): refused by Admin API
    /// writes, restore and file-mode loads; database/CP/DP loads keep loading
    /// a stored value.
    pub fn backend_path_admission_error(&self) -> Option<String> {
        self.backend_path
            .as_deref()
            .and_then(|path| backend_path_prefix_error("backend_path", path))
    }

    /// Warn on a config load when a stored proxy's `backend_path` is one that
    /// admission now refuses (issue #7678). Database, CP and DP loads keep
    /// loading the row; the warning tells the operator that the next Admin
    /// API write to this proxy is refused until the path is fixed. Returns
    /// whether it warned. The path value is never logged: a query string in
    /// it can carry a token.
    pub fn warn_stored_backend_path_not_a_prefix(&self) -> bool {
        let Some(path) = self.backend_path.as_deref() else {
            return false;
        };
        if is_backend_path_prefix(path) {
            return false;
        }
        tracing::warn!(
            proxy_id = ?self.id,
            namespace = ?self.namespace,
            field = "backend_path",
            "stored proxy `backend_path` contains `?`, `#` or whitespace, which is not a path \
             prefix (issue #7678); the stored value is still loaded, but the next Admin API \
             write to this proxy is refused until `backend_path` is fixed, and file-mode \
             loads, restore and `ferrum-edge validate` refuse it"
        );
        true
    }

    /// Validate fields with a shared cache of already-validated TLS file paths.
    /// When multiple proxies reference the same cert/key/CA file, each path is
    /// opened and parsed only once — subsequent proxies skip the I/O.
    pub fn validate_fields_with_cache(
        &self,
        validated_tls_paths: &mut std::collections::HashSet<String>,
        cert_expiry_warning_days: u64,
    ) -> Result<(), Vec<String>> {
        self.validate_fields_inner(Some(validated_tls_paths), cert_expiry_warning_days, true)
    }

    /// The same field checks as [`Self::validate_fields_with_cache`] except
    /// that the per-proxy backend TLS sources (`backend_tls_client_cert_path`,
    /// `backend_tls_client_key_path`, `backend_tls_server_ca_cert_path`) are
    /// not loaded or checked for validity dates, and a `pkcs11://` client
    /// key's module is not resolved. Those results depend on this node's file
    /// system, environment and clock, not on the configuration itself (issue
    /// #7858). Inline PEM is still parsed; path syntax and cert/key pairing
    /// are still checked.
    pub fn validate_fields_without_node_local_material(&self) -> Result<(), Vec<String>> {
        self.validate_fields_inner(None, crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS, false)
    }

    /// First per-proxy, node-independent snapshot error a data plane would
    /// refuse this already-normalized proxy for, paired with its validator
    /// stage order matching `grpc::dp_client`: `0` fields, `1` hosts, `3`
    /// regex listen path, `4` listen path encoding, `5` resource ID and
    /// namespace syntax, `6` single-proxy stream fields. Cross-proxy stages
    /// (unique resource IDs after `1`, listen-path overlap after `5`, and
    /// multi-proxy stream port sharing) run at the namespace-table level.
    pub(crate) fn first_data_plane_field_error(&self) -> Option<(u8, String)> {
        if let Some(error) = self.first_field_or_host_error() {
            return Some(error);
        }
        if !self.dispatch_kind.is_stream()
            && let Some(path) = self.listen_path.as_deref()
        {
            if let Some(reason) = regex_listen_path_error(path) {
                return Some((3, format!("Proxy {:?}: {reason}", self.id)));
            }
            let mut encoding_errors = Vec::new();
            validate_single_proxy_listen_path_encoding(self, &mut encoding_errors);
            if let Some(first) = encoding_errors.into_iter().next() {
                return Some((4, first));
            }
        }
        if let Err(msg) = validate_resource_id(&self.id) {
            return Some((5, format!("Proxy ID: {msg}")));
        }
        if let Err(msg) = validate_namespace(&self.namespace) {
            return Some((5, format!("Proxy {:?}: {msg}", self.id)));
        }
        let mut stream_errors = Vec::new();
        validate_single_stream_proxy_fields(self, &mut stream_errors);
        stream_errors.into_iter().next().map(|first| (6, first))
    }

    /// Stages `0` and `1` of [`Self::first_data_plane_field_error`], which
    /// compile no route pattern.
    pub(crate) fn first_field_or_host_error(&self) -> Option<(u8, String)> {
        if let Err(errs) = self.validate_fields_without_node_local_material()
            && let Some(first) = errs.into_iter().next()
        {
            return Some((0, format!("Proxy {:?}: {}", self.id, first)));
        }
        self.hosts.iter().find_map(|host| {
            validate_host_entry(host)
                .err()
                .map(|msg| (1, format!("Proxy {:?}: {}", self.id, msg)))
        })
    }

    fn validate_fields_inner(
        &self,
        mut validated_tls_paths: Option<&mut std::collections::HashSet<String>>,
        cert_expiry_warning_days: u64,
        read_tls_material: bool,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if let Err(error) = validate_resource_labels(&self.labels) {
            errors.push(error);
        }
        // `validate_fields_inner` runs on a serde-deserialized Proxy BEFORE
        // `normalize_fields()` populates `dispatch_kind` (file_loader's
        // pipeline orders field validation first, normalization second).
        // Use `effective_scheme()` to apply the same Https-default-for-HTTP
        // rule at validation time without depending on dispatch_kind.
        let effective_scheme = self.effective_scheme();
        let is_stream_proxy = effective_scheme.is_stream();

        // Per-proxy inbound PROXY protocol is a stream-family control: the
        // connection header on tcp/tcps, the per-datagram DGRAM envelope on
        // udp/dtls (issue #3289). HTTP-family proxies get it from the global
        // listener setting instead (issue #5768). Enforced here (single-proxy
        // admin writes: POST/PUT /proxies and the API-spec proxy path) in
        // addition to `GatewayConfig::validate_stream_proxies`, so a bad row
        // can never persist and then wedge the next full-config load/reconcile.
        if self.stream_proxy_protocol == Some(true) && !is_stream_proxy {
            errors.push(
                "stream_proxy_protocol is only valid for tcp/tcps/udp/dtls stream proxies \
                 (for HTTP-family proxies enable inbound PROXY protocol on the listener with \
                 FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP / FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS)"
                    .to_string(),
            );
        }

        // Outbound PROXY protocol is also TCP-borne only.
        if self.backend_proxy_protocol.is_some()
            && !matches!(effective_scheme, BackendScheme::Tcp | BackendScheme::Tcps)
        {
            errors.push(
                "backend_proxy_protocol is only valid for tcp/tcps stream proxies \
                 (outbound PROXY protocol is TCP-borne)"
                    .to_string(),
            );
        }

        // L4 stream match predicates are implemented by the TCP accept path
        // only and must compile. Admitting them on UDP/DTLS would silently
        // turn a configured matcher into an unconstrained datagram route.
        if let Some(criteria) = self.stream_match.as_ref() {
            if !matches!(effective_scheme, BackendScheme::Tcp | BackendScheme::Tcps) {
                errors.push("stream_match is only valid for tcp/tcps stream proxies".to_string());
            } else if !criteria.is_empty()
                && let Err(e) = criteria.compile()
            {
                errors.push(format!("stream_match: {e}"));
            }
        }

        // Passthrough mode validation
        if self.passthrough {
            if !is_stream_proxy {
                errors.push(
                    "passthrough is only supported for stream proxies (tcp, tcps, udp, dtls)"
                        .to_string(),
                );
            }
            if self.frontend_tls {
                errors.push(
                    "passthrough and frontend_tls are mutually exclusive — passthrough forwards raw encrypted bytes without terminating TLS/DTLS".to_string(),
                );
            }
        }

        // Name
        if let Some(ref name) = self.name
            && let Err(e) = validate_string_field("name", name, MAX_NAME_LENGTH)
        {
            errors.push(e);
        }

        // Hosts
        if self.hosts.len() > MAX_HOSTS_PER_PROXY {
            errors.push(format!(
                "hosts must not have more than {} entries (got {})",
                MAX_HOSTS_PER_PROXY,
                self.hosts.len()
            ));
        }
        for host in &self.hosts {
            if host.len() > MAX_HOST_LENGTH {
                errors.push(format!(
                    "host entry {:?} (truncated) must not exceed {} bytes (UTF-8) (got {} bytes)",
                    host.chars().take(40).collect::<String>(),
                    MAX_HOST_LENGTH,
                    host.len()
                ));
            }
        }

        // listen_path
        //
        // Contract:
        // - Stream proxies MUST have `listen_path.is_none()`.
        // - HTTP-family proxies require `hosts.is_non_empty() || listen_path.is_some()`.
        // - `listen_path == Some("")` is invalid input (rejected here rather than
        //   silently normalized to None) — catches mis-written fixtures loudly.
        if is_stream_proxy {
            if self.listen_path.is_some() {
                errors.push(format!(
                    "Stream proxy {:?} (scheme {:?}) must not set `listen_path` — stream proxies \
                     route on `listen_port`",
                    self.id,
                    self.scheme_display()
                ));
            }
        } else {
            match self.listen_path.as_deref() {
                None => {
                    if self.hosts.is_empty() {
                        errors.push(
                            "HTTP proxy requires at least one of `hosts` or `listen_path` — a proxy with neither is a catch-all for every request and collides with every other catch-all".to_string(),
                        );
                    }
                }
                Some(path) => {
                    errors.extend(listen_path_field_errors(path, self.allow_path_parameters));
                }
            }
        }

        // backend_host
        if let Err(e) =
            validate_string_field("backend_host", &self.backend_host, MAX_BACKEND_HOST_LENGTH)
        {
            errors.push(e);
        }
        if self.backend_host.contains("://") {
            errors.push("backend_host must not contain a scheme (e.g., `http://`)".to_string());
        }
        if self.upstream_id.is_none() && self.backend_host.is_empty() {
            errors.push("backend_host must be non-empty (or set upstream_id)".to_string());
        }
        if self.upstream_id.is_none() && self.backend_port == 0 {
            errors.push("backend_port must be greater than 0 (or set upstream_id)".to_string());
        }

        // backend_path
        if let Some(ref path) = self.backend_path
            && let Err(e) = validate_string_field("backend_path", path, MAX_BACKEND_PATH_LENGTH)
        {
            errors.push(e);
        }

        // Timeout ranges
        if let Err(e) = validate_u64_range(
            "backend_connect_timeout_ms",
            self.backend_connect_timeout_ms,
            1,
            MAX_TIMEOUT_MS,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_u64_range(
            "backend_read_timeout_ms",
            self.backend_read_timeout_ms,
            0,
            MAX_TIMEOUT_MS,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_u64_range(
            "backend_write_timeout_ms",
            self.backend_write_timeout_ms,
            0,
            MAX_TIMEOUT_MS,
        ) {
            errors.push(e);
        }

        // Pool timeout overrides
        if let Some(v) = self.pool_idle_timeout_seconds
            && let Err(e) =
                validate_u64_range("pool_idle_timeout_seconds", v, 1, MAX_POOL_IDLE_TIMEOUT)
        {
            errors.push(e);
        }
        if let Some(v) = self.pool_tcp_keepalive_seconds
            && let Err(e) =
                validate_u64_range("pool_tcp_keepalive_seconds", v, 1, MAX_TIMEOUT_SECONDS)
        {
            errors.push(e);
        }
        if let Some(v) = self.pool_http2_keep_alive_interval_seconds
            && let Err(e) = validate_u64_range(
                "pool_http2_keep_alive_interval_seconds",
                v,
                1,
                MAX_TIMEOUT_SECONDS,
            )
        {
            errors.push(e);
        }
        if let Some(v) = self.pool_http2_keep_alive_timeout_seconds
            && let Err(e) = validate_u64_range(
                "pool_http2_keep_alive_timeout_seconds",
                v,
                1,
                MAX_TIMEOUT_SECONDS,
            )
        {
            errors.push(e);
        }

        // DNS cache TTL
        if let Some(v) = self.dns_cache_ttl_seconds
            && let Err(e) = validate_u64_range("dns_cache_ttl_seconds", v, 1, MAX_DNS_CACHE_TTL)
        {
            errors.push(e);
        }

        // UDP idle timeout
        if let Err(e) = validate_u64_range(
            "udp_idle_timeout_seconds",
            self.udp_idle_timeout_seconds,
            1,
            MAX_UDP_IDLE_TIMEOUT,
        ) {
            errors.push(e);
        }

        // TCP idle timeout (0 means disabled, so only reject values above the max)
        if let Some(v) = self.tcp_idle_timeout_seconds
            && v > MAX_TCP_IDLE_TIMEOUT
        {
            errors.push(format!(
                "`tcp_idle_timeout_seconds` must be between 0 and {} (got \"{}\")",
                MAX_TCP_IDLE_TIMEOUT, v
            ));
        }

        // WebSocket idle timeout (0 means disabled, so only reject values above the max)
        if let Some(v) = self.websocket_idle_timeout_seconds
            && v > MAX_WEBSOCKET_IDLE_TIMEOUT
        {
            errors.push(format!(
                "`websocket_idle_timeout_seconds` must be between 0 and {} (got \"{}\")",
                MAX_WEBSOCKET_IDLE_TIMEOUT, v
            ));
        }

        // HTTP/2 flow control validation
        if let Some(v) = self.pool_http2_initial_stream_window_size
            && !(MIN_HTTP2_WINDOW_SIZE..=MAX_HTTP2_WINDOW_SIZE).contains(&v)
        {
            errors.push(format!(
                "`pool_http2_initial_stream_window_size` must be between {} and {} (got \"{}\")",
                MIN_HTTP2_WINDOW_SIZE, MAX_HTTP2_WINDOW_SIZE, v
            ));
        }
        if let Some(v) = self.pool_http2_initial_connection_window_size
            && !(MIN_HTTP2_WINDOW_SIZE..=MAX_HTTP2_WINDOW_SIZE).contains(&v)
        {
            errors.push(format!(
                "`pool_http2_initial_connection_window_size` must be between {} and {} (got \
                 \"{}\")",
                MIN_HTTP2_WINDOW_SIZE, MAX_HTTP2_WINDOW_SIZE, v
            ));
        }
        if let Some(v) = self.pool_http2_max_frame_size
            && !(MIN_HTTP2_MAX_FRAME_SIZE..=MAX_HTTP2_MAX_FRAME_SIZE).contains(&v)
        {
            errors.push(format!(
                "`pool_http2_max_frame_size` must be between {} and {} (got \"{}\")",
                MIN_HTTP2_MAX_FRAME_SIZE, MAX_HTTP2_MAX_FRAME_SIZE, v
            ));
        }
        if let Some(v) = self.pool_http2_max_concurrent_streams
            && (v == 0 || u64::from(v) > MAX_POOL_SQL_INTEGER_VALUE)
        {
            errors.push(format!(
                "`pool_http2_max_concurrent_streams` must be between 1 and {} (got \"{}\")",
                MAX_POOL_SQL_INTEGER_VALUE, v
            ));
        }

        // HTTP/3 connections per backend
        if let Some(v) = self.pool_http3_connections_per_backend
            && (v == 0 || v > MAX_HTTP3_CONNECTIONS_PER_BACKEND)
        {
            errors.push(format!(
                "`pool_http3_connections_per_backend` must be between 1 and {} (got \"{}\")",
                MAX_HTTP3_CONNECTIONS_PER_BACKEND, v
            ));
        }

        // upstream_subset requires upstream_id
        if self.upstream_subset.is_some() && self.upstream_id.is_none() {
            errors.push(
                "upstream_subset requires upstream_id — subset routing only applies to upstream-backed proxies"
                    .to_string(),
            );
        }
        if self.upstream_subset.is_some() && effective_scheme.is_udp() {
            errors.push(
                "upstream_subset is not supported for udp/dtls proxies until UDP subset routing is implemented"
                    .to_string(),
            );
        }
        if let Some(ref subset) = self.upstream_subset
            && let Err(e) = validate_string_field("upstream_subset", subset, MAX_SUBSET_NAME_LENGTH)
        {
            errors.push(e);
        }

        // Reject backend TLS fields on non-TLS schemes — cert configs are
        // meaningless for plaintext backends and would waste disk I/O and
        // fragment the connection pool.
        //
        // Uses `effective_scheme()` rather than `dispatch_kind` because the
        // validation pipeline may run this check BEFORE `normalize_fields()`
        // populates `dispatch_kind` (file_loader runs field validation first,
        // then normalization). `effective_scheme()` applies the same
        // Https-default-for-HTTP-family rule at validation time.
        let effective = effective_scheme;
        if !effective.is_tls_backend() {
            let scheme = self.scheme_display();
            if self.backend_tls_client_cert_path.is_some() {
                errors.push(format!(
                    "backend_tls_client_cert_path cannot be set when backend_scheme is {scheme:?} \
                     — TLS client certs are only used with TLS-enabled schemes (https, tcps, dtls)"
                ));
            }
            if self.backend_tls_client_key_path.is_some() {
                errors.push(format!(
                    "backend_tls_client_key_path cannot be set when backend_scheme is {scheme:?} \
                     — TLS client keys are only used with TLS-enabled schemes (https, tcps, dtls)"
                ));
            }
            if self.backend_tls_server_ca_cert_path.is_some() {
                errors.push(format!(
                    "backend_tls_server_ca_cert_path cannot be set when backend_scheme is \
                     {scheme:?} — CA certs are only used with TLS-enabled schemes (https, tcps, \
                     dtls)"
                ));
            }
            if let Some(finding) = self.plaintext_verify_opt_out_finding() {
                errors.push(finding);
            }
        }

        // The family is unknown, so no default applies.
        if self.needs_explicit_scheme() && self.backend_scheme.is_none() {
            errors.push(format!(
                "Proxy {:?} sets listen_port without listen_path, or with a field for stream \
                 proxies such as frontend_tls, and must set backend_scheme explicitly (tcp, tcps, \
                 udp, dtls for a stream proxy; http, https for an HTTP proxy) — no default is \
                 applied",
                self.id
            ));
        }

        // Reject backend TLS fields in passthrough mode — the proxy does not
        // originate its own TLS to the backend; the client's encrypted stream
        // passes through directly.
        if self.passthrough {
            if self.backend_tls_client_cert_path.is_some() {
                errors.push(
                    "backend_tls_client_cert_path cannot be set when passthrough is true — the proxy does not originate backend TLS in passthrough mode".to_string(),
                );
            }
            if self.backend_tls_client_key_path.is_some() {
                errors.push(
                    "backend_tls_client_key_path cannot be set when passthrough is true — the proxy does not originate backend TLS in passthrough mode".to_string(),
                );
            }
            if self.backend_tls_server_ca_cert_path.is_some() {
                errors.push(
                    "backend_tls_server_ca_cert_path cannot be set when passthrough is true — the proxy does not originate backend TLS in passthrough mode".to_string(),
                );
            }
        }

        // TLS material source lengths
        if let Some(ref path) = self.backend_tls_client_cert_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_client_cert_path",
                path,
                crate::tls::source::MaterialKind::Cert,
                read_tls_material,
            )
        {
            errors.push(e);
        }
        if let Some(ref path) = self.backend_tls_client_key_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_client_key_path",
                path,
                crate::tls::source::MaterialKind::Key,
                read_tls_material,
            )
        {
            errors.push(e);
        }
        if let Some(ref path) = self.backend_tls_server_ca_cert_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_server_ca_cert_path",
                path,
                crate::tls::source::MaterialKind::CaBundle,
                read_tls_material,
            )
        {
            errors.push(e);
        }
        if let Some(e) = validate_system_trust_roots_verify_pairing(
            "backend_tls_server_ca_cert_path",
            "backend_tls_verify_server_cert",
            self.backend_tls_server_ca_cert_path.as_deref(),
            self.backend_tls_verify_server_cert,
        ) {
            errors.push(e);
        }

        // TLS cert/key pairing: both must be set or neither
        match (
            &self.backend_tls_client_cert_path,
            &self.backend_tls_client_key_path,
        ) {
            (Some(_), None) => {
                errors.push(
                    "backend_tls_client_cert_path is set but backend_tls_client_key_path is missing — both must be configured together".to_string(),
                );
            }
            (None, Some(_)) => {
                errors.push(
                    "backend_tls_client_key_path is set but backend_tls_client_cert_path is missing — both must be configured together".to_string(),
                );
            }
            _ => {}
        }

        // TLS file content validation: open, read, and parse PEM files.
        // When a validated_tls_paths cache is provided (batch validation), paths
        // that were already validated by a prior proxy are skipped to avoid
        // redundant file I/O when many proxies share the same cert files.
        // Also checks certificate expiration: expired certs are rejected,
        // near-expiry certs emit a warning log. When `read_tls_material` is
        // false (node-independent checks only) just inline PEM is parsed.
        if !read_tls_material {
            validate_inline_backend_tls_material(
                self.backend_tls_client_cert_path.as_deref(),
                self.backend_tls_client_key_path.as_deref(),
                self.backend_tls_server_ca_cert_path.as_deref(),
                &mut errors,
            );
        }
        if read_tls_material && let Some(ref path) = self.backend_tls_client_cert_path {
            let cache_key = tls_validation_cache_key(crate::tls::source::MaterialKind::Cert, path);
            let already_validated = validated_tls_paths
                .as_ref()
                .is_some_and(|s| s.contains(&cache_key));
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::Cert)
            {
                if let Err(e) = validate_pem_cert_file("backend_tls_client_cert_path", path) {
                    errors.push(e);
                } else if let Err(e) = crate::tls::check_cert_expiry_for_validation(
                    path,
                    crate::tls::source::MaterialKind::Cert,
                    "backend_tls_client_cert_path",
                    cert_expiry_warning_days,
                ) {
                    errors.push(e);
                } else if let Some(ref mut cache) = validated_tls_paths {
                    cache.insert(cache_key);
                }
            }
        }
        if read_tls_material && let Some(ref path) = self.backend_tls_client_key_path {
            let cache_key = tls_validation_cache_key(crate::tls::source::MaterialKind::Key, path);
            let already_validated = validated_tls_paths
                .as_ref()
                .is_some_and(|s| s.contains(&cache_key));
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::Key)
            {
                if let Err(e) = validate_pem_key_file("backend_tls_client_key_path", path) {
                    errors.push(e);
                } else if let Some(ref mut cache) = validated_tls_paths {
                    cache.insert(cache_key);
                }
            }
        }
        if read_tls_material && let Some(ref path) = self.backend_tls_server_ca_cert_path {
            let cache_key =
                tls_validation_cache_key(crate::tls::source::MaterialKind::CaBundle, path);
            let already_validated = validated_tls_paths
                .as_ref()
                .is_some_and(|s| s.contains(&cache_key));
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::CaBundle)
            {
                if let Err(e) = validate_pem_ca_file("backend_tls_server_ca_cert_path", path) {
                    errors.push(e);
                } else if let Err(e) = crate::tls::check_cert_expiry_for_validation(
                    path,
                    crate::tls::source::MaterialKind::CaBundle,
                    "backend_tls_server_ca_cert_path",
                    cert_expiry_warning_days,
                ) {
                    errors.push(e);
                } else if let Some(ref mut cache) = validated_tls_paths {
                    cache.insert(cache_key);
                }
            }
        }

        // Allowed methods validation
        if let Some(ref methods) = self.allowed_methods {
            if methods.is_empty() {
                errors.push(
                    "allowed_methods must be null (allow all) or a non-empty array".to_string(),
                );
            }
            for method in methods {
                let upper = normalize_http_method_token(method);
                if !VALID_HTTP_METHODS.contains(&upper.as_str()) {
                    errors.push(format!(
                        "`allowed_methods` contains invalid HTTP method: {:?}",
                        method
                    ));
                }
            }
        }

        // UDP amplification factor validation. `<= 0.0` does not catch NaN;
        // non-finite and oversized values fail closed before listener bind.
        // `0` is the explicit "unlimited" opt-out and is admissible only on a
        // UDP/DTLS proxy, where the guard actually runs. The dispatch kind is
        // recomputed from the effective scheme rather than read from the
        // stored field so validation is correct even when it is reached before
        // `normalize_fields()`.
        if let Some(factor) = self.udp_max_response_amplification_factor {
            let udp = DispatchKind::from(self.effective_scheme()).is_udp();
            let admissible = if udp {
                crate::udp_amplification::factor_is_valid_or_unlimited(factor)
            } else {
                crate::udp_amplification::factor_is_valid(factor)
            };
            if !admissible {
                errors.push(if udp {
                    format!(
                        "udp_max_response_amplification_factor must be 0 (explicitly unlimited) or a finite number greater than 0 and at most {MAX_UDP_AMPLIFICATION_FACTOR}"
                    )
                } else {
                    format!(
                        "udp_max_response_amplification_factor must be a finite number greater than 0 and at most {MAX_UDP_AMPLIFICATION_FACTOR}"
                    )
                });
            }
        }

        // Allowed WebSocket origins validation. Empty strings are a hard
        // error on every path. CORS-style `"*"` and non-origin entries are
        // admission-only (`validate_fields` / Admin / file-mode load and
        // `ferrum-edge validate`); database/CP/DP load snapshots warn via
        // `warn_legacy_allowed_ws_origins` instead of failing startup.
        for (i, origin) in self.allowed_ws_origins.iter().enumerate() {
            if origin.trim().is_empty() {
                errors.push(format!("allowed_ws_origins[{}] must not be empty", i));
            }
        }

        // DNS override
        if let Some(ref dns) = self.dns_override {
            if let Err(e) = validate_string_field("dns_override", dns, MAX_BACKEND_HOST_LENGTH) {
                errors.push(e);
            }
            match dns.parse::<std::net::IpAddr>() {
                Ok(override_ip) => {
                    // reqwest/hyper-util skips custom DNS resolution for URL
                    // hosts that parse as IP literals. Direct H2/H3 connectors
                    // resolve independently, but an HTTP-family proxy may fall
                    // back to reqwest, so reject a statically known direct
                    // target that would bypass a different override.
                    if !is_stream_proxy
                        && self.upstream_id.is_none()
                        && let Some(target_ip) = egress_literal_ip(&self.backend_host)
                        && target_ip != override_ip
                    {
                        errors.push(format!(
                            "`dns_override` IP {override_ip:?} differs from literal `backend_host` \
                             IP {target_ip:?}; reqwest cannot apply DNS overrides to literal \
                             targets",
                            override_ip = override_ip.to_string(),
                            target_ip = target_ip.to_string(),
                        ));
                    }
                }
                Err(_) => {
                    errors.push("dns_override must be a valid IPv4 or IPv6 address".to_string());
                }
            }
        }

        // Circuit breaker config
        if let Some(ref cb) = self.circuit_breaker
            && let Err(cb_errors) = cb.validate_fields()
        {
            for e in cb_errors {
                errors.push(nest_field_diagnostic("circuit_breaker", &e));
            }
        }

        // Retry config
        if let Some(ref retry) = self.retry
            && let Err(retry_errors) = retry.validate_fields()
        {
            for e in retry_errors {
                errors.push(nest_field_diagnostic("retry", &e));
            }
        }

        if is_stream_proxy && self.response_body_mode != ResponseBodyMode::Stream {
            errors.push("Stream proxies (TCP/UDP) must use response_body_mode 'stream'".into());
        }

        if is_stream_proxy && !self.websocket_permessage_deflate.is_strip() {
            errors.push(
                "Stream proxies (TCP/UDP) carry no WebSocket upgrade; \
                 `websocket_permessage_deflate` must be 'strip'"
                    .into(),
            );
        }

        if is_stream_proxy && self.allow_path_parameters {
            errors.push(
                "Stream proxies (TCP/UDP) have no request path; \
                 `allow_path_parameters` must be false"
                    .into(),
            );
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl Consumer {
    /// Normalize a credential value to a list of object entries.
    pub(crate) fn credential_entries_from_value(
        credential_value: &serde_json::Value,
    ) -> Vec<&serde_json::Value> {
        match credential_value {
            serde_json::Value::Array(arr) => arr.iter().filter(|v| v.is_object()).collect(),
            _ => vec![],
        }
    }

    /// Returns all credential entries for a given type.
    /// - `{"keyauth": [{"key": "abc"}, {"key": "def"}]}` → `vec![&{"key": "abc"}, &{"key": "def"}]`
    ///
    /// Called on cold paths (index build) and semi-hot paths (after O(1) consumer
    /// lookup, iterating 1-2 entries). Non-object array elements are filtered out.
    pub fn credential_entries(&self, cred_type: &str) -> Vec<&serde_json::Value> {
        match self.credentials.get(cred_type) {
            Some(credential_value) => Self::credential_entries_from_value(credential_value),
            _ => vec![],
        }
    }

    /// Returns true if the consumer has any credentials of the given type.
    pub fn has_credential(&self, cred_type: &str) -> bool {
        match self.credentials.get(cred_type) {
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.is_object()),
            _ => false,
        }
    }

    /// Normalize consumer fields to their canonical in-memory form.
    pub fn normalize_fields(&mut self) {
        if self
            .custom_id
            .as_ref()
            .is_some_and(|custom_id| custom_id.trim().is_empty())
        {
            self.custom_id = None;
        }
        if let Some(entries) = self
            .credentials
            .get_mut("mtls_auth")
            .and_then(serde_json::Value::as_array_mut)
        {
            for entry in entries {
                if let Some(object) = entry.as_object_mut()
                    && let Some(identity) = object
                        .get("identity")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .map(str::to_owned)
                {
                    object.insert("identity".to_string(), serde_json::Value::String(identity));
                }
            }
        }
    }

    /// Validate all fields of a consumer for correctness and safe lengths.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if let Err(error) = validate_resource_labels(&self.labels) {
            errors.push(error);
        }

        // Username
        if self.username.trim().is_empty() {
            errors.push("username must not be empty".to_string());
        }
        if let Err(e) = validate_string_field("username", &self.username, MAX_USERNAME_LENGTH) {
            errors.push(e);
        }
        // RFC 7617 §2 splits the decoded `user-id ":" password` at the FIRST
        // colon, so a colon-bearing user-id has no representation on the wire.
        // Such a consumer starts fine and then fails every Basic login, which
        // reads as a credential problem rather than an unusable configuration —
        // reject the combination at admission instead. Colons inside a password
        // remain valid, and a consumer without Basic credentials is unaffected.
        if self.username.contains(':') && self.has_credential("basicauth") {
            errors.push(
                "username must not contain ':' when the consumer has basicauth credentials \
                 — RFC 7617 Basic authentication cannot represent a colon in the user-id"
                    .to_string(),
            );
        }

        // Custom ID
        if let Some(ref cid) = self.custom_id
            && let Err(e) = validate_string_field("custom_id", cid, MAX_CUSTOM_ID_LENGTH)
        {
            errors.push(e);
        }

        // ACL groups
        if self.acl_groups.len() > MAX_ACL_GROUPS_PER_CONSUMER {
            errors.push(format!(
                "acl_groups must not have more than {} entries (got {})",
                MAX_ACL_GROUPS_PER_CONSUMER,
                self.acl_groups.len()
            ));
        }
        for (i, group) in self.acl_groups.iter().enumerate() {
            if group.trim().is_empty() {
                errors.push(format!("acl_groups[{}] must not be empty", i));
            }
            if let Err(e) = validate_string_field("acl_groups entry", group, MAX_ACL_GROUP_LENGTH) {
                errors.push(e);
            }
        }

        // Credentials total size
        let cred_json = serde_json::to_string(&self.credentials).unwrap_or_default();
        if cred_json.len() > MAX_CREDENTIALS_SIZE {
            errors.push(format!(
                "credentials JSON must not exceed {} bytes (got {})",
                MAX_CREDENTIALS_SIZE,
                cred_json.len()
            ));
        }

        // Credential array ceiling. Resolve once so a parse failure is reported
        // exactly once, and never judge an array against a silently-defaulted
        // limit (issue #6754).
        let credential_limit = match max_credentials_per_type() {
            Ok(limit) => Some(limit),
            Err(error) => {
                errors.push(error);
                None
            }
        };

        // Validate individual credential values.
        for (cred_type, cred_value) in &self.credentials {
            if let Err(e) = validate_credential_type_name(cred_type) {
                errors.push(e);
                // The per-entry checks below render the key bare inside a
                // `credentials.<type>[<n>]` path. Only a path-safe key (ASCII
                // letters, digits, `_`, `-`) may reach them (issue #7217).
                continue;
            }
            // Collect array entries to validate. Non-object elements are
            // rejected so operators cannot accidentally configure unusable
            // credentials.
            let objects: Vec<&serde_json::Map<String, serde_json::Value>> =
                if let Some(arr) = cred_value.as_array() {
                    if let Some(limit) = credential_limit
                        && arr.len() > limit
                    {
                        errors.push(format!(
                            "credentials.{} array must not exceed {} entries (got {})",
                            cred_type,
                            limit,
                            arr.len()
                        ));
                    }
                    if arr.is_empty() {
                        errors.push(format!(
                            "credentials.{} array must not be empty — remove the key instead",
                            cred_type
                        ));
                    }
                    for (i, elem) in arr.iter().enumerate() {
                        if !elem.is_object() {
                            errors.push(format!(
                                "credentials.{}[{}] must be a JSON object, got {}",
                                cred_type,
                                i,
                                elem_type_name(elem)
                            ));
                        }
                    }
                    arr.iter().filter_map(|v| v.as_object()).collect()
                } else {
                    errors.push(format!(
                        "credentials.{} must be an array of JSON objects",
                        cred_type
                    ));
                    vec![]
                };
            for (idx, obj) in objects.iter().enumerate() {
                let prefix = format!("credentials.{}[{}]", cred_type, idx);
                if cred_type == "mtls_auth" {
                    if obj.len() != 1 || !obj.contains_key("identity") {
                        errors.push(format!(
                            "{} must contain exactly one field named `identity`",
                            prefix
                        ));
                    }
                    match obj.get("identity") {
                        Some(serde_json::Value::String(identity))
                            if !identity.trim().is_empty() => {}
                        Some(serde_json::Value::String(_)) => {
                            errors.push(format!("{}.identity must not be empty", prefix));
                        }
                        Some(_) => errors.push(format!("{}.identity must be a string", prefix)),
                        None => {}
                    }
                }
                if cred_type == "hmac_auth" {
                    if obj.len() != 1 || !obj.contains_key("secret") {
                        errors.push(format!(
                            "{} must contain exactly one field named `secret`",
                            prefix
                        ));
                    }
                    match obj.get("secret") {
                        Some(serde_json::Value::String(secret)) => {
                            let strength = hmac_secret_strength(secret);
                            if strength < MIN_HMAC_SECRET_LENGTH {
                                errors.push(format!(
                                    "{}.secret must be at least {} non-whitespace characters (got {})",
                                    prefix, MIN_HMAC_SECRET_LENGTH, strength
                                ));
                            }
                        }
                        Some(_) => errors.push(format!("{}.secret must be a string", prefix)),
                        None => {}
                    }
                }
                if cred_type == "basicauth"
                    && let Some(error) = basic_auth_credential_error(obj)
                {
                    errors.push(format!("{} {}", prefix, error));
                }
                if cred_type == "jwt" {
                    if obj.len() != 1 || !obj.contains_key("secret") {
                        errors.push(format!(
                            "{} must contain exactly one field named `secret`",
                            prefix
                        ));
                    }
                    match obj.get("secret") {
                        Some(serde_json::Value::String(secret)) => {
                            // Whitespace does not count toward the floor, the
                            // same rule as hmac_auth secrets: an HS256 key is
                            // brute-forceable offline from one captured token.
                            let strength = hmac_secret_strength(secret);
                            if strength < MIN_JWT_SECRET_LENGTH {
                                errors.push(format!(
                                    "{}.secret must be at least {} non-whitespace characters (got {})",
                                    prefix, MIN_JWT_SECRET_LENGTH, strength
                                ));
                            }
                        }
                        Some(_) => errors.push(format!("{}.secret must be a string", prefix)),
                        None => {}
                    }
                }
                if cred_type == "keyauth" {
                    match obj.get("key") {
                        Some(serde_json::Value::String(key)) if key.trim().is_empty() => {
                            errors.push(format!("{}.key must not be empty", prefix));
                        }
                        Some(serde_json::Value::String(key)) => {
                            // Whitespace does not count toward the floor, the
                            // same rule as hmac_auth secrets.
                            let strength = hmac_secret_strength(key);
                            if strength < MIN_KEYAUTH_KEY_LENGTH {
                                errors.push(format!(
                                    "{}.key must be at least {} non-whitespace characters (got {})",
                                    prefix, MIN_KEYAUTH_KEY_LENGTH, strength
                                ));
                            }
                        }
                        Some(_) => errors.push(format!("{}.key must be a string", prefix)),
                        None => errors.push(format!("{}.key is required", prefix)),
                    }
                }
                // `[REDACTED]` is reserved: whole-Consumer update treats it as
                // the round-trip sentinel for a secret the ordinary response
                // never disclosed, so it must never be storable as a live
                // credential value. Rejecting it here covers create, batch,
                // restore, the dedicated credential endpoints, and any update
                // placeholder left unmatched by a stored entry.
                for &(known_type, field) in REDACTED_CREDENTIAL_SECRET_FIELDS {
                    if known_type != cred_type.as_str() {
                        continue;
                    }
                    let value = obj.get(field).and_then(serde_json::Value::as_str);
                    if value == Some(CREDENTIAL_REDACTION_PLACEHOLDER) {
                        errors.push(format!(
                            "{}.{} must not be the reserved redaction placeholder",
                            prefix, field
                        ));
                    }
                }
                for (key, val) in *obj {
                    if let Some(s) = val.as_str() {
                        let value_length = s.chars().count();
                        if value_length > MAX_CREDENTIAL_VALUE_LENGTH {
                            errors.push(format!(
                                "{}.{} must not exceed {} characters (got {})",
                                prefix, key, MAX_CREDENTIAL_VALUE_LENGTH, value_length
                            ));
                        }
                        if contains_control_chars(s) {
                            errors.push(format!(
                                "{}.{} must not contain control characters",
                                prefix, key
                            ));
                        }
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

fn record_consumer_identity<'a>(
    seen: &mut HashMap<&'a str, (&'a str, &'static str)>,
    duplicates: &mut Vec<String>,
    consumer_id: &'a str,
    field: &'static str,
    value: &'a str,
) {
    let Some(&(existing_id, existing_field)) = seen.get(value) else {
        seen.insert(value, (consumer_id, field));
        return;
    };

    if existing_id == consumer_id {
        return;
    }

    let message = match (field, existing_field) {
        ("id", "id") => format!(
            "Duplicate consumer id {:?} in consumer {:?} (conflicts with {:?})",
            value, consumer_id, existing_id
        ),
        ("username", "username") => format!(
            "Duplicate consumer username {:?} in consumer {:?} (conflicts with {:?})",
            value, consumer_id, existing_id
        ),
        ("custom_id", "custom_id") => format!(
            "Duplicate consumer custom_id {:?} in consumer {:?} (conflicts with {:?})",
            value, consumer_id, existing_id
        ),
        _ => format!(
            "Consumer {:?} {} {:?} collides with {} of consumer {:?} \
             — this will cause incorrect JWKS/JWT authentication",
            consumer_id, field, value, existing_field, existing_id
        ),
    };

    duplicates.push(message);
}

pub fn redact_consumer_credentials(consumer: &Consumer) -> Consumer {
    redact_consumer_credentials_with(consumer, &PlaceholderRendering)
}

/// [`redact_consumer_credentials`] with an explicit [`RedactionRendering`].
///
/// This is the one Consumer credential projection; the ordinary response and
/// audit forms call it with [`PlaceholderRendering`], and the read-only
/// configuration export calls it with a keyed-fingerprint renderer.
pub fn redact_consumer_credentials_with(
    consumer: &Consumer,
    rendering: &dyn RedactionRendering,
) -> Consumer {
    let mut redacted = consumer.clone();

    /// Object entries of one credential type, each with the index the
    /// projection emits it at. Non-object entries are dropped before indexing,
    /// and the legacy single-object form is index `0` (it is emitted as a
    /// one-element array), so the index always names the emitted position.
    fn entry_objects(
        credential_value: &serde_json::Value,
    ) -> Vec<(usize, &serde_json::Map<String, serde_json::Value>)> {
        match credential_value {
            serde_json::Value::Array(entries) => entries
                .iter()
                .filter_map(serde_json::Value::as_object)
                .enumerate()
                .collect(),
            serde_json::Value::Object(object) => vec![(0, object)],
            _ => Vec::new(),
        }
    }

    fn secret_placeholders(
        credential_value: &serde_json::Value,
        cred_type: &str,
        field: &str,
        rendering: &dyn RedactionRendering,
    ) -> Option<serde_json::Value> {
        let entries: Vec<_> = entry_objects(credential_value)
            .into_iter()
            .map(|(index, entry)| {
                let mut pointer = String::from("/credentials");
                push_json_pointer_segment(&mut pointer, cred_type);
                push_json_pointer_segment(&mut pointer, &index.to_string());
                push_json_pointer_segment(&mut pointer, field);
                let stored = entry.get(field).unwrap_or(&serde_json::Value::Null);
                let marker = serde_json::json!(CREDENTIAL_REDACTION_PLACEHOLDER);
                serde_json::json!({(field): rendering.render(&pointer, stored, marker)})
            })
            .collect();
        (!entries.is_empty()).then(|| serde_json::Value::Array(entries))
    }

    fn visible_mtls_identities(credential_value: &serde_json::Value) -> Option<serde_json::Value> {
        let entries: Vec<_> = entry_objects(credential_value)
            .into_iter()
            .filter_map(|(_, entry)| entry.get("identity").and_then(serde_json::Value::as_str))
            .filter(|identity| {
                !identity.trim().is_empty()
                    && identity.chars().count() <= MAX_CREDENTIAL_VALUE_LENGTH
                    && !contains_control_chars(identity)
            })
            .map(|identity| serde_json::json!({"identity": identity}))
            .collect();
        (!entries.is_empty()).then(|| serde_json::Value::Array(entries))
    }

    // Ordinary responses are a deliberately closed projection. Rebuild the
    // credential map from known, explicitly safe fields so legacy extra fields
    // and unknown/custom credential values cannot cross the management
    // boundary. Input, persistence, backup, and restore retain the original
    // credential map; this projection affects ordinary responses and audit
    // events only.
    redacted.credentials.clear();
    for &(cred_type, field) in REDACTED_CREDENTIAL_SECRET_FIELDS {
        if let Some(entries) = consumer
            .credentials
            .get(cred_type)
            .and_then(|value| secret_placeholders(value, cred_type, field, rendering))
        {
            redacted.credentials.insert(cred_type.to_string(), entries);
        }
    }
    if let Some(entries) = consumer
        .credentials
        .get("mtls_auth")
        .and_then(visible_mtls_identities)
    {
        redacted
            .credentials
            .insert("mtls_auth".to_string(), entries);
    }

    redacted
}

pub fn redact_consumer_credentials_for_audit(consumer: &Consumer) -> Consumer {
    let mut redacted = redact_consumer_credentials(consumer);
    if consumer.credentials.contains_key("basicauth") {
        // Audit events need to show that Basic credentials were present or
        // changed, but must not disclose values, entry fields, or even the
        // stored credential shape/cardinality. A single stable marker keeps
        // the mutation visible without creating a credential side channel.
        redacted.credentials.insert(
            "basicauth".to_string(),
            serde_json::json!(CREDENTIAL_REDACTION_PLACEHOLDER),
        );
    }
    redacted
}

/// Whether `entry` is exactly the redaction projection of one credential entry
/// of `cred_type`, i.e. a lone `field` set to
/// [`CREDENTIAL_REDACTION_PLACEHOLDER`].
fn is_redaction_placeholder_entry(entry: &serde_json::Value, field: &str) -> bool {
    entry.as_object().is_some_and(|object| {
        object.len() == 1
            && object.get(field).and_then(serde_json::Value::as_str)
                == Some(CREDENTIAL_REDACTION_PLACEHOLDER)
    })
}

/// Restores the credential state a whole-Consumer update cannot express.
///
/// Ordinary Consumer responses are a closed projection, so a read-modify-write
/// client that GETs a Consumer, edits a scalar field, and PUTs the body back
/// never sends the credential state it was not shown. Two rewrites are needed
/// so that flow stays non-destructive:
///
/// 1. A stored credential type the ordinary projection does not emit at all —
///    `basicauth`, every unknown/custom type, and an `mtls_auth` map whose
///    entries the projection all filtered out — is copied from `existing` when
///    the request omits it, because the client was never shown it. When an
///    `mtls_auth` projection contains only the visible subset of stored entries,
///    submitting that exact projection restores the original map too; an
///    actually edited value still replaces it. A type the projection does emit
///    is still deleted by omission, so that contract is unchanged. Explicit
///    removal of a hidden type uses
///    `DELETE /consumers/{id}/credentials/{cred_type}`, which is authoritative
///    for them.
/// 2. `keyauth`/`jwt`/`hmac_auth` entries submitted as the exact
///    [`CREDENTIAL_REDACTION_PLACEHOLDER`] projection are restored positionally
///    from the stored entry at the same index, so a round-tripped response
///    cannot overwrite a live API key or shared secret with the placeholder
///    string. Entries carrying real values are left untouched, so rotation
///    through this path still works.
///
/// Credential types the request does send are otherwise replaced wholesale, so
/// deleting a projected known type by omission keeps working.
pub fn preserve_response_hidden_consumer_credentials(updated: &mut Consumer, existing: &Consumer) {
    // Ask the projection itself which types a client could have seen, so this
    // stays correct by construction if the projection changes.
    let projected = redact_consumer_credentials(existing);
    for (cred_type, stored) in &existing.credentials {
        if !projected.credentials.contains_key(cred_type)
            && !updated.credentials.contains_key(cred_type)
        {
            updated
                .credentials
                .insert(cred_type.clone(), stored.clone());
        }
    }

    // mTLS identities are visible, but malformed legacy entries and every
    // non-identity field are filtered from the ordinary response. If the
    // submitted value is byte-for-byte the projection the server emitted,
    // restore the stored value so an unrelated Consumer edit cannot silently
    // delete that hidden state. Validation may then reject legacy-invalid data,
    // which is deliberately fail-closed; a caller that supplies any different
    // mTLS value is making an express replacement and keeps that value.
    let submitted_mtls_is_exact_projection = updated
        .credentials
        .get("mtls_auth")
        .zip(projected.credentials.get("mtls_auth"))
        .is_some_and(|(submitted, visible)| submitted == visible);
    if submitted_mtls_is_exact_projection
        && let Some(stored_mtls) = existing.credentials.get("mtls_auth")
    {
        updated
            .credentials
            .insert("mtls_auth".to_string(), stored_mtls.clone());
    }

    for &(cred_type, field) in REDACTED_CREDENTIAL_SECRET_FIELDS {
        // The projection emits one entry per stored entry, in order, for both
        // the array form and the legacy single-object form, so stored entries
        // are indexed the same way here.
        let stored_entries: Vec<&serde_json::Value> = match existing.credentials.get(cred_type) {
            Some(serde_json::Value::Array(entries)) => entries.iter().collect(),
            Some(entry @ serde_json::Value::Object(_)) => vec![entry],
            _ => continue,
        };
        let Some(submitted_entries) = updated
            .credentials
            .get_mut(cred_type)
            .and_then(serde_json::Value::as_array_mut)
        else {
            continue;
        };
        for (index, entry) in submitted_entries.iter_mut().enumerate() {
            if is_redaction_placeholder_entry(entry, field)
                && let Some(stored_entry) = stored_entries.get(index)
            {
                // Restoring an exactly-one-field type verbatim would reintroduce
                // legacy selectors such as a `jwt` `algorithm`, which the
                // current contract rejects, so an unrelated Consumer edit would
                // fail on data the client was never shown. Restore the canonical
                // field only — the same value the runtime uses and the same
                // shape `GET /backup` exports. Types without a single-field rule
                // (`keyauth`) keep every stored field.
                *entry = match single_credential_field(cred_type) {
                    Some(canonical_field) => {
                        canonical_single_field_entry(stored_entry, canonical_field)
                    }
                    None => (*stored_entry).clone(),
                };
            }
        }
    }
}

/// Canonicalizes a Consumer for `GET /backup` export.
///
/// Backups carry unredacted stored credentials so `POST /restore` can recreate
/// them faithfully. Exactly-one-field credential types — `jwt` and `hmac_auth`
/// (`secret`) and `mtls_auth` (`identity`) — can still hold rows written before
/// that contract was enforced, carrying ignored extra fields such as a `jwt`
/// `algorithm`, which restore now rejects. Reducing those entries to their
/// canonical field keeps a backup taken from a deployed database restorable,
/// which is also the shape `ConsumerBackup` already documents.
///
/// `POST /restore` also requires every credential value to be an array of
/// objects, so a value still stored in the legacy single-object form is wrapped
/// in a one-element array here rather than exported in a shape restore rejects.
///
/// The rewrite is deliberately narrow: it never mutates the stored Consumer,
/// keeps every rotation entry in order, leaves entries without a string value at
/// the canonical field untouched so genuinely unrepresentable data surfaces at
/// restore instead of being silently dropped, and copies every credential type
/// without a single-field rule — `basicauth`, `keyauth`, and unknown/custom
/// maps — through with its fields intact.
pub fn canonicalize_consumer_credentials_for_backup(consumer: &Consumer) -> Consumer {
    let mut canonical = consumer.clone();
    for (cred_type, value) in canonical.credentials.iter_mut() {
        if value.is_object() {
            let legacy_single_entry = value.clone();
            *value = serde_json::Value::Array(vec![legacy_single_entry]);
        }
        let Some(field) = single_credential_field(cred_type) else {
            continue;
        };
        if let serde_json::Value::Array(entries) = value {
            for entry in entries.iter_mut() {
                *entry = canonical_single_field_entry(entry, field);
            }
        }
    }
    canonical
}

pub(crate) fn hash_consumer_secrets(
    consumer: &mut Consumer,
) -> Result<(), BasicAuthCredentialPreparationError> {
    if let Some(credentials) = consumer.credentials.get_mut("basicauth") {
        hash_credential_passwords(credentials)?;
    }

    Ok(())
}

fn hash_basic_auth_password(password: &str) -> Result<String, BasicAuthCredentialPreparationError> {
    let secret = crate::config::conf_file::resolve_ferrum_var("FERRUM_BASIC_AUTH_HMAC_SECRET");
    hash_basic_auth_password_with_secret(password, secret.as_deref())
}

pub(crate) fn hash_basic_auth_password_with_secret(
    password: &str,
    secret: Option<&str>,
) -> Result<String, BasicAuthCredentialPreparationError> {
    use crate::fips::approved::HmacSha256;

    let secret = secret.ok_or_else(|| {
        BasicAuthCredentialPreparationError::ServerConfiguration(
            "FERRUM_BASIC_AUTH_HMAC_SECRET must be set to hash Basic-auth passwords".to_string(),
        )
    })?;
    validate_basic_auth_hmac_secret(secret)
        .map_err(BasicAuthCredentialPreparationError::ServerConfiguration)?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|error| {
        BasicAuthCredentialPreparationError::ServerConfiguration(format!(
            "Failed to create HMAC instance: {error}"
        ))
    })?;
    mac.update(password.as_bytes());
    let hash = hex::encode(mac.finalize().into_bytes());
    Ok(format!("hmac_sha256:{}", hash))
}

pub(crate) fn hash_credential_passwords(
    cred: &mut serde_json::Value,
) -> Result<(), BasicAuthCredentialPreparationError> {
    fn prepare_entry(
        entry: &mut serde_json::Value,
    ) -> Result<(), BasicAuthCredentialPreparationError> {
        let object = entry.as_object().ok_or_else(|| {
            BasicAuthCredentialPreparationError::InvalidCredential(
                "Basic-auth credential entry must be a JSON object".to_string(),
            )
        })?;
        if let Some(error) = basic_auth_credential_error(object) {
            return Err(BasicAuthCredentialPreparationError::InvalidCredential(
                format!("Basic-auth credential entry {error}"),
            ));
        }
        let Some(password) = object.get("password").and_then(serde_json::Value::as_str) else {
            return Ok(());
        };
        let hash = hash_basic_auth_password(password)?;
        let object = entry.as_object_mut().ok_or_else(|| {
            BasicAuthCredentialPreparationError::InvalidCredential(
                "Basic-auth credential entry must be a JSON object".to_string(),
            )
        })?;
        object.remove("password");
        object.insert("password_hash".to_string(), serde_json::json!(hash));
        Ok(())
    }

    match cred {
        serde_json::Value::Array(entries) => {
            for entry in entries {
                prepare_entry(entry)?;
            }
        }
        serde_json::Value::Object(_) => prepare_entry(cred)?,
        _ => {
            return Err(BasicAuthCredentialPreparationError::InvalidCredential(
                "Basic-auth credentials must be an object or array".to_string(),
            ));
        }
    }

    Ok(())
}

impl Upstream {
    /// Whether a DestinationRule the control plane refused closed this
    /// upstream: no target may be selected, for TLS or for plaintext. The name
    /// in the allow-list tells it from the other refusals, which close backend
    /// TLS only.
    pub(crate) fn refuses_every_connection(&self) -> bool {
        self.backend_tls_refused
            && matches!(
                self.backend_tls_san_allow_list.as_slice(),
                [name] if name == crate::modes::mesh::config::REFUSED_CLIENT_TLS_SERVER_NAME
            )
    }

    /// Screen this upstream's literal-IP target hosts against the backend
    /// egress policy. Hostname targets are screened at DNS-resolution time.
    /// Returns prefix-free messages so each caller can attribute them.
    ///
    /// Uses the canonical-literal-only [`stream_literal_ip`] rather than the
    /// URL-canonicalizing [`egress_literal_ip`]: an upstream can be referenced by
    /// stream (`tcp`/`udp`) proxies whose dial path resolves a numeric name like
    /// `111` through DNS, so URL-canonicalizing it here would wrongly reject a
    /// legitimate stream target at admission. URL-style IPv4 spellings on an
    /// HTTP-family target are still blocked at dispatch by the request-path
    /// `denied_literal_backend_ip` screen (which uses `egress_literal_ip` on the
    /// resolved target), so this admission scope does not weaken HTTP egress.
    pub fn validate_backend_egress_ips(
        &self,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for (i, target) in self.targets.iter().enumerate() {
            if let Some(ip) = stream_literal_ip(&target.host)
                && let Some(reason) = backend_allow_ips.deny_reason(&ip)
            {
                errors.push(format!(
                    "`targets[{i}].host` IP {ip:?} denied by backend egress policy: {reason}",
                    ip = ip.to_string(),
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Normalize upstream fields to their canonical in-memory form.
    pub fn normalize_fields(&mut self) {
        // RFC 1035: DNS names are case-insensitive. Normalize target hosts so
        // downstream consumers (DNS cache, health check keys, LB keys) never
        // create duplicate entries for mixed-case variants of the same hostname.
        for target in &mut self.targets {
            target.host = target.host.to_ascii_lowercase();
        }
        if let Some(sni) = &mut self.backend_tls_sni {
            *sni = sni.to_ascii_lowercase();
        }
        for san in &mut self.backend_tls_san_allow_list {
            normalize_backend_tls_san_allow_list_entry(san);
        }
        for override_config in self.port_overrides.values_mut() {
            if let Some(tls) = &mut override_config.tls {
                tls.normalize_fields();
            }
        }
    }

    /// Validate all fields of an upstream for correctness and safe lengths.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        self.validate_fields_inner(true)
    }

    /// [`Self::validate_fields`] without the checks that depend on this node
    /// (issue #7858): a `pkcs11://` client key's module is not resolved, and
    /// of the backend TLS sources only inline PEM is parsed (no file,
    /// provider or managed source is loaded, no validity date is checked).
    pub fn validate_fields_without_node_local_material(&self) -> Result<(), Vec<String>> {
        let mut errors = match self.validate_fields_inner(false) {
            Ok(()) => Vec::new(),
            Err(errors) => errors,
        };
        validate_inline_backend_tls_material(
            self.backend_tls_client_cert_path.as_deref(),
            self.backend_tls_client_key_path.as_deref(),
            self.backend_tls_server_ca_cert_path.as_deref(),
            &mut errors,
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn validate_fields_inner(&self, node_policy: bool) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if let Err(error) = validate_resource_labels(&self.labels) {
            errors.push(error);
        }

        if self.targets.is_empty() && self.service_discovery.is_none() {
            errors.push("must have at least one target or service_discovery".to_string());
        }

        // Name
        if let Some(ref name) = self.name
            && let Err(e) = validate_string_field("name", name, MAX_NAME_LENGTH)
        {
            errors.push(e);
        }

        // Validate hash_on format and the header/cookie name that reaches the
        // request and Set-Cookie boundaries.
        if let Some(ref hash_on) = self.hash_on {
            validate_hash_on_field("hash_on", hash_on, &mut errors);
        }

        // hash_on_cookie_config
        if let Some(ref cc) = self.hash_on_cookie_config {
            if let Err(e) = validate_string_field(
                "hash_on_cookie_config.path",
                &cc.path,
                MAX_COOKIE_PATH_LENGTH,
            ) {
                errors.push(e);
            } else if !valid_hash_on_cookie_path(&cc.path) {
                errors.push(
                    "hash_on_cookie_config.path must start with '/' and must not contain control bytes or ';'"
                        .to_string(),
                );
            }
            if let Some(ref domain) = cc.domain {
                if let Err(e) = validate_string_field(
                    "hash_on_cookie_config.domain",
                    domain,
                    MAX_COOKIE_DOMAIN_LENGTH,
                ) {
                    errors.push(e);
                } else if !valid_hash_on_cookie_domain(domain) {
                    errors.push(
                        "hash_on_cookie_config.domain must be a valid ASCII domain name"
                            .to_string(),
                    );
                }
            }
            if let Some(ref same_site) = cc.same_site
                && !["Strict", "Lax", "None"].contains(&same_site.as_str())
            {
                errors.push(
                    "hash_on_cookie_config.same_site must be 'Strict', 'Lax', or 'None'"
                        .to_string(),
                );
            }
            if cc.ttl_seconds > MAX_TIMEOUT_SECONDS {
                errors.push(format!(
                    "`hash_on_cookie_config.ttl_seconds` must not exceed {} (got \"{}\")",
                    MAX_TIMEOUT_SECONDS, cc.ttl_seconds
                ));
            }
        }

        // Target count limit
        if self.targets.len() > MAX_TARGETS_PER_UPSTREAM {
            errors.push(format!(
                "targets must not have more than {} entries (got {})",
                MAX_TARGETS_PER_UPSTREAM,
                self.targets.len()
            ));
        }

        // NOTE: rejection of mesh-PROJECTED fields that an operator must not set
        // directly (`port_overrides`, `source_locality`, `source_labels`,
        // `locality_lb_strict`, `locality_lb_setting`, and the mesh-only fields
        // nested under `subsets[].traffic_policy`) lives in
        // [`Upstream::validate_operator_provided_fields`], NOT here. The rejection
        // belongs on every OPERATOR-PROVIDED load (admin write/admission AND the
        // file-mode loader, via [`GatewayConfig::validate_operator_provided_fields`])
        // but must NOT fire on the mesh slice-apply path, which legitimately
        // PROJECTS those fields. `validate_fields` runs on the mesh slice-prep path
        // too (it materializes upstreams carrying these fields), so putting the
        // rejection here would make every mesh reload / remote-endpoint update emit
        // a false "misconfigured" error. Operator entry points therefore call
        // `validate_operator_provided_fields` explicitly in addition to
        // `validate_fields`; the mesh slice-prep path never does.

        // Validate individual targets
        for (i, target) in self.targets.iter().enumerate() {
            if let Err(e) = validate_string_field(
                &format!("targets[{}].host", i),
                &target.host,
                MAX_BACKEND_HOST_LENGTH,
            ) {
                errors.push(e);
            }
            if target.host.is_empty() {
                errors.push(format!("targets[{}].host must not be empty", i));
            }
            if target.port == 0 {
                errors.push(format!("targets[{}].port must be greater than 0", i));
            }
            if target.weight == 0 || target.weight > MAX_TARGET_WEIGHT {
                errors.push(format!(
                    "`targets[{}].weight` must be between 1 and {} (got \"{}\")",
                    i, MAX_TARGET_WEIGHT, target.weight
                ));
            }
            // Tag limits
            if target.tags.len() > MAX_TAGS_PER_TARGET {
                errors.push(format!(
                    "targets[{}].tags must not have more than {} entries (got {})",
                    i,
                    MAX_TAGS_PER_TARGET,
                    target.tags.len()
                ));
            }
            for (key, val) in &target.tags {
                if key.len() > MAX_TAG_LENGTH {
                    errors.push(format!(
                        "targets[{}].tags key must not exceed {} bytes (UTF-8)",
                        i, MAX_TAG_LENGTH
                    ));
                }
                if val.len() > MAX_TAG_LENGTH {
                    errors.push(format!(
                        "targets[{}].tags value must not exceed {} bytes (UTF-8)",
                        i, MAX_TAG_LENGTH
                    ));
                }
            }
            // Target path
            if let Some(ref path) = target.path
                && let Err(e) = validate_string_field(
                    &format!("targets[{}].path", i),
                    path,
                    MAX_BACKEND_PATH_LENGTH,
                )
            {
                errors.push(e);
            }
            // Target locality — Istio-style `region/zone/subzone`. Validate the
            // length cap and parse it through `LocalityPreference::parse` so
            // operators get a clear 400 instead of a silent rank-3 fallback in
            // the load balancer.
            if let Some(ref locality) = target.locality {
                if let Err(e) = validate_string_field(
                    &format!("targets[{}].locality", i),
                    locality,
                    MAX_LOCALITY_LENGTH,
                ) {
                    errors.push(e);
                }
                if LocalityPreference::parse(locality).is_none() {
                    errors.push(format!(
                        "`targets[{}].locality` {:?} is not a valid \
                         region[/zone[/subzone]] string",
                        i, locality
                    ));
                }
            }
        }

        // Health check config
        if let Some(ref hc) = self.health_checks
            && let Err(hc_errors) = hc.validate_fields()
        {
            for e in hc_errors {
                errors.push(nest_field_diagnostic("health_checks", &e));
            }
        }

        // Service discovery config
        if let Some(ref sd) = self.service_discovery
            && let Err(sd_errors) = sd.validate_fields(&self.namespace)
        {
            for e in sd_errors {
                errors.push(nest_field_diagnostic("service_discovery", &e));
            }
        }

        // Subset definitions
        if let Some(ref subsets) = self.subsets {
            if subsets.is_empty() {
                errors.push(
                    "subsets must not be empty — omit the field when no subsets are defined"
                        .to_string(),
                );
            }
            if subsets.len() > MAX_SUBSETS_PER_UPSTREAM {
                errors.push(format!(
                    "subsets must not have more than {} entries (got {})",
                    MAX_SUBSETS_PER_UPSTREAM,
                    subsets.len()
                ));
            }
            let mut seen_names = HashSet::new();
            for (i, subset) in subsets.iter().enumerate() {
                if subset.name.trim().is_empty() {
                    errors.push(format!("subsets[{}].name must not be empty", i));
                }
                if let Err(e) =
                    validate_string_field("subsets.name", &subset.name, MAX_SUBSET_NAME_LENGTH)
                {
                    errors.push(nest_field_diagnostic(&format!("subsets[{}]", i), &e));
                }
                if !seen_names.insert(&subset.name) {
                    errors.push(format!(
                        "`subsets[{}].name` {:?} is a duplicate — subset names must be unique \
                         within an upstream",
                        i, subset.name
                    ));
                }
                if subset.labels.is_empty() {
                    errors.push(format!(
                        "subsets[{}].labels must not be empty — a subset must select at least one label",
                        i
                    ));
                }
                for (key, val) in &subset.labels {
                    if key.len() > MAX_TAG_LENGTH {
                        errors.push(format!(
                            "subsets[{}].labels key must not exceed {} bytes (UTF-8)",
                            i, MAX_TAG_LENGTH
                        ));
                    }
                    if val.len() > MAX_TAG_LENGTH {
                        errors.push(format!(
                            "subsets[{}].labels value must not exceed {} bytes (UTF-8)",
                            i, MAX_TAG_LENGTH
                        ));
                    }
                }
                if let Some(hash_on) = subset
                    .traffic_policy
                    .as_ref()
                    .and_then(|policy| policy.hash_on.as_ref())
                {
                    validate_hash_on_field(
                        &format!("subsets[{i}].traffic_policy.hash_on"),
                        hash_on,
                        &mut errors,
                    );
                }
            }
        }

        // Backend TLS material source lengths
        if let Some(ref path) = self.backend_tls_client_cert_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_client_cert_path",
                path,
                crate::tls::source::MaterialKind::Cert,
                node_policy,
            )
        {
            errors.push(e);
        }
        if let Some(ref path) = self.backend_tls_client_key_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_client_key_path",
                path,
                crate::tls::source::MaterialKind::Key,
                node_policy,
            )
        {
            errors.push(e);
        }
        if let Some(ref path) = self.backend_tls_server_ca_cert_path
            && let Err(e) = validate_tls_material_source_field_with_node_policy(
                "backend_tls_server_ca_cert_path",
                path,
                crate::tls::source::MaterialKind::CaBundle,
                node_policy,
            )
        {
            errors.push(e);
        }
        if let Some(e) = validate_system_trust_roots_verify_pairing(
            "backend_tls_server_ca_cert_path",
            "backend_tls_verify_server_cert",
            self.backend_tls_server_ca_cert_path.as_deref(),
            self.backend_tls_verify_server_cert,
        ) {
            errors.push(e);
        }
        if let Some(ref sni) = self.backend_tls_sni
            && let Err(e) = validate_backend_tls_sni(sni)
        {
            errors.push(e);
        }
        if self.backend_tls_san_allow_list.len() > MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES {
            errors.push(format!(
                "backend_tls_san_allow_list must not have more than {} entries (got {})",
                MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES,
                self.backend_tls_san_allow_list.len()
            ));
        }
        for (i, san) in self.backend_tls_san_allow_list.iter().enumerate() {
            if let Err(e) = validate_backend_tls_san_allow_list_entry(san) {
                errors.push(nest_field_diagnostic(
                    &format!("backend_tls_san_allow_list[{}]", i),
                    &e,
                ));
            }
        }

        // TLS cert/key pairing: both must be set or neither
        match (
            &self.backend_tls_client_cert_path,
            &self.backend_tls_client_key_path,
        ) {
            (Some(_), None) => {
                errors.push(
                    "backend_tls_client_cert_path is set but backend_tls_client_key_path is missing — both must be configured together".to_string(),
                );
            }
            (None, Some(_)) => {
                errors.push(
                    "backend_tls_client_key_path is set but backend_tls_client_cert_path is missing — both must be configured together".to_string(),
                );
            }
            _ => {}
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Reject mesh-PROJECTED fields that an OPERATOR must not set directly.
    ///
    /// Reserved `mesh.*` target tags, reserved `ferrum.srv.*` target tags and
    /// subset labels, `port_overrides`, `source_locality`,
    /// `source_labels`, `locality_lb_strict`, `locality_lb_setting`, and the
    /// mesh-derived fields nested under `subsets[].traffic_policy` are
    /// all populated by the mesh slice-apply layer (from DestinationRules / the
    /// workload locality / labels / `FERRUM_MESH_LOCALITY_LB_STRICT`), NOT by operators.
    /// The top-level projected fields are not persisted by the SQL / MongoDB
    /// schemas. The nested fields can round-trip inside the persisted `subsets`
    /// JSON, but their effective runtime state is materialized only while applying
    /// a mesh DestinationRule; accepting them from an admin/file config would
    /// therefore advertise policy that those entry points never apply. The
    /// canonical surface for each is named in its message.
    ///
    /// This applies to **every operator-PROVIDED config load** — the admin write /
    /// admission path AND the file-mode loader — and is deliberately SEPARATE from
    /// [`Upstream::validate_fields`]: `validate_fields` also runs on the mesh
    /// slice-apply path (which legitimately PROJECTS these fields), where rejecting
    /// them would emit a false "misconfigured" error on every mesh reload /
    /// remote-endpoint update. Operator entry points therefore call this in
    /// addition to `validate_fields`; the mesh slice-prep path never does.
    /// See [`GatewayConfig::validate_operator_provided_fields`] for the config-wide
    /// wrapper the file loader uses.
    /// Warn on a config load when a stored upstream has a target `path` that
    /// admission now refuses (issue #7678). One warning per upstream, naming
    /// the first affected target and the count; database, CP and DP loads keep
    /// loading the row, and the next Admin API write to this upstream is
    /// refused until every such path is fixed. Returns whether it warned. The
    /// path values are never logged: a query string can carry a token.
    pub fn warn_stored_target_paths_not_a_prefix(&self) -> bool {
        let mut affected = self.targets.iter().enumerate().filter(|(_, target)| {
            target
                .path
                .as_deref()
                .is_some_and(|path| !is_backend_path_prefix(path))
        });
        let Some((first_index, _)) = affected.next() else {
            return false;
        };
        let affected_targets = 1 + affected.count();
        let field = format!("targets[{first_index}].path");
        tracing::warn!(
            upstream_id = ?self.id,
            namespace = ?self.namespace,
            field = %field,
            affected_targets,
            "stored upstream target `path` contains `?`, `#` or whitespace, which is not a \
             path prefix (issue #7678); the stored value is still loaded, but the next Admin \
             API write to this upstream is refused until every such target `path` is fixed, \
             and file-mode loads, restore and `ferrum-edge validate` refuse it"
        );
        true
    }

    pub fn validate_operator_provided_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        for (target_index, target) in self.targets.iter().enumerate() {
            if let Some(error) = target.path.as_deref().and_then(|path| {
                backend_path_prefix_error(&format!("targets[{target_index}].path"), path)
            }) {
                errors.push(error);
            }
            if target.tags.keys().any(|key| key.starts_with("mesh.")) {
                errors.push(format!(
                    "targets[{target_index}].tags contains a key in the reserved mesh.* namespace \
                     and cannot be set directly via operator-provided config"
                ));
            }
            // Issue #4291: `ferrum.srv.*` carries the internal RFC 2782 SRV
            // priority-tier contract between the DNS-SD discoverer and the load
            // balancer's candidate filter. Accepting one from operator config
            // would let a static target claim (or shadow) a DNS tier it was
            // never published in.
            if target
                .tags
                .keys()
                .any(|key| key.starts_with(crate::service_discovery::RESERVED_SRV_TAG_PREFIX))
            {
                errors.push(format!(
                    "targets[{target_index}].tags contains a key in the reserved {prefix}* \
                     namespace (RFC 2782 SRV discovery metadata) and cannot be set directly via \
                     operator-provided config",
                    prefix = crate::service_discovery::RESERVED_SRV_TAG_PREFIX
                ));
            }
        }

        for (subset_index, subset) in self.subsets.iter().flatten().enumerate() {
            if subset
                .labels
                .keys()
                .any(|key| key.starts_with(crate::service_discovery::RESERVED_SRV_TAG_PREFIX))
            {
                errors.push(format!(
                    "subsets[{subset_index}].labels selects on the reserved {prefix}* namespace \
                     (RFC 2782 SRV discovery metadata), which is internal load-balancer state \
                     and not an addressable subset selector",
                    prefix = crate::service_discovery::RESERVED_SRV_TAG_PREFIX
                ));
            }
        }

        if !self.port_overrides.is_empty() {
            errors.push(
                "port_overrides is populated by mesh DestinationRule \
                 portLevelSettings and cannot be set directly via the admin \
                 API — express per-port traffic policy as a DestinationRule"
                    .to_string(),
            );
        }

        if self.source_locality.is_some() {
            errors.push(
                "source_locality is projected from the mesh workload's \
                 locality and cannot be set directly via the admin API — \
                 set it on the Workload / pod topology labels instead"
                    .to_string(),
            );
        }

        if !self.source_labels.is_empty() {
            errors.push(
                "source_labels is projected from authoritative mesh slice \
                 labels (plus unambiguous derived topology metadata) and \
                 cannot be set directly via the admin API — set \
                 FERRUM_MESH_WORKLOAD_LABELS / workload labels instead"
                    .to_string(),
            );
        }

        if self.locality_lb_strict {
            errors.push(
                "locality_lb_strict is projected from the \
                 FERRUM_MESH_LOCALITY_LB_STRICT environment flag and cannot be \
                 set directly via the admin API — set the env var instead"
                    .to_string(),
            );
        }

        if self.locality_lb_setting.is_some() {
            errors.push(
                "locality_lb_setting is projected from a mesh \
                 DestinationRule's trafficPolicy.localityLbSetting and \
                 cannot be set directly via the admin API — express \
                 weighted distribute, failover, or failoverPriority via a \
                 DestinationRule"
                    .to_string(),
            );
        }

        if let Some(subsets) = self.subsets.as_ref() {
            for (index, subset) in subsets.iter().enumerate() {
                let Some(policy) = subset.traffic_policy.as_ref() else {
                    continue;
                };
                let field_prefix =
                    format!("subsets[{index}].traffic_policy (subset {:?})", subset.name);

                if policy.tls.is_some() {
                    errors.push(format!(
                        "{field_prefix}.tls is projected from a mesh DestinationRule and cannot \
                         be set directly via the admin API — express subset TLS policy as a \
                         DestinationRule"
                    ));
                }
                if policy.connect_timeout_ms.is_some() {
                    errors.push(format!(
                        "{field_prefix}.connect_timeout_ms is projected from a mesh \
                         DestinationRule and cannot be set directly via the admin API — express \
                         subset connection-pool policy as a DestinationRule"
                    ));
                }
                for (field, configured) in [
                    ("h2_upgrade_policy", policy.h2_upgrade_policy.is_some()),
                    ("max_retries", policy.max_retries.is_some()),
                    (
                        "http1_max_pending_requests",
                        policy.http1_max_pending_requests.is_some(),
                    ),
                    (
                        "http_idle_timeout_ms",
                        policy.http_idle_timeout_ms.is_some(),
                    ),
                    ("http2_max_requests", policy.http2_max_requests.is_some()),
                    (
                        "h2_max_concurrent_streams",
                        policy.h2_max_concurrent_streams.is_some(),
                    ),
                ] {
                    if configured {
                        errors.push(format!(
                            "{field_prefix}.{field} is projected from a mesh DestinationRule and cannot be set directly via the admin API — express subset HTTP connection-pool policy as a DestinationRule"
                        ));
                    }
                }
                if policy.passive_health_check.is_some() {
                    errors.push(format!(
                        "{field_prefix}.passive_health_check is projected from a mesh \
                         DestinationRule and cannot be set directly via the admin API — express \
                         subset outlier-detection policy as a DestinationRule"
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate fields with a shared TLS path cache and cert expiry checking.
    pub fn validate_fields_with_cache(
        &self,
        validated_tls_paths: &mut HashSet<String>,
        cert_expiry_warning_days: u64,
    ) -> Result<(), Vec<String>> {
        let mut errors = match self.validate_fields() {
            Ok(()) => Vec::new(),
            Err(errs) => errs,
        };

        // TLS file content validation with deduplication.
        if let Some(ref path) = self.backend_tls_client_cert_path {
            let cache_key = tls_validation_cache_key(crate::tls::source::MaterialKind::Cert, path);
            let already_validated = validated_tls_paths.contains(&cache_key);
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::Cert)
            {
                if let Err(e) = validate_pem_cert_file("backend_tls_client_cert_path", path) {
                    errors.push(e);
                } else if let Err(e) = crate::tls::check_cert_expiry_for_validation(
                    path,
                    crate::tls::source::MaterialKind::Cert,
                    "backend_tls_client_cert_path",
                    cert_expiry_warning_days,
                ) {
                    errors.push(e);
                } else {
                    validated_tls_paths.insert(cache_key);
                }
            }
        }
        if let Some(ref path) = self.backend_tls_client_key_path {
            let cache_key = tls_validation_cache_key(crate::tls::source::MaterialKind::Key, path);
            let already_validated = validated_tls_paths.contains(&cache_key);
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::Key)
            {
                if let Err(e) = validate_pem_key_file("backend_tls_client_key_path", path) {
                    errors.push(e);
                } else {
                    validated_tls_paths.insert(cache_key);
                }
            }
        }
        if let Some(ref path) = self.backend_tls_server_ca_cert_path {
            let cache_key =
                tls_validation_cache_key(crate::tls::source::MaterialKind::CaBundle, path);
            let already_validated = validated_tls_paths.contains(&cache_key);
            if !already_validated
                && tls_source_selectors_match(path, crate::tls::source::MaterialKind::CaBundle)
            {
                if let Err(e) = validate_pem_ca_file("backend_tls_server_ca_cert_path", path) {
                    errors.push(e);
                } else if let Err(e) = crate::tls::check_cert_expiry_for_validation(
                    path,
                    crate::tls::source::MaterialKind::CaBundle,
                    "backend_tls_server_ca_cert_path",
                    cert_expiry_warning_days,
                ) {
                    errors.push(e);
                } else {
                    validated_tls_paths.insert(cache_key);
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

pub(crate) fn validate_backend_tls_sni(sni: &str) -> Result<(), String> {
    validate_string_field("backend_tls_sni", sni, MAX_HOST_LENGTH)?;
    if sni.trim().is_empty() {
        return Err("backend_tls_sni must not be empty".to_string());
    }
    if sni.trim() != sni {
        return Err("backend_tls_sni must not have leading or trailing whitespace".to_string());
    }
    if sni.contains('*') {
        return Err("backend_tls_sni must be an exact hostname, not a wildcard".to_string());
    }
    // RFC 6066 §3: the SNI host_name MUST NOT be an IP literal. validate_host_entry
    // accepts dotted-digit strings as hostnames, so we reject IP addresses explicitly here.
    if sni.parse::<std::net::IpAddr>().is_ok() {
        return Err(
            "backend_tls_sni must be a DNS hostname, not an IP address (RFC 6066 §3)".to_string(),
        );
    }
    validate_host_entry(&sni.to_ascii_lowercase())
        .map_err(|e| format!("backend_tls_sni is invalid: {}", e))
}

pub(crate) fn validate_backend_tls_san_allow_list_entry(san: &str) -> Result<(), String> {
    validate_string_field("entry", san, MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH)?;
    if san.trim().is_empty() {
        return Err("entry must not be empty".to_string());
    }
    if san.trim() != san {
        return Err("entry must not have leading or trailing whitespace".to_string());
    }
    if san.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let spiffe_rest = san.get(..9).and_then(|prefix| {
        if prefix.eq_ignore_ascii_case("spiffe://") {
            Some(&san[9..])
        } else {
            None
        }
    });
    if let Some(rest) = spiffe_rest {
        let has_path = rest
            .find('/')
            .is_some_and(|slash| slash > 0 && slash + 1 < rest.len());
        if !has_path || rest.contains(char::is_whitespace) {
            return Err("entry is invalid: SPIFFE URI must include a non-empty path after the trust domain (e.g. spiffe://domain/ns/default/sa/name)".to_string());
        }
        return Ok(());
    }
    if san.contains("://") {
        return Err("entry is invalid: URI SAN allow-list entries must be SPIFFE URIs".to_string());
    }
    if san.contains('*') {
        return Err("entry must be an exact DNS name, SPIFFE URI, or IP address".to_string());
    }
    validate_host_entry(&san.to_ascii_lowercase()).map_err(|e| format!("entry is invalid: {}", e))
}

pub(crate) fn normalize_backend_tls_san_allow_list_entry(san: &mut String) {
    if san
        .get(..9)
        .is_some_and(|s| s.eq_ignore_ascii_case("spiffe://"))
        || san.parse::<std::net::IpAddr>().is_ok()
    {
        return;
    }
    *san = san.to_ascii_lowercase();
}

/// The plugin whose `san_dns` mode makes mTLS identities case-insensitive.
pub(crate) const MTLS_DNS_IDENTITY_PLUGIN_NAME: &str = "mtls_auth";

impl PluginConfig {
    /// The proxy this config implies an association with: a `scope: proxy`
    /// config's `proxy_id` (issue #4611). Every persistence path that creates
    /// a plugin config must attach it to this proxy in the same write, because
    /// the runtime only applies configs the proxy lists in `plugins`.
    pub fn implied_proxy_association(&self) -> Option<&str> {
        match self.scope {
            PluginScope::Proxy => self.proxy_id.as_deref(),
            _ => None,
        }
    }

    /// Whether this is an enabled `mtls_auth` config that identifies Consumers
    /// by DNS SAN. [`GatewayConfig::has_effective_mtls_dns_identity_policy`] is
    /// false whenever no stored config satisfies this.
    pub(crate) fn is_mtls_dns_identity_policy(&self) -> bool {
        self.enabled
            && self.plugin_name == MTLS_DNS_IDENTITY_PLUGIN_NAME
            && self
                .config
                .get("cert_field")
                .and_then(|value| value.as_str())
                == Some("san_dns")
    }

    /// Normalize plugin config fields to their canonical in-memory form.
    pub fn normalize_fields(&mut self) {
        if self
            .proxy_id
            .as_ref()
            .is_some_and(|proxy_id| proxy_id.trim().is_empty())
        {
            self.proxy_id = None;
        }
    }

    /// Validate all fields of a plugin config for correctness and safe lengths.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if let Err(error) = validate_resource_labels(&self.labels) {
            errors.push(error);
        }

        // Plugin name length (should already be validated against known plugins,
        // but enforce a length limit as defense-in-depth)
        if self.plugin_name.trim().is_empty() {
            errors.push("plugin_name must not be empty".to_string());
        }
        if let Err(e) = validate_string_field("plugin_name", &self.plugin_name, MAX_NAME_LENGTH) {
            errors.push(e);
        }

        // The execution trigger is a generic per-instance field, so it is
        // compiled on the admin write path too — an unbounded regex or a
        // malformed CIDR must be a 400 before storage, never a reload failure.
        if let Some(trigger) = self.trigger.as_ref()
            && let Err(error) = trigger.validate()
        {
            errors.push(error);
        }

        match self.scope {
            PluginScope::Proxy => match self.proxy_id.as_deref() {
                Some(proxy_id) => {
                    if let Err(e) = validate_resource_id(proxy_id) {
                        errors.push(format!("proxy_id {}", e));
                    }
                }
                None => errors.push("scope `proxy` requires proxy_id".to_string()),
            },
            PluginScope::Global => {
                if self.proxy_id.is_some() {
                    errors.push("scope `global` must not have proxy_id".to_string());
                }
            }
            PluginScope::ProxyGroup => {
                if self.proxy_id.is_some() {
                    errors.push("scope `proxy_group` must not have proxy_id (associations are managed via proxy.plugins)".to_string());
                }
            }
        }

        // `transaction_log_schema` is process-global by design: it registers
        // named schemas into a single global registry, so a proxy / proxy_group
        // scope is meaningless. The runtime rejecting contract shared by database
        // full-loads and CP broadcasts (`GatewayConfig::validate_plugin_references`)
        // already rejects any non-global scope here; enforce the SAME invariant on
        // the admin write path so an operator write fails closed with a clear 4xx
        // at write time instead of admitting a document that every subsequent
        // full-config load then rejects (which flips the DB poll loop to
        // `db_available=false` and wedges the whole admin API read-only).
        if self.plugin_name == "transaction_log_schema" && self.scope != PluginScope::Global {
            errors.push(
                "transaction_log_schema must have scope `global` (it registers process-global named schemas)"
                    .to_string(),
            );
        }
        if self.plugin_name == "prometheus_metrics" && self.scope != PluginScope::Global {
            errors.push(
                "prometheus_metrics must have scope `global` (it owns one process-wide registry)"
                    .to_string(),
            );
        }
        if self.plugin_name == "openapi_validator" && self.scope != PluginScope::Proxy {
            errors.push(
                "openapi_validator must have scope `proxy` (its operation table describes one proxy's API)"
                    .to_string(),
            );
        }

        // Config JSON size. Generated OpenAPI configs embed resolved operation
        // schemas: the validator's operation table, and an `mcp_gateway` that
        // declares an OpenAPI bridge server (`servers.*.openapi`), share the
        // larger generated-config budget. Every other `mcp_gateway` keeps the
        // ordinary plugin budget.
        let config_json = serde_json::to_string(&self.config).unwrap_or_default();
        let generated_openapi_config = match self.plugin_name.as_str() {
            "openapi_validator" => true,
            "mcp_gateway" => {
                crate::plugins::mcp_openapi_bridge::config_declares_openapi_server(&self.config)
            }
            _ => false,
        };
        let max_config_size = if generated_openapi_config {
            MAX_OPENAPI_VALIDATOR_CONFIG_SIZE
        } else {
            MAX_PLUGIN_CONFIG_SIZE
        };
        if config_json.len() > max_config_size {
            errors.push(format!(
                "config JSON must not exceed {} bytes (got {})",
                max_config_size,
                config_json.len()
            ));
        }

        // Config JSON nesting depth
        let max_config_depth = if generated_openapi_config {
            MAX_OPENAPI_VALIDATOR_CONFIG_DEPTH
        } else {
            MAX_PLUGIN_CONFIG_DEPTH
        };
        if self.plugin_name == "body_validator"
            && let Some(map) = self.config.as_object()
        {
            // `json_schema` / `response_json_schema` are bounded by the
            // plugin's own documented schema audit (`MAX_SCHEMA_DEPTH`
            // levels), which runs at construction. Every other field keeps the
            // ordinary budget (issue #7670).
            use crate::plugins::body_validator::{JSON_SCHEMA_CONFIG_KEYS, MAX_SCHEMA_DEPTH};
            for (key, value) in map {
                let (depth, max_depth) = if JSON_SCHEMA_CONFIG_KEYS.contains(&key.as_str()) {
                    // The audit admits an (empty) container at schema depth
                    // `MAX_SCHEMA_DEPTH`, i.e. `MAX_SCHEMA_DEPTH + 1` container
                    // levels; the `config` object adds one more.
                    (json_depth(value) + 1, MAX_SCHEMA_DEPTH + 2)
                } else {
                    (json_depth(value) + 1, max_config_depth)
                };
                if depth > max_depth {
                    errors.push(format!(
                        "config JSON nesting depth must not exceed {max_depth} (in `{key}`)"
                    ));
                }
            }
        } else if json_depth(&self.config) > max_config_depth {
            errors.push(format!(
                "config JSON nesting depth must not exceed {}",
                max_config_depth
            ));
        }

        // Priority override range (0–10000 keeps plugins within sane ordering bands)
        if let Some(p) = self.priority_override
            && p > 10000
        {
            errors.push(format!(
                "`priority_override` must be between 0 and 10000 (got \"{}\")",
                p
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl CircuitBreakerConfig {
    /// Validate circuit breaker configuration fields.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if let Err(e) = validate_u32_range(
            "failure_threshold",
            self.failure_threshold,
            1,
            MAX_THRESHOLD,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_u32_range(
            "success_threshold",
            self.success_threshold,
            1,
            MAX_THRESHOLD,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_u64_range(
            "timeout_seconds",
            self.timeout_seconds,
            1,
            MAX_TIMEOUT_SECONDS,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_u32_range(
            "half_open_max_requests",
            self.half_open_max_requests,
            1,
            MAX_THRESHOLD,
        ) {
            errors.push(e);
        }
        if let Err(e) = validate_status_codes("failure_status_codes", &self.failure_status_codes) {
            errors.push(e);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl RetryConfig {
    /// Validate retry configuration fields.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if let Err(e) = validate_u32_range("max_retries", self.max_retries, 0, MAX_RETRIES) {
            errors.push(e);
        }
        if let Err(e) =
            validate_status_codes("retryable_status_codes", &self.retryable_status_codes)
        {
            errors.push(e);
        }
        if self.retryable_methods.len() > MAX_RETRYABLE_METHODS {
            errors.push(format!(
                "retryable_methods must not have more than {} entries (got {})",
                MAX_RETRYABLE_METHODS,
                self.retryable_methods.len()
            ));
        }
        for method in &self.retryable_methods {
            let upper = method.to_uppercase();
            if !VALID_HTTP_METHODS.contains(&upper.as_str()) {
                errors.push(format!(
                    "`retryable_methods` contains invalid HTTP method: {:?}",
                    method
                ));
            }
        }

        // Validate backoff
        match &self.backoff {
            BackoffStrategy::Fixed { delay_ms } => {
                if *delay_ms > MAX_BACKOFF_MS {
                    errors.push(format!(
                        "`backoff.delay_ms` must not exceed {} (got \"{}\")",
                        MAX_BACKOFF_MS, delay_ms
                    ));
                }
            }
            BackoffStrategy::Exponential { base_ms, max_ms } => {
                if *base_ms > MAX_BACKOFF_MS {
                    errors.push(format!(
                        "`backoff.base_ms` must not exceed {} (got \"{}\")",
                        MAX_BACKOFF_MS, base_ms
                    ));
                }
                if *max_ms > MAX_BACKOFF_MS {
                    errors.push(format!(
                        "`backoff.max_ms` must not exceed {} (got \"{}\")",
                        MAX_BACKOFF_MS, max_ms
                    ));
                }
                if *base_ms > *max_ms {
                    errors.push(format!(
                        "`backoff.base_ms` (\"{}\") must not exceed `backoff.max_ms` (\"{}\")",
                        base_ms, max_ms
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl HealthCheckConfig {
    /// Validate health check configuration fields.
    pub fn validate_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if let Some(ref active) = self.active {
            if let Err(e) = validate_string_field(
                "active.http_path",
                &active.http_path,
                MAX_BACKEND_PATH_LENGTH,
            ) {
                errors.push(e);
            }
            // The probe URL is `{scheme}://{host}:{port}{http_path}`. Without a
            // leading `/`, a path such as `@169.254.169.254/` turns the target
            // into userinfo and redirects the probe to another host, skipping
            // the egress screen that only inspects the target host.
            if !active.http_path.starts_with('/') {
                errors.push("`active.http_path` must start with a slash".to_string());
            }
            if let Err(e) = validate_u64_range(
                "active.interval_seconds",
                active.interval_seconds,
                1,
                MAX_HEALTH_CHECK_INTERVAL,
            ) {
                errors.push(e);
            }
            if let Err(e) =
                validate_u64_range("active.timeout_ms", active.timeout_ms, 1, MAX_TIMEOUT_MS)
            {
                errors.push(e);
            }
            if let Err(e) = validate_u32_range(
                "active.healthy_threshold",
                active.healthy_threshold,
                1,
                MAX_THRESHOLD,
            ) {
                errors.push(e);
            }
            if let Err(e) = validate_u32_range(
                "active.unhealthy_threshold",
                active.unhealthy_threshold,
                1,
                MAX_THRESHOLD,
            ) {
                errors.push(e);
            }
            if let Err(e) =
                validate_status_codes("active.healthy_status_codes", &active.healthy_status_codes)
            {
                errors.push(e);
            }
            if let Some(ref payload) = active.udp_probe_payload {
                if let Err(e) = validate_string_field("active.udp_probe_payload", payload, 2048) {
                    errors.push(e);
                } else if hex::decode(payload).is_err() {
                    // The probe decodes this at runtime; an undecodable value
                    // would otherwise silently fall back to a single zero byte.
                    errors.push(
                        "`active.udp_probe_payload` must be an even-length hex string".to_string(),
                    );
                }
            }
        }

        if let Some(ref passive) = self.passive {
            if let Err(e) = validate_status_codes(
                "passive.unhealthy_status_codes",
                &passive.unhealthy_status_codes,
            ) {
                errors.push(e);
            }
            if let Err(e) = validate_u32_range(
                "passive.unhealthy_threshold",
                passive.unhealthy_threshold,
                1,
                MAX_RECENT_FAILURES_PER_TARGET as u32,
            ) {
                errors.push(e);
            }
            if let Err(e) = validate_u64_range(
                "passive.unhealthy_window_seconds",
                passive.unhealthy_window_seconds,
                1,
                MAX_TIMEOUT_SECONDS,
            ) {
                errors.push(e);
            }
            // healthy_after_seconds can be 0 (disabled), so min is 0
            if let Err(e) = validate_u64_range(
                "passive.healthy_after_seconds",
                passive.healthy_after_seconds,
                0,
                MAX_TIMEOUT_SECONDS,
            ) {
                errors.push(e);
            }
            // max_ejection_percent: 0-100
            if let Some(pct) = passive.max_ejection_percent
                && pct > 100
            {
                errors.push(format!(
                    "`passive.max_ejection_percent` must be between 0 and 100 (got \"{}\")",
                    pct
                ));
            }
            // min_health_percent: 0-100
            if let Some(pct) = passive.min_health_percent
                && pct > 100
            {
                errors.push(format!(
                    "`passive.min_health_percent` must be between 0 and 100 (got \"{}\")",
                    pct
                ));
            }
            if let Some(threshold) = passive.consecutive_gateway_errors
                && threshold > MAX_CONSECUTIVE_OUTLIER_THRESHOLD
            {
                errors.push(format!(
                    "`passive.consecutive_gateway_errors` must be between 0 and {} (got \"{}\")",
                    MAX_CONSECUTIVE_OUTLIER_THRESHOLD, threshold
                ));
            }
            if let Some(threshold) = passive.consecutive_local_origin_failures
                && threshold > MAX_CONSECUTIVE_OUTLIER_THRESHOLD
            {
                errors.push(format!(
                    "`passive.consecutive_local_origin_failures` must be between 0 and {} (got \"{}\")",
                    MAX_CONSECUTIVE_OUTLIER_THRESHOLD, threshold
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl ServiceDiscoveryConfig {
    /// Validate service discovery configuration fields.
    ///
    /// `upstream_namespace` is the owning upstream's namespace; mesh SD
    /// namespace must match it to prevent cross-namespace workload reference.
    pub fn validate_fields(&self, upstream_namespace: &str) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if self.default_weight == 0 || self.default_weight > MAX_TARGET_WEIGHT {
            errors.push(format!(
                "`default_weight` must be between 1 and {} (got \"{}\")",
                MAX_TARGET_WEIGHT, self.default_weight
            ));
        }

        if let Some(max_stale_seconds) = self.max_stale_seconds
            && max_stale_seconds != 0
            && let Err(error) = validate_u64_range(
                "max_stale_seconds",
                max_stale_seconds,
                MIN_SD_MAX_STALE_SECONDS,
                MAX_SD_MAX_STALE_SECONDS,
            )
        {
            errors.push(error);
        }

        match self.provider {
            SdProvider::DnsSd => {
                if let Some(ref dns_sd) = self.dns_sd {
                    if let Err(e) = validate_string_field(
                        "dns_sd.service_name",
                        &dns_sd.service_name,
                        MAX_NAME_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if dns_sd.service_name.is_empty() {
                        errors.push("dns_sd.service_name must not be empty".to_string());
                    }
                    if let Err(e) = validate_u64_range(
                        "dns_sd.poll_interval_seconds",
                        dns_sd.poll_interval_seconds,
                        1,
                        MAX_SD_POLL_INTERVAL,
                    ) {
                        errors.push(e);
                    }
                } else {
                    errors.push("dns_sd config is required when provider is dns_sd".to_string());
                }
            }
            SdProvider::Kubernetes => {
                if let Some(ref k8s) = self.kubernetes {
                    if let Err(e) = validate_string_field(
                        "kubernetes.namespace",
                        &k8s.namespace,
                        MAX_NAME_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if let Err(e) = validate_string_field(
                        "kubernetes.service_name",
                        &k8s.service_name,
                        MAX_NAME_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if k8s.service_name.is_empty() {
                        errors.push("kubernetes.service_name must not be empty".to_string());
                    }
                    if let Some(ref port_name) = k8s.port_name
                        && let Err(e) = validate_string_field(
                            "kubernetes.port_name",
                            port_name,
                            MAX_SD_STRING_LENGTH,
                        )
                    {
                        errors.push(e);
                    }
                    if let Some(ref label_selector) = k8s.label_selector
                        && let Err(e) =
                            validate_string_field("kubernetes.label_selector", label_selector, 1024)
                    {
                        errors.push(e);
                    }
                    if let Err(e) = validate_u64_range(
                        "kubernetes.poll_interval_seconds",
                        k8s.poll_interval_seconds,
                        1,
                        MAX_SD_POLL_INTERVAL,
                    ) {
                        errors.push(e);
                    }
                } else {
                    errors.push(
                        "kubernetes config is required when provider is kubernetes".to_string(),
                    );
                }
            }
            SdProvider::Consul => {
                if let Some(ref consul) = self.consul {
                    if let Err(e) = validate_string_field(
                        "consul.address",
                        &consul.address,
                        MAX_BACKEND_PATH_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if consul.address.is_empty() {
                        errors.push("consul.address must not be empty".to_string());
                    }
                    if let Err(e) = validate_string_field(
                        "consul.service_name",
                        &consul.service_name,
                        MAX_NAME_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if consul.service_name.is_empty() {
                        errors.push("consul.service_name must not be empty".to_string());
                    }
                    if let Some(ref dc) = consul.datacenter
                        && let Err(e) =
                            validate_string_field("consul.datacenter", dc, MAX_SD_STRING_LENGTH)
                    {
                        errors.push(e);
                    }
                    if let Some(ref tag) = consul.tag
                        && let Err(e) =
                            validate_string_field("consul.tag", tag, MAX_SD_STRING_LENGTH)
                    {
                        errors.push(e);
                    }
                    if let Some(ref token) = consul.token
                        && let Err(e) = validate_string_field(
                            "consul.token",
                            token,
                            MAX_CREDENTIAL_VALUE_LENGTH,
                        )
                    {
                        errors.push(e);
                    }
                    if let Err(e) = validate_u64_range(
                        "consul.poll_interval_seconds",
                        consul.poll_interval_seconds,
                        1,
                        MAX_SD_POLL_INTERVAL,
                    ) {
                        errors.push(e);
                    }
                } else {
                    errors.push("consul config is required when provider is consul".to_string());
                }
            }
            SdProvider::Mesh => {
                if let Some(ref mesh) = self.mesh {
                    if let Err(e) = validate_string_field(
                        "mesh.service_name",
                        &mesh.service_name,
                        MAX_NAME_LENGTH,
                    ) {
                        errors.push(e);
                    }
                    if mesh.service_name.is_empty() {
                        errors.push("mesh.service_name must not be empty".to_string());
                    }
                    if let Some(ref namespace) = mesh.namespace {
                        if let Err(e) =
                            validate_string_field("mesh.namespace", namespace, MAX_NAMESPACE_LENGTH)
                        {
                            errors.push(e);
                        }
                        if namespace.is_empty() {
                            errors.push("mesh.namespace must not be empty".to_string());
                        } else if namespace != upstream_namespace {
                            errors.push(format!(
                                "`mesh.namespace` {:?} must match the upstream namespace {:?} \
                                 to prevent cross-namespace workload reference",
                                namespace, upstream_namespace
                            ));
                        }
                    }
                    if let Some(port) = mesh.port
                        && port == 0
                    {
                        errors.push("mesh.port must be between 1 and 65535".to_string());
                    }
                    if let Err(e) = validate_u64_range(
                        "mesh.poll_interval_seconds",
                        mesh.poll_interval_seconds,
                        1,
                        MAX_SD_POLL_INTERVAL,
                    ) {
                        errors.push(e);
                    }
                } else {
                    errors.push("mesh config is required when provider is mesh".to_string());
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl GatewayConfig {
    /// Admission-only `allowed_ws_origins` errors across every proxy (`*` and
    /// non-origin entries). Restore and file-mode load/reload reject on it;
    /// database/CP/DP load snapshots must not use this as a rejecting gate and
    /// warn via [`Proxy::warn_legacy_allowed_ws_origins`] instead.
    pub fn allowed_ws_origins_admission_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            for e in proxy.allowed_ws_origins_admission_errors() {
                errors.push(format!("Proxy {:?}: {}", proxy.id, e));
            }
        }
        errors
    }

    /// Validate all field-level constraints across every resource in the config.
    ///
    /// This validates individual field values (lengths, ranges, formats) — not
    /// cross-resource constraints like uniqueness or FK references, which are
    /// handled by the existing `validate_*` methods.
    ///
    /// `cert_expiry_warning_days` controls the near-expiry warning threshold
    /// for TLS certificate files. Expired certificates are always rejected.
    pub fn validate_all_fields(&self, cert_expiry_warning_days: u64) -> Result<(), Vec<String>> {
        self.validate_all_fields_with_ip_policy(
            cert_expiry_warning_days,
            &crate::config::BackendEgressPolicy::unrestricted(),
        )
    }

    /// Validate all fields with backend IP policy enforcement.
    ///
    /// Database, CP and DP loads use this. A proxy whose `allowed_ws_origins`
    /// still carries `*` or a non-origin entry keeps loading with the #5454
    /// grandfathering warning from [`Proxy::warn_legacy_allowed_ws_origins`].
    pub fn validate_all_fields_with_ip_policy(
        &self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<(), Vec<String>> {
        self.validate_all_fields_with_ip_policy_inner(
            cert_expiry_warning_days,
            backend_allow_ips,
            FieldCheckScope::Load,
            &|_| false,
        )
    }

    /// [`Self::validate_all_fields_with_ip_policy`] without the plaintext
    /// `backend_tls_verify_server_cert: false` finding for proxies that
    /// `generated` selects. Mesh-generated plaintext proxies set the flag to
    /// `false` on purpose: with it on, building their reqwest client would load
    /// the backend CA bundle for a backend that never speaks TLS (issue #7770).
    pub fn validate_all_fields_with_ip_policy_for_generated(
        &self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
        generated: &dyn Fn(&Proxy) -> bool,
    ) -> Result<(), Vec<String>> {
        self.validate_all_fields_with_ip_policy_inner(
            cert_expiry_warning_days,
            backend_allow_ips,
            FieldCheckScope::Load,
            generated,
        )
    }

    /// The same field checks as [`Self::validate_all_fields_with_ip_policy`],
    /// for operator admission paths that refuse `*` / non-origin
    /// `allowed_ws_origins` through [`Self::allowed_ws_origins_admission_errors`]
    /// (Admin API restore). It returns the same errors but does not emit the
    /// #5454 grandfathering warning: that warning says the config "is still
    /// loaded", which is false for a candidate admission refuses.
    ///
    /// Upstreams are checked exactly as `POST /upstreams` and `/batch` admit
    /// them ([`Upstream::validate_fields`]): their `backend_tls_*_path` values
    /// are checked syntactically and never opened (issue #7714). Those paths
    /// are resolved by the data plane, which need not be the admin host, so a
    /// restore must not refuse a backup that the ordinary write path created.
    pub fn validate_all_fields_for_admission_with_ip_policy(
        &self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<(), Vec<String>> {
        self.validate_all_fields_with_ip_policy_inner(
            cert_expiry_warning_days,
            backend_allow_ips,
            FieldCheckScope::Admission,
            &|_| false,
        )
    }

    /// The field checks of [`Self::validate_all_fields_with_ip_policy`] whose
    /// result depends only on the configuration, not on the node running them.
    ///
    /// Left out: loading and date-checking the backend TLS sources that
    /// proxies and upstreams name (a file can be missing on one node, and a
    /// certificate expires with no config change), resolving a backend
    /// `pkcs11://` key's module against this node's PKCS#11 policy, and
    /// screening literal backend IPs against this node's
    /// `FERRUM_BACKEND_ALLOW_IPS`. Inline PEM material is still parsed; path
    /// syntax, cert/key pairing and every other per-resource check still run.
    /// No load warning is emitted.
    ///
    /// A data plane screens a CP FULL_SNAPSHOT with this before refusing it
    /// (issue #7858). The node-local checks still run warn-only in the swap
    /// path (`ProxyState::validate_full_config`), exactly as for a DELTA, so a
    /// per-proxy TLS file problem fails that proxy's requests instead of
    /// freezing the data plane on its last snapshot.
    pub fn validate_all_fields_without_node_local_checks(&self) -> Result<(), Vec<String>> {
        self.validate_all_fields_with_ip_policy_inner(
            crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS,
            &crate::config::BackendEgressPolicy::unrestricted(),
            FieldCheckScope::NodeIndependent,
            &|_| false,
        )
    }

    fn validate_all_fields_with_ip_policy_inner(
        &self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
        scope: FieldCheckScope,
        generated: &dyn Fn(&Proxy) -> bool,
    ) -> Result<(), Vec<String>> {
        let node_local = scope != FieldCheckScope::NodeIndependent;
        let mut errors = Vec::new();

        // Distributed frontend keys must pass this node's module policy even
        // before a listener or material loader is constructed.
        for key in self.frontend_tls_key_path.iter().chain(
            self.frontend_tls_certificate_sources
                .iter()
                .map(|source| &source.key_path),
        ) {
            if let Err(error) = validate_tls_material_source_field(
                "frontend_tls_key_path",
                key,
                crate::tls::source::MaterialKind::Key,
            ) {
                errors.push(error);
            }
        }
        // Distributed frontend certificates must not select key or CA material
        // through a fragment, collection, or `?kind=` (issue #5959).
        for cert in self.frontend_tls_cert_path.iter().chain(
            self.frontend_tls_certificate_sources
                .iter()
                .map(|source| &source.cert_path),
        ) {
            if let Err(error) = validate_tls_source_field_kind(
                "frontend_tls_cert_path",
                cert,
                crate::tls::source::MaterialKind::Cert,
            ) {
                errors.push(error);
            }
        }

        let mut frontend_tls_sources_by_namespace = std::collections::HashMap::new();
        for source in &self.frontend_tls_certificate_sources {
            let count = frontend_tls_sources_by_namespace
                .entry(source.namespace.as_str())
                .or_insert(0usize);
            *count += 1;
            if *count == MAX_FRONTEND_TLS_CERTIFICATE_SOURCES + 1 {
                errors.push(format!(
                    "Gateway frontend TLS certificate source set for namespace {:?} exceeds the \
                     {} source admission limit; refusing the snapshot rather than serving a \
                     partial listener set",
                    source.namespace, MAX_FRONTEND_TLS_CERTIFICATE_SOURCES
                ));
            }
        }

        // Shared cache: when multiple proxies reference the same TLS file path,
        // each file is opened and parsed only once during batch validation.
        let mut validated_tls_paths = std::collections::HashSet::new();
        for proxy in &self.proxies {
            let result = if node_local {
                proxy.validate_fields_with_cache(&mut validated_tls_paths, cert_expiry_warning_days)
            } else {
                proxy.validate_fields_without_node_local_material()
            };
            if let Err(mut errs) = result {
                if generated(proxy)
                    && let Some(inert) = proxy.plaintext_verify_opt_out_finding()
                {
                    errs.retain(|e| *e != inert);
                }
                for e in errs {
                    errors.push(format!("Proxy {:?}: {}", proxy.id, e));
                }
            }
            // Grandfather existing `"*"` / non-origin rows: never fail a
            // database/CP/DP load for this (issue #5454). Admission rejects
            // the same values through `validate_fields`, file mode refuses
            // them in `file_loader` before this runs (issue #7218), and
            // restore validates through the admission variant, which skips
            // the warning because it refuses the same values.
            match scope {
                FieldCheckScope::Load => {
                    proxy.warn_legacy_allowed_ws_origins();
                    // Same grandfathering for a stored `backend_path` that is
                    // not a path prefix (issue #7678); restore refuses it instead.
                    proxy.warn_stored_backend_path_not_a_prefix();
                    proxy.warn_unreachable_regex_path_parameters();
                }
                FieldCheckScope::Admission => proxy.warn_unreachable_regex_path_parameters(),
                // The swap path re-runs the `Load` scope and warns there.
                FieldCheckScope::NodeIndependent => {}
            }
        }
        for consumer in &self.consumers {
            if let Err(errs) = consumer.validate_fields() {
                for e in errs {
                    errors.push(format!("Consumer {:?}: {}", consumer.id, e));
                }
            }
        }
        for upstream in &self.upstreams {
            // Admission (restore) uses the write-path rules; see
            // `validate_all_fields_for_admission_with_ip_policy` (#7714). Loads
            // still open the files, warning where the material is missing. A
            // node-independent check loads no node-local material (#7858).
            let result = match scope {
                FieldCheckScope::Load => {
                    // Stored target `path` grandfathering (issue #7678).
                    upstream.warn_stored_target_paths_not_a_prefix();
                    upstream.validate_fields_with_cache(
                        &mut validated_tls_paths,
                        cert_expiry_warning_days,
                    )
                }
                FieldCheckScope::Admission => upstream.validate_fields(),
                FieldCheckScope::NodeIndependent => {
                    upstream.validate_fields_without_node_local_material()
                }
            };
            if let Err(errs) = result {
                for e in errs {
                    errors.push(format!("Upstream {:?}: {}", upstream.id, e));
                }
            }
        }
        for pc in &self.plugin_configs {
            if let Err(errs) = pc.validate_fields() {
                for e in errs {
                    errors.push(format!("PluginConfig {:?}: {}", pc.id, e));
                }
            }
        }
        // The swap path re-runs the `Load` scope and warns there.
        if node_local {
            self.warn_stream_proxies_on_mesh_discovery();
        }

        // SSRF: validate literal IP backend_host / upstream target host values.
        // Skipped when the policy can never deny anything (fully open), and
        // for node-independent checks: the policy is this node's.
        if node_local && !backend_allow_ips.is_fully_open() {
            for proxy in &self.proxies {
                if let Err(errs) = proxy.validate_backend_egress_ips(backend_allow_ips) {
                    for e in errs {
                        errors.push(format!("Proxy {:?}: {}", proxy.id, e));
                    }
                }
            }
            for upstream in &self.upstreams {
                if let Err(errs) = upstream.validate_backend_egress_ips(backend_allow_ips) {
                    for e in errs {
                        errors.push(format!("Upstream {:?}: {}", upstream.id, e));
                    }
                }
            }
            for plugin in &self.plugin_configs {
                if !plugin.enabled || plugin.plugin_name != "mesh_route_dispatch" {
                    continue;
                }
                if let Err(errs) = crate::plugins::screen_mesh_route_dispatch_egress(
                    &plugin.config,
                    backend_allow_ips,
                ) {
                    for e in errs {
                        errors.push(format!("PluginConfig {:?} {}", plugin.id, e));
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// The TCP, UDP and DTLS proxies whose upstream gets its targets from the
    /// `mesh` service discovery provider, as `(proxy, upstream)`.
    ///
    /// Every target that provider publishes requires a mesh transport, which a
    /// stream proxy cannot provide, so such a proxy can serve only the static
    /// targets its upstream lists beside discovery.
    pub fn stream_proxies_on_mesh_discovery(&self) -> Vec<(&Proxy, &Upstream)> {
        let discovered: HashMap<(&str, &str), &Upstream> = self
            .upstreams
            .iter()
            .filter(|upstream| {
                upstream
                    .service_discovery
                    .as_ref()
                    .is_some_and(|discovery| discovery.provider == SdProvider::Mesh)
            })
            .map(|upstream| {
                (
                    (upstream.namespace.as_str(), upstream.id.as_str()),
                    upstream,
                )
            })
            .collect();
        if discovered.is_empty() {
            return Vec::new();
        }
        self.proxies
            .iter()
            .filter(|proxy| proxy.effective_scheme().is_stream())
            .filter_map(|proxy| {
                let key = (proxy.namespace.as_str(), proxy.upstream_id.as_deref()?);
                Some((proxy, *discovered.get(&key)?))
            })
            .collect()
    }

    /// Warn on a config load about [`Self::stream_proxies_on_mesh_discovery`].
    ///
    /// Never an error: the reference checks refuse a whole database, control
    /// plane or file generation, and one such proxy must not take every other
    /// route down. The gateway refuses each connection that selects a target it
    /// cannot dial.
    fn warn_stream_proxies_on_mesh_discovery(&self) {
        for (proxy, upstream) in self.stream_proxies_on_mesh_discovery() {
            tracing::warn!(
                proxy_id = ?proxy.id,
                namespace = ?proxy.namespace,
                upstream_id = ?upstream.id,
                scheme = %proxy.effective_scheme(),
                static_targets = upstream.targets.len(),
                "stream proxy uses an upstream with `service_discovery.provider: mesh`; every \
                 target that provider finds requires a mesh transport, which a TCP, UDP or DTLS \
                 proxy cannot provide, so a connection that selects one is refused. Use another \
                 provider or static targets for this proxy"
            );
        }
    }

    /// Every proxy `backend_path` and upstream target `path` that is not a
    /// path prefix (issue #7678), one error per offending field. File mode
    /// refuses these before the validation pipeline runs, because the
    /// pipeline's load-path field validators emit the stored-row warning
    /// ("the stored value is still loaded"), which would be false for a
    /// refused file (the same ordering as `allowed_ws_origins`, #7218).
    pub fn backend_path_admission_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            if let Some(error) = proxy.backend_path_admission_error() {
                errors.push(format!("Proxy {:?}: {}", proxy.id, error));
            }
        }
        for upstream in &self.upstreams {
            for (target_index, target) in upstream.targets.iter().enumerate() {
                if let Some(error) = target.path.as_deref().and_then(|path| {
                    backend_path_prefix_error(&format!("targets[{target_index}].path"), path)
                }) {
                    errors.push(format!("Upstream {:?}: {}", upstream.id, error));
                }
            }
        }
        errors
    }

    /// Reject mesh-PROJECTED upstream fields on operator-PROVIDED config loads.
    ///
    /// Reserved `mesh.*` and `ferrum.srv.*` target tags / subset labels,
    /// `Upstream.{port_overrides, source_locality,
    /// source_labels, locality_lb_strict, locality_lb_setting}`, and mesh-only fields under
    /// `Upstream.subsets[].traffic_policy` are owned by the mesh slice-apply layer
    /// (Destination rules / workload locality /
    /// `FERRUM_MESH_LOCALITY_LB_STRICT`); an operator must never set them directly.
    /// This is the config-wide wrapper over
    /// [`Upstream::validate_operator_provided_fields`] that the **file-mode loader**
    /// runs so an operator-authored YAML/JSON upstream cannot smuggle in strict
    /// locality / DR-derived policy (none of these fields are persisted, so they
    /// would silently vanish on reload, or worse, briefly take effect).
    ///
    /// It is deliberately SEPARATE from [`Self::validate_all_fields_with_ip_policy`]
    /// (and is NOT part of the shared validation pipeline): the mesh slice-apply
    /// path legitimately PROJECTS these fields and must keep applying clean, so
    /// only operator entry points call this — file mode here, the admin API per
    /// resource on POST/PUT/import/restore.
    ///
    /// It also refuses a proxy `backend_path` that is not a path prefix
    /// ([`Proxy::backend_path_admission_error`], issue #7678); the admin API
    /// applies that check through [`Proxy::validate_fields`] and restore.
    pub fn validate_operator_provided_fields(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for proxy in &self.proxies {
            if let Some(error) = proxy.backend_path_admission_error() {
                errors.push(format!("Proxy {:?}: {}", proxy.id, error));
            }
        }
        for upstream in &self.upstreams {
            if let Err(errs) = upstream.validate_operator_provided_fields() {
                for e in errs {
                    errors.push(format!("Upstream {:?}: {}", upstream.id, e));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validate the mesh portion of the config (Layer 2).
    ///
    /// Returns a flat `Vec<String>` of error messages so each mode can
    /// dispatch the result per its own policy:
    /// - **File mode**: fatal (bail)
    /// - **DB mode**: warn (data already in DB)
    /// - **DP mode**: reject the update, keep the cached config
    ///
    /// This is separate from `validate_all_fields_with_ip_policy()` so the
    /// mesh fields can fail independently — operators may want to
    /// experiment with mesh resources in dev without bricking their
    /// existing proxy config.
    pub fn validate_mesh_fields(&self) -> Vec<String> {
        match &self.mesh {
            Some(m) => m.validate(),
            None => Vec::new(),
        }
    }

    /// Validate the mesh portion of a config rebuilt from one data plane's
    /// mesh slice. Same checks as [`Self::validate_mesh_fields`], except that a
    /// policy target absent from the narrowed slice is not an error (see
    /// `MeshConfig::validate_slice`).
    pub(crate) fn validate_mesh_slice_fields(&self) -> Vec<String> {
        match &self.mesh {
            Some(m) => m.validate_slice(),
            None => Vec::new(),
        }
    }

    /// Normalise hostname-bearing mesh fields (lower-case ASCII). Idempotent.
    pub fn normalize_mesh_fields(&mut self) {
        if let Some(m) = &mut self.mesh {
            m.normalize();
        }
    }

    /// Validate file dependencies for plugins that reference external files
    /// (e.g., geo_restriction `.mmdb` databases, `body_validator`,
    /// `ai_response_guard`, and `ai_transcript_audit` protobuf descriptors, and
    /// `udp_logging` DTLS sources).
    ///
    /// This is separate from `validate_all_fields_with_ip_policy()` so that
    /// each mode can handle missing files independently:
    /// - **File mode**: fatal (bail)
    /// - **DB mode**: warn (data already in DB)
    /// - **DP mode**: validate full snapshots and affected incremental rebuilds
    ///   off the runtime worker. Readable-invalid descriptor dependencies
    ///   reject construction and retain the live generation; absent/unreadable
    ///   descriptors keep enrollment and fail closed at request time for
    ///   enforcing actions rather than rejecting the DP update solely for
    ///   absence.
    ///
    /// Deduplicates paths so each file is read at most once. Enabled
    /// `udp_logging` DTLS validation caches by the full validation-input tuple
    /// (host / no_verify / source paths) so identical rows share one
    /// materialization while still attaching errors per PluginConfig id.
    /// `body_validator` and `ai_response_guard` share one descriptor-pool cache
    /// keyed by path so a descriptor used by both families is decoded once;
    /// diagnostics remain plugin-prefixed and never include path or body bytes.
    pub fn validate_plugin_file_dependencies(&self) -> Vec<String> {
        self.validate_plugin_file_dependencies_inner(None)
    }

    pub(crate) fn country_mmdb_file_dependency_paths(&self) -> HashSet<PathBuf> {
        self.plugin_configs
            .iter()
            .filter(|plugin| plugin.enabled && plugin.plugin_name == "geo_restriction")
            .filter_map(|plugin| {
                plugin
                    .config
                    .get("db_path")
                    .and_then(serde_json::Value::as_str)
            })
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    pub(crate) fn validate_plugin_file_dependencies_for_generation(
        &self,
        generation: &CountryMmdbValidationGeneration,
    ) -> Vec<String> {
        self.validate_plugin_file_dependencies_inner(Some(generation))
    }

    fn validate_plugin_file_dependencies_inner(
        &self,
        generation: Option<&CountryMmdbValidationGeneration>,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let mut validated_paths = std::collections::HashSet::new();
        // Shared across body_validator, ai_response_guard, and
        // ai_transcript_audit so a path used by multiple families is read and
        // decoded at most once per pass.
        let mut protobuf_descriptor_cache = std::collections::HashMap::<
            String,
            Result<prost_reflect::DescriptorPool, SharedProtobufDescriptorLoadError>,
        >::new();
        let mut reported_body_validator_path_errors = std::collections::HashSet::new();
        let mut reported_guard_path_errors = std::collections::HashSet::new();
        let mut reported_transcript_audit_path_errors = std::collections::HashSet::new();
        // Identical enabled UDP DTLS validation inputs share one materialization
        // (provider/file read) per pass; cached errors are still attached to
        // each affected PluginConfig id.
        let mut udp_dtls_cache = std::collections::HashMap::new();
        for pc in &self.plugin_configs {
            if !pc.enabled {
                continue;
            }
            if pc.plugin_name == "geo_restriction"
                && let Some(db_path) = pc.config.get("db_path").and_then(|v| v.as_str())
                && let db_path = db_path.trim()
                && !db_path.is_empty()
                && validated_paths.insert(db_path.to_string())
                && let Err(e) = match generation {
                    Some(generation) => validate_mmdb_file_for_generation(
                        "geo_restriction.db_path",
                        db_path,
                        generation,
                    ),
                    None => validate_mmdb_file("geo_restriction.db_path", db_path),
                }
            {
                errors.push(format!("PluginConfig {:?}: {}", pc.id, e));
            }
            if pc.plugin_name == "body_validator" {
                match crate::plugins::body_validator::protobuf_descriptor_path(&pc.config) {
                    Ok(Some(path)) => {
                        let cached = protobuf_descriptor_cache
                            .entry(path.to_string())
                            .or_insert_with(|| load_shared_protobuf_descriptor_pool(path));
                        match cached {
                            Ok(pool) => {
                                if let Err(error) =
                                    crate::plugins::body_validator::validate_protobuf_descriptor_config(
                                        &pc.config,
                                        pool,
                                    )
                                {
                                    errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                                }
                            }
                            Err(error)
                                if reported_body_validator_path_errors.insert(path.to_string()) =>
                            {
                                errors.push(format!(
                                    "PluginConfig {:?}: {}",
                                    pc.id,
                                    error.body_validator_message()
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                    }
                }
            }
            if pc.plugin_name == "ai_response_guard" {
                use crate::plugins::ai_response_guard as guard;
                match guard::grpc_descriptor_path(&pc.config) {
                    Ok(Some(path)) => {
                        let cached = protobuf_descriptor_cache
                            .entry(path.clone())
                            .or_insert_with(|| load_shared_protobuf_descriptor_pool(&path));
                        match cached {
                            Ok(pool) => {
                                if let Err(error) =
                                    guard::validate_grpc_descriptor_config(&pc.config, pool)
                                {
                                    errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                                }
                            }
                            Err(error) if reported_guard_path_errors.insert(path.clone()) => {
                                errors.push(format!(
                                    "PluginConfig {:?}: {}",
                                    pc.id,
                                    error.ai_response_guard_message()
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                    }
                }
            }
            if pc.plugin_name == "ai_transcript_audit" {
                use crate::plugins::ai_transcript_audit as audit;
                match audit::grpc_descriptor_path(&pc.config) {
                    Ok(Some(path)) => {
                        let cached = protobuf_descriptor_cache
                            .entry(path.clone())
                            .or_insert_with(|| load_shared_protobuf_descriptor_pool(&path));
                        match cached {
                            Ok(pool) => {
                                if let Err(error) =
                                    audit::validate_grpc_descriptor_config(&pc.config, pool)
                                {
                                    errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                                }
                            }
                            Err(error)
                                if reported_transcript_audit_path_errors.insert(path.clone()) =>
                            {
                                errors.push(format!(
                                    "PluginConfig {:?}: {}",
                                    pc.id,
                                    error.ai_transcript_audit_message()
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
                    }
                }
            }
            // A managed JWKS record is node-local material like the files
            // above (issue #7277): file mode refuses startup without it,
            // database mode warns, and the runtime store fails closed.
            for error in crate::plugins::utils::jwks_store::plugin_managed_jwks_source_errors(
                &pc.plugin_name,
                &pc.config,
            ) {
                errors.push(format!("PluginConfig {:?}: {}", pc.id, error));
            }
            if pc.plugin_name == "mesh_route_dispatch"
                && let Some(rules) = pc.config.get("rules").and_then(serde_json::Value::as_array)
            {
                for (rule_idx, rule) in rules.iter().enumerate() {
                    let Some(backend_tls) = rule
                        .get("destination")
                        .and_then(|destination| destination.get("backend_tls"))
                        .and_then(serde_json::Value::as_object)
                    else {
                        continue;
                    };
                    let client_cert = backend_tls
                        .get("client_cert_path")
                        .and_then(serde_json::Value::as_str);
                    let client_key = backend_tls
                        .get("client_key_path")
                        .and_then(serde_json::Value::as_str);
                    let server_ca = backend_tls
                        .get("server_ca_cert_path")
                        .and_then(serde_json::Value::as_str);
                    for (field, path) in [
                        ("client_cert_path", client_cert),
                        ("client_key_path", client_key),
                        ("server_ca_cert_path", server_ca),
                    ] {
                        if path.is_some_and(str::is_empty) {
                            errors.push(format!(
                                "PluginConfig {:?}: \
                                 mesh_route_dispatch.rules[{}].destination.backend_tls.{} must \
                                 not be empty",
                                pc.id, rule_idx, field
                            ));
                        }
                    }
                    let client_cert = client_cert.filter(|path| !path.is_empty());
                    let client_key = client_key.filter(|path| !path.is_empty());
                    match (client_cert, client_key) {
                        (Some(_), None) => errors.push(format!(
                            "PluginConfig {:?}: \
                             mesh_route_dispatch.rules[{}].destination.backend_tls.\
                             client_cert_path is set but client_key_path is missing",
                            pc.id, rule_idx
                        )),
                        (None, Some(_)) => errors.push(format!(
                            "PluginConfig {:?}: \
                             mesh_route_dispatch.rules[{}].destination.backend_tls.\
                             client_key_path is set but client_cert_path is missing",
                            pc.id, rule_idx
                        )),
                        _ => {}
                    }
                    if let Some(path) = client_cert {
                        let cache_key =
                            tls_validation_cache_key(crate::tls::source::MaterialKind::Cert, path);
                        if validated_paths.insert(cache_key)
                            && let Err(e) = validate_pem_cert_file(
                                "mesh_route_dispatch.backend_tls.client_cert_path",
                                path,
                            )
                        {
                            errors.push(format!("PluginConfig {:?}: {}", pc.id, e));
                        }
                    }
                    if let Some(path) = client_key {
                        let cache_key =
                            tls_validation_cache_key(crate::tls::source::MaterialKind::Key, path);
                        if validated_paths.insert(cache_key)
                            && let Err(e) = validate_pem_key_file(
                                "mesh_route_dispatch.backend_tls.client_key_path",
                                path,
                            )
                        {
                            errors.push(format!("PluginConfig {:?}: {}", pc.id, e));
                        }
                    }
                    if let Some(path) = server_ca.filter(|path| !path.is_empty()) {
                        let cache_key = tls_validation_cache_key(
                            crate::tls::source::MaterialKind::CaBundle,
                            path,
                        );
                        if validated_paths.insert(cache_key)
                            && let Err(e) = validate_pem_ca_file(
                                "mesh_route_dispatch.backend_tls.server_ca_cert_path",
                                path,
                            )
                        {
                            errors.push(format!("PluginConfig {:?}: {}", pc.id, e));
                        }
                    }
                }
            }
            if pc.plugin_name == "udp_logging"
                && let Some(config) = pc.config.as_object()
                && let Err(e) = crate::plugins::udp_logging::validate_dtls_file_dependencies_cached(
                    config,
                    &mut udp_dtls_cache,
                )
            {
                // Attach the (possibly cached) error to each PluginConfig row.
                let message = format!("PluginConfig {:?}: {}", pc.id, e);
                if !errors.iter().any(|existing| existing == &message) {
                    errors.push(message);
                }
            }
        }
        errors
    }
}

/// Compute the maximum nesting depth of a JSON value.
pub(crate) fn json_depth(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Array(arr) => 1 + arr.iter().map(json_depth).max().unwrap_or(0),
        serde_json::Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Check if a wildcard pattern matches a hostname.
/// `*.example.com` matches any DNS name below `example.com`, including
/// `foo.example.com` and `a.b.example.com`, but not `example.com` itself.
pub fn wildcard_matches(pattern: &str, hostname: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Don't match the base domain itself
        if hostname == suffix {
            return false;
        }
        hostname
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    } else {
        pattern == hostname
    }
}

#[cfg(all(test, not(feature = "pkcs11")))]
mod pkcs11_key_validation_tests {
    use super::*;

    #[test]
    fn backend_pkcs11_key_validation_requires_feature() {
        let error = validate_pem_key_file(
            "backend_tls_client_key_path",
            "pkcs11://edge-rsa?module=/usr/lib/pkcs11.so",
        )
        .expect_err("pkcs11 key sources require the feature");

        assert!(error.contains("`pkcs11` Cargo feature"));
    }
}
