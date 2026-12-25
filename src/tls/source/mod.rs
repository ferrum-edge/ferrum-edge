//! Polymorphic TLS material sources.
//!
//! Values parse as: inline PEM when they start with `-----BEGIN `, typed URI
//! when the scheme is known, and filesystem path otherwise.

pub mod subscription;
#[cfg(windows)]
mod windows_file;

use crate::fips::approved::Sha256;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

/// Immutable process snapshot of the validated TLS material byte ceiling.
///
/// Installed from `EnvConfig` so loaders and the configured field cannot
/// independently re-resolve a mutable environment/conf value for the same
/// process/config generation. Identical reinstall is accepted; a mismatching
/// repeated value fails closed. Absent until install (or first effective read
/// before EnvConfig) — never a mutable test override.
static TLS_MAX_MATERIAL_SIZE_BYTES: OnceLock<usize> = OnceLock::new();

#[derive(Clone)]
pub struct TlsSourceExecutor {
    blocking_limit: Arc<Semaphore>,
    /// Admission gate for background work (refreshes, reconcile fingerprints,
    /// prebuilds). It holds [`Self::background_blocking_concurrency`] permits,
    /// and background work takes one of them before a `blocking_limit` permit,
    /// so background work can never occupy the slots reserved for cold
    /// request-path backend TLS builds.
    background_limit: Arc<Semaphore>,
    /// Bounds concurrent prebuilds to [`Self::prebuild_concurrency`]. Queued
    /// prebuilds wait here, never on the shared semaphores.
    prebuild_limit: Arc<Semaphore>,
    /// Woken whenever an admitted operation gives its permits back, so a
    /// prebuild waiting for idle capacity checks again.
    released: Arc<Notify>,
    max_blocking_concurrency: usize,
    deadline: Duration,
}

/// Which admission budget a [`TlsSourceExecutor`] operation draws from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSourceAdmission {
    /// A cold backend TLS config build a request is waiting on. Draws only
    /// from the shared process-wide budget, including the reserved slots.
    RequestPath,
    /// Refreshes and reconcile work. Capped below the process-wide budget so
    /// the reserved request-path slots stay free.
    Background,
    /// Config-load prebuilds: the lowest class. At most
    /// [`TlsSourceExecutor::prebuild_concurrency`] run at once, and a prebuild
    /// is admitted only into background capacity that is idle, never ahead of
    /// queued request-path or background work, and only while that leaves at
    /// least one background slot free for refreshes and reconcile work.
    Prebuild,
}

/// Upper bound on concurrent config-load prebuilds per executor.
pub const TLS_SOURCE_MAX_CONCURRENT_PREBUILDS: usize = 2;

/// Slots of `max_blocking_concurrency` that background work can never take:
/// a quarter of the budget, at least one whenever the budget is at least two.
/// A budget of one has nothing to split, so both classes share that slot.
pub fn tls_source_request_path_reserved_permits(max_blocking_concurrency: usize) -> usize {
    if max_blocking_concurrency < 2 {
        0
    } else {
        (max_blocking_concurrency / 4).max(1)
    }
}

/// Prebuilds that may run at once under `max_blocking_concurrency`: at most
/// [`TLS_SOURCE_MAX_CONCURRENT_PREBUILDS`], and always one fewer than the
/// background share, so refreshes and reconcile work keep a slot prebuilds
/// cannot hold. Zero (prebuilds disabled) when the background share is one.
pub fn tls_source_prebuild_permits(max_blocking_concurrency: usize) -> usize {
    let background = max_blocking_concurrency
        - tls_source_request_path_reserved_permits(max_blocking_concurrency);
    background
        .saturating_sub(1)
        .min(TLS_SOURCE_MAX_CONCURRENT_PREBUILDS)
}

static TLS_SOURCE_EXECUTION_POLICY: OnceLock<TlsSourceExecutor> = OnceLock::new();

/// Multiple of the per-source budget (`FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`,
/// [`TlsSourceExecutor::deadline`]) that caps one background
/// run-to-completion operation such as a cold backend TLS config build.
///
/// A backend TLS config can resolve its CA, client certificate, and client
/// key from three separate remote providers. Each remote wait keeps the full
/// per-source budget, and the build as a whole may spend up to this multiple
/// of it, so three slow but working sources resolved one after another still
/// finish and get cached. Request waiters never wait longer than the
/// per-source budget; only the background build runs this long.
pub const TLS_SOURCE_BACKGROUND_BUILD_BUDGET_MULTIPLIER: u32 = 3;
static TLS_SOURCE_RUNTIME: OnceLock<Result<tokio::runtime::Handle, String>> = OnceLock::new();

thread_local! {
    /// Absolute deadline of the executor-admitted blocking operation running
    /// on this thread. Set for the duration of every executor closure so each
    /// remote source wait inside one operation is capped by what remains of
    /// that operation's budget, on top of its own per-source budget.
    static TLS_SOURCE_OPERATION_DEADLINE: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// Scopes [`TLS_SOURCE_OPERATION_DEADLINE`] to one executor closure and
/// restores the previous value when the closure returns or unwinds.
struct TlsSourceOperationDeadline {
    previous: Option<std::time::Instant>,
}

impl TlsSourceOperationDeadline {
    fn enter(deadline: std::time::Instant) -> Self {
        let previous = TLS_SOURCE_OPERATION_DEADLINE.with(|slot| slot.replace(Some(deadline)));
        Self { previous }
    }
}

impl Drop for TlsSourceOperationDeadline {
    fn drop(&mut self) {
        TLS_SOURCE_OPERATION_DEADLINE.with(|slot| slot.set(self.previous));
    }
}

/// How long a blocking source wait may still take: `budget`, capped by what
/// remains of the enclosing executor operation's absolute deadline when the
/// caller runs inside one. Zero means that deadline has already passed.
pub fn remaining_tls_source_operation_budget(budget: Duration) -> Duration {
    TLS_SOURCE_OPERATION_DEADLINE.with(|slot| match slot.get() {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            budget.min(remaining)
        }
        None => budget,
    })
}

/// TLS material kind expected from a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MaterialKind {
    Cert,
    Key,
    CaBundle,
    Crl,
    Jwks,
    Ocsp,
    Unknown,
}

impl MaterialKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "cert" | "certificate" | "chain" => Some(Self::Cert),
            "key" | "private_key" | "private-key" => Some(Self::Key),
            "ca" | "ca_bundle" | "ca-bundle" | "ca_cert" | "ca-cert" => Some(Self::CaBundle),
            "crl" => Some(Self::Crl),
            "jwks" => Some(Self::Jwks),
            "ocsp" | "ocsp_response" | "ocsp-response" => Some(Self::Ocsp),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cert => "cert",
            Self::Key => "key",
            Self::CaBundle => "ca_bundle",
            Self::Crl => "crl",
            Self::Jwks => "jwks",
            Self::Ocsp => "ocsp",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for MaterialKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source URI scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceScheme {
    File,
    Vault,
    Aws,
    Azure,
    Gcp,
    K8sSecret,
    Acme,
    Managed,
    Pkcs11,
    /// The platform's built-in trust anchors (webpki roots). Carries no
    /// material to load — see [`SYSTEM_TRUST_ROOTS_SOURCE`].
    System,
}

impl SourceScheme {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "file" => Some(Self::File),
            "vault" => Some(Self::Vault),
            "aws" => Some(Self::Aws),
            "azure" => Some(Self::Azure),
            "gcp" => Some(Self::Gcp),
            "k8s" | "kubernetes" | "k8s-secret" => Some(Self::K8sSecret),
            "acme" => Some(Self::Acme),
            "managed" => Some(Self::Managed),
            "pkcs11" => Some(Self::Pkcs11),
            "system" => Some(Self::System),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Vault => "vault",
            Self::Aws => "aws",
            Self::Azure => "azure",
            Self::Gcp => "gcp",
            Self::K8sSecret => "k8s",
            Self::Acme => "acme",
            Self::Managed => "managed",
            Self::Pkcs11 => "pkcs11",
            Self::System => "system",
        }
    }

    /// True when this scheme addresses an external secret provider, so its
    /// identifier is a *secret source reference* rather than ordinary local
    /// configuration.
    ///
    /// These are the four schemes whose identifier is a Vault path, an ARN or
    /// secret name, a Key Vault URL, or a GCP secret resource name — the exact
    /// class `secrets::registry::redact_source_reference` already withholds
    /// from backend error text. `file`/`k8s`/`acme`/`managed`/`pkcs11`
    /// identifiers are operator-authored local configuration that appears in
    /// the settings file and is needed verbatim to act on a diagnostic, so they
    /// are deliberately not included.
    pub fn is_secret_provider(self) -> bool {
        matches!(self, Self::Vault | Self::Aws | Self::Azure | Self::Gcp)
    }
}

/// Redacted string wrapper for inline PEM material.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Redacted byte wrapper for materialized PEM/DER bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.0.len())
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Parsed typed source URI.
#[derive(Clone, Eq)]
pub struct CertSourceUri {
    pub scheme: SourceScheme,
    pub identifier: String,
    pub kind: MaterialKind,
    pub options: BTreeMap<String, String>,
    /// The complete configured string this URI was parsed from, before the
    /// query was split off. **Provenance only** — never an identity, never
    /// operator-facing.
    ///
    /// [`Self::redacted_option_value`] has to ask whether *this whole value* was
    /// externally materialized, and nothing else on this struct can answer that.
    /// `parse` drops the query before [`Self::source_id`] reconstructs
    /// the identity, so for a source resolved as `file://x?poll=p` the id is
    /// `file://x` — a strict prefix of what was resolved, equal to no resolved
    /// value. Asking `secrets::is_external_secret_value` about the id therefore
    /// answers `false` on genuinely secret material and the option gets printed.
    ///
    /// Excluded from [`PartialEq`] deliberately. `CertSource` equality reaches
    /// `subscription::MaterialFingerprintEntry`, whose `Eq` **is** the rotation
    /// predicate, and identity there is the *parsed* source —
    /// scheme/identifier/kind/options. Two spellings that parse to the same
    /// source are the same source; letting a raw-text difference compare unequal
    /// would report a rotation that never happened.
    raw: String,
}

impl PartialEq for CertSourceUri {
    /// Compares the *parsed* source, not the text it was written as — see
    /// the `raw` field.
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.identifier == other.identifier
            && self.kind == other.kind
            && self.options == other.options
    }
}

impl fmt::Debug for CertSourceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = self.scheme.is_secret_provider()
            || self.has_uri_userinfo()
            || crate::secrets::is_external_secret_value(&self.raw);
        let mut debug = f.debug_struct("CertSourceUri");
        debug.field("scheme", &self.scheme);
        if redact {
            debug
                .field("identifier", &REDACTED_IDENTIFIER)
                .field("kind", &self.kind)
                .field("options", &"<redacted>");
        } else {
            debug
                .field("identifier", &self.identifier)
                .field("kind", &self.kind)
                .field("options", &self.options);
        }
        debug.finish()
    }
}

impl CertSourceUri {
    fn parse(raw: &str, fallback_kind: MaterialKind) -> Option<Self> {
        let (scheme_raw, rest) = raw.split_once("://")?;
        let scheme = SourceScheme::parse(scheme_raw)?;
        let (identifier, query) = match rest.split_once('?') {
            Some((identifier, query)) => (identifier.to_string(), Some(query)),
            None => (rest.to_string(), None),
        };
        let options = query.map(parse_options).unwrap_or_default();
        let kind = options
            .get("kind")
            .and_then(|value| MaterialKind::parse(value))
            .unwrap_or(fallback_kind);

        Some(Self {
            scheme,
            identifier,
            kind,
            options,
            raw: raw.to_string(),
        })
    }

    pub fn source_id(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.identifier)
    }

    /// [`Self::source_id`] with a secret provider's identifier withheld — the
    /// form that is safe to put in an operator-facing error or log record.
    ///
    /// [`Self::source_id`] is an *identity*: it keys TLS inventory entries and
    /// is the input to the non-reversible event ID (`tls::events`), so it must
    /// stay distinguishing and is not redacted in place. But it is also what
    /// the `MaterialError` variants
    /// interpolate, and their `Display` reaches `validate` output and startup
    /// logs. For a `vault://`/`aws://`/`azure://`/`gcp://` source that means the
    /// full secret path, ARN, or Key Vault URL was printed even though the
    /// backend's own error detail beside it had already been scrubbed by
    /// `secrets::registry::redact_source_reference` — the reference leaked
    /// through the wrapper instead of through the detail.
    ///
    /// The scheme is retained rather than dropped: it is a bounded, fixed-set
    /// label that tells an operator which provider to go look at, and it
    /// discloses nothing the configuration does not already state. Only the
    /// identifier is withheld.
    pub fn redacted_source_id(&self) -> String {
        if self.scheme.is_secret_provider() || self.has_uri_userinfo() {
            format!("{}://{}", self.scheme.as_str(), REDACTED_IDENTIFIER)
        } else {
            self.source_id()
        }
    }

    fn has_uri_userinfo(&self) -> bool {
        let authority = self
            .identifier
            .split_once('/')
            .map_or(self.identifier.as_str(), |(authority, _)| authority);
        authority.contains('@')
    }

    /// Render one of this URI's query-option values for an operator-facing
    /// diagnostic, withholding it when the URI it came from is secret material.
    ///
    /// [`Self::redacted_source_id`] withholds the *identifier*, but the query
    /// string is part of the same configured value, and an option logged beside
    /// the redacted identifier re-disclosed a slice of what was just withheld:
    /// `vault://secret/data/cert?poll=<token>` printed `<token>` verbatim.
    ///
    /// The textual backstop cannot reach it. `secrets::redact_external_secret_values`
    /// matches a candidate *inside* a message, and here the containment is
    /// inverted — the printed option is a **substring of** the resolved URI, so
    /// the URI candidate never matches it. Deriving each query value into its own
    /// candidate was rejected for the reason
    /// [`RedactionPlan::MIN_DERIVED_CANDIDATE_LEN`][min] gives: arming short,
    /// arbitrary option values process-wide shreds unrelated output.
    ///
    /// Two provenance tests, matching the two ways the value can be secret:
    ///
    /// 1. A secret-provider scheme (`vault`/`aws`/`azure`/`gcp`) — the whole URI
    ///    is a secret reference, so its options are too. Same classifier as
    ///    [`Self::redacted_source_id`], so identifier and options cannot diverge.
    ///    This test is independent of the second and is applied first: a
    ///    provider URI withholds its options whether or not it was itself
    ///    externally materialized.
    /// 2. The complete configured URI was externally materialized
    ///    ([`crate::secrets::is_external_secret_value`]) — a `file://` source
    ///    resolved from `FERRUM_FRONTEND_TLS_CERT_SOURCE_FILE` is
    ///    operator-authored in shape but secret in provenance, and its
    ///    `source_id` is otherwise printed verbatim.
    ///
    /// The second test is against the `raw` field, the string as configured, and
    /// asks for **whole-value equality** — not whether a candidate occurs
    /// somewhere inside the parsed identity. Both halves of that matter:
    ///
    /// * [`Self::source_id`] is the wrong input. `parse` strips the
    ///   query before it is reconstructed, so a source resolved as
    ///   `file://x?poll=p` yields `file://x` — a strict prefix of the secret
    ///   that equals no resolved value and contains no whole candidate (the
    ///   one-byte identifier is below `MIN_DERIVED_CANDIDATE_LEN`). The raw
    ///   `poll` option would then be logged despite coming from the secret.
    /// * Containment is the wrong question. Any unrelated resolved value that
    ///   happens to appear inside a locally configured identifier would answer
    ///   `true` — coincidence, not origin — and would withhold an ordinary local
    ///   diagnostic the operator needs.
    ///
    /// Equality needs no minimum length and arms nothing process-wide, so a
    /// one- or two-byte identifier and option are covered exactly.
    ///
    /// Otherwise the value is returned unchanged: `file`/`k8s`/`acme`/`managed`/
    /// `pkcs11` sources that were configured locally are ordinary operator input,
    /// and a malformed option there must stay diagnosable.
    ///
    /// [min]: crate::secrets
    pub fn redacted_option_value(&self, rendered: &str) -> String {
        if self.scheme.is_secret_provider() || crate::secrets::is_external_secret_value(&self.raw) {
            return crate::secrets::EXTERNAL_SECRET_PLACEHOLDER.to_string();
        }
        // The option is not itself secret-derived, but the text may still quote
        // some *other* resolved variable's value verbatim. A no-op in a process
        // that resolved no external secrets.
        crate::secrets::redact_external_secret_values(rendered)
    }
}

/// Substituted for a secret provider's identifier in operator-facing output.
const REDACTED_IDENTIFIER: &str = "<redacted source reference>";

/// Canonical configured value selecting the platform's built-in trust anchors.
///
/// This is a **first-class source**, not a magic file path: it parses through
/// [`CertSource::parse`] into a typed [`SourceScheme::System`] URI, so it can be
/// validated, serialized, compared, and pool-keyed exactly like every other
/// configured TLS material source — while carrying no material to load.
///
/// Semantics on `backend_tls_server_ca_cert_path` (Gateway API
/// `BackendTLSPolicy` `wellKnownCACertificates: System`): verify the backend
/// certificate against the built-in webpki roots **and nothing else**. Unlike a
/// `None` CA path, it does NOT fall back to the cluster-global
/// `FERRUM_TLS_CA_BUNDLE_PATH`, so a cluster-wide private CA can never silently
/// replace the trust anchors a policy explicitly asked for; and it never
/// inherits `FERRUM_TLS_NO_VERIFY`.
pub const SYSTEM_TRUST_ROOTS_SOURCE: &str = "system://";

/// True when a configured TLS material value selects the built-in system roots.
///
/// Deliberately scheme-only (any `system://…` spelling answers `true`): this is
/// the runtime "there is no file/secret behind this value" predicate, so it must
/// never fall through to opening a path. Config validation separately rejects a
/// `system://` value that carries an identifier or query options.
pub fn is_system_trust_roots_source(value: &str) -> bool {
    CertSource::parse(value, MaterialKind::CaBundle).is_system_trust_roots()
}

/// Append a decoded option key or value so [`parse_options`]
/// (`application/x-www-form-urlencoded`) decodes it back unchanged.
///
/// Only the characters form-urlencoding gives meaning to (`%`, `&`, `=`, `+`
/// and space), plus `#`, are escaped. Ordinary values (`60s`, ARNs, paths with
/// `/` and `:`) keep their configured spelling, so exports, admin output and
/// pool keys are unchanged for them, while a value containing a delimiter
/// round-trips and two different option maps can no longer render to one
/// string.
fn push_option_component(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '&' => out.push_str("%26"),
            '=' => out.push_str("%3D"),
            '+' => out.push_str("%2B"),
            '#' => out.push_str("%23"),
            ' ' => out.push_str("%20"),
            other => out.push(other),
        }
    }
}

fn parse_options(query: &str) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

const INLINE_PEM_PREFIX: &str = "-----BEGIN ";

/// Configured source of TLS material.
#[derive(Clone, PartialEq, Eq)]
pub enum CertSource {
    Path(PathBuf),
    InlinePem(SecretString),
    Uri(CertSourceUri),
}

impl CertSource {
    pub fn parse(raw: impl Into<String>, kind: MaterialKind) -> Self {
        let raw = raw.into();
        if is_inline_pem(&raw) {
            return Self::InlinePem(SecretString::new(raw));
        }
        if let Some(uri) = CertSourceUri::parse(&raw, kind) {
            return Self::Uri(uri);
        }
        Self::Path(PathBuf::from(raw))
    }

    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self::Path(path.into())
    }

    /// True when this source is the built-in-system-roots sentinel
    /// ([`SYSTEM_TRUST_ROOTS_SOURCE`]) rather than loadable material.
    pub fn is_system_trust_roots(&self) -> bool {
        matches!(self, Self::Uri(uri) if uri.scheme == SourceScheme::System)
    }

    pub fn source_id(&self) -> String {
        match self {
            Self::Path(path) => path.display().to_string(),
            Self::InlinePem(_) => "inline-pem:<redacted>".to_string(),
            Self::Uri(uri) => uri.source_id(),
        }
    }

    /// [`Self::source_id`] safe for operator-facing output — see
    /// [`CertSourceUri::redacted_source_id`]. Non-URI sources are unchanged.
    pub fn redacted_source_id(&self) -> String {
        match self {
            Self::Uri(uri) => uri.redacted_source_id(),
            other => other.source_id(),
        }
    }

    /// Stable, non-secret component suitable for cache and pool keys.
    ///
    /// Inline PEM intentionally redacts to a constant source id, so cache keys
    /// use a digest to avoid collisions without storing PEM bytes in key
    /// strings.
    pub fn pool_key_component(&self) -> String {
        match self {
            Self::Path(path) => path.display().to_string(),
            Self::InlinePem(secret) => inline_pem_pool_key_component(secret.expose_secret()),
            Self::Uri(_) => self.to_config_value(),
        }
    }

    pub fn as_file_path(&self) -> Option<PathBuf> {
        match self {
            Self::Path(path) => Some(path.clone()),
            Self::Uri(uri) if uri.scheme == SourceScheme::File && !is_tenant_file_uri(uri) => {
                uri_file_path(&uri.identifier).map(PathBuf::from)
            }
            _ => None,
        }
    }

    pub fn to_config_value(&self) -> String {
        match self {
            Self::Path(path) => path.display().to_string(),
            Self::InlinePem(secret) => secret.expose_secret().to_string(),
            Self::Uri(uri) => {
                if is_tenant_file_uri(uri) && tenant_file_uri_path(uri).is_err() {
                    // Never launder a duplicate/malformed constraint into a valid
                    // one by serializing the permissively parsed option map.
                    return uri.raw.clone();
                }
                if uri.options.is_empty() {
                    uri.source_id()
                } else {
                    let query = if is_tenant_file_uri(uri) {
                        url::form_urlencoded::Serializer::new(String::new())
                            .extend_pairs(&uri.options)
                            .finish()
                    } else {
                        let mut query = String::new();
                        for (key, value) in &uri.options {
                            if !query.is_empty() {
                                query.push('&');
                            }
                            push_option_component(&mut query, key);
                            query.push('=');
                            push_option_component(&mut query, value);
                        }
                        query
                    };
                    format!("{}://{}?{}", uri.scheme.as_str(), uri.identifier, query)
                }
            }
        }
    }
}

/// True when a configured TLS material value is inline PEM, by the rule
/// [`CertSource::parse`] applies first.
#[inline]
pub(crate) fn is_inline_pem(value: &str) -> bool {
    value.starts_with(INLINE_PEM_PREFIX)
}

/// [`CertSource::pool_key_component`] of inline PEM, without copying it.
pub(crate) fn inline_pem_pool_key_component(pem: &str) -> String {
    format!(
        "inline-pem:sha256:{}",
        hex::encode(Sha256::digest(pem.as_bytes()))
    )
}

/// Lazily derived pool-key component of one inline PEM value.
///
/// The component stands for the material in connection-pool keys, so a stale one
/// would let two trust or client identities share a connection. It therefore
/// answers only for the very string it was derived from and is never carried
/// over: a clone starts empty, and a value stored somewhere else is digested
/// again. The remaining rule for callers is that a config that already produced
/// a key is replaced or cloned, not edited in place; debug builds check it.
///
/// Holds a digest only, never PEM.
#[derive(Default)]
pub struct InlineKeyComponent(OnceLock<Box<DerivedKeyComponent>>);

struct DerivedKeyComponent {
    address: usize,
    len: usize,
    component: String,
}

impl InlineKeyComponent {
    /// The component of `pem`, which must be the value this cache sits beside.
    pub fn component_of(&self, pem: &str) -> Cow<'_, str> {
        let address = pem.as_ptr() as usize;
        let derived = self.0.get_or_init(|| {
            Box::new(DerivedKeyComponent {
                address,
                len: pem.len(),
                component: inline_pem_pool_key_component(pem),
            })
        });
        if derived.address != address || derived.len != pem.len() {
            return Cow::Owned(inline_pem_pool_key_component(pem));
        }
        debug_assert_eq!(
            derived.component,
            inline_pem_pool_key_component(pem),
            "inline TLS material was edited in place after a pool key was derived from it"
        );
        Cow::Borrowed(&derived.component)
    }
}

/// [`InlineKeyComponent`]s of a resolved backend TLS config's own sources.
#[derive(Default)]
pub struct InlineKeyComponents {
    pub(crate) server_ca: InlineKeyComponent,
    pub(crate) client_cert: InlineKeyComponent,
    pub(crate) client_key: InlineKeyComponent,
}

/// A clone may be edited before its first use, so it derives its own.
impl Clone for InlineKeyComponents {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Derived state: two configs are equal by their sources alone.
impl PartialEq for InlineKeyComponents {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for InlineKeyComponents {}

impl fmt::Debug for InlineKeyComponents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InlineKeyComponents")
    }
}

impl fmt::Debug for CertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => f.debug_tuple("Path").field(path).finish(),
            Self::InlinePem(_) => f.write_str("InlinePem(<redacted>)"),
            Self::Uri(uri) => f.debug_tuple("Uri").field(uri).finish(),
        }
    }
}

impl Serialize for CertSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_config_value())
    }
}

impl<'de> Deserialize<'de> for CertSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(raw, MaterialKind::Unknown))
    }
}

fn uri_file_path(identifier: &str) -> Option<String> {
    if identifier.is_empty() {
        return None;
    }
    Some(identifier.to_string())
}

// A restrictive runtime reference, not a grant of filesystem authority. Every
// read uses the process's immutable configured roots, never roots from the URI.
const TENANT_FILE_PATH_OPTION: &str = "ferrum_tenant_path";
const TENANT_FILE_IDENTIFIER_PREFIX: &str = "mesh-tenant/";

fn is_tenant_file_uri(uri: &CertSourceUri) -> bool {
    uri.scheme == SourceScheme::File
        && (uri.options.contains_key(TENANT_FILE_PATH_OPTION)
            || uri.identifier.starts_with(TENANT_FILE_IDENTIFIER_PREFIX))
}

fn invalid_tenant_file_source() -> MaterialError {
    MaterialError::InvalidSource {
        source_id: "tenant-tls-file".to_string(),
        details: "file must be readable under a configured tenant root on this platform"
            .to_string(),
    }
}

fn tenant_file_uri_path(uri: &CertSourceUri) -> Result<PathBuf, MaterialError> {
    let invalid = || invalid_tenant_file_source();
    let path = uri
        .options
        .get(TENANT_FILE_PATH_OPTION)
        .ok_or_else(invalid)?;
    // parse_options is intentionally permissive for ordinary provider options.
    // This constraint must survive parsing without duplicates or bad escapes.
    let query = uri
        .raw
        .split_once('?')
        .map(|(_, query)| query)
        .ok_or_else(invalid)?;
    let bytes = query.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'%'
            && (bytes
                .get(index + 1)
                .is_none_or(|byte| !byte.is_ascii_hexdigit())
                || bytes
                    .get(index + 2)
                    .is_none_or(|byte| !byte.is_ascii_hexdigit()))
        {
            return Err(invalid());
        }
    }
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        for encoded in [key, value] {
            // form_urlencoded otherwise replaces invalid UTF-8 with U+FFFD;
            // a constraint must not silently become a different pathname.
            let encoded = encoded.replace('+', " ");
            percent_encoding::percent_decode_str(&encoded)
                .decode_utf8()
                .map_err(|_| invalid())?;
        }
    }
    let count = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key == TENANT_FILE_PATH_OPTION)
        .count();
    let expected = format!(
        "{TENANT_FILE_IDENTIFIER_PREFIX}{}",
        hex::encode(Sha256::digest(path.as_bytes()))
    );
    if path.is_empty() || count != 1 || uri.identifier != expected {
        return Err(invalid());
    }
    Ok(PathBuf::from(path))
}

/// Carry a tenant file's confinement through existing string-shaped runtime
/// TLS fields, caches, and file watchers without embedding its PEM bytes.
/// Tagged references remain distinct from trusted references to the same path.
pub(crate) fn bind_tenant_file_reference(
    value: &str,
    kind: MaterialKind,
) -> Result<Option<String>, MaterialError> {
    let source = CertSource::parse(value, kind);
    validate_source_field_kind(&source, kind)?;
    let path = match &source {
        CertSource::Uri(uri) if is_tenant_file_uri(uri) => Some(tenant_file_uri_path(uri)?),
        _ => source.as_file_path(),
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let path = path.to_str().ok_or_else(invalid_tenant_file_source)?;
    let mut options = match source {
        CertSource::Uri(uri) => {
            if uri.has_uri_userinfo() {
                return Err(invalid_tenant_file_source());
            }
            uri.options
        }
        _ => BTreeMap::new(),
    };
    options.insert(TENANT_FILE_PATH_OPTION.to_string(), path.to_string());
    let identifier = format!(
        "{TENANT_FILE_IDENTIFIER_PREFIX}{}",
        hex::encode(Sha256::digest(path.as_bytes()))
    );
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&options)
        .finish();
    Ok(Some(format!("file://{identifier}?{query}")))
}

/// The original pathname length for validation of a generated tenant reference.
/// Encoding the constraint must not reduce the ordinary file path length limit.
pub(crate) fn tenant_file_reference_path(value: &str) -> Result<Option<PathBuf>, MaterialError> {
    match CertSource::parse(value, MaterialKind::Unknown) {
        CertSource::Uri(uri) if is_tenant_file_uri(&uri) => tenant_file_uri_path(&uri).map(Some),
        _ => Ok(None),
    }
}

#[derive(Debug)]
pub enum MaterialError {
    Io {
        source_id: String,
        source: std::io::Error,
    },
    UnsupportedScheme {
        scheme: &'static str,
    },
    Secret {
        source_id: String,
        details: String,
    },
    InvalidSource {
        source_id: String,
        details: String,
    },
    /// A source selector (`?kind=`, a `managed://`/`acme://` fragment or
    /// collection, or a well-known secret field) contradicts the material kind
    /// its field expects (issue #7720).
    ///
    /// `rule` is fixed text built only from closed vocabulary (material kinds,
    /// collection names) and never from operator input, so it is rendered
    /// unquoted: the startup diagnostic sanitizer withholds every quoted span,
    /// and the rule is exactly what the operator must change. The source itself
    /// stays quoted and withheld. Same failure class as `InvalidSource`.
    IncompatibleSelector {
        source_id: String,
        rule: String,
    },
    /// Source material exceeded `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`.
    ///
    /// The Display form is intentionally source-redacted: it never includes
    /// filesystem paths, provider identifiers, secret names/values, PEM
    /// fragments, or credentials.
    Oversized {
        kind: MaterialKind,
        max_bytes: usize,
    },
    /// The closed failure class used when admission or resolution exceeds the
    /// configured end-to-end source deadline. It intentionally carries no URI,
    /// provider response, credential, or other attacker-shaped detail.
    DeadlineExceeded,
    /// The closed failure class used when bounded execution infrastructure is
    /// unavailable. Details from task panics/channel failures are withheld.
    ExecutorUnavailable,
}

impl fmt::Display for MaterialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { source_id, source } => write!(
                f,
                "failed to read TLS material from {source_id:?}: {:?}",
                source.to_string()
            ),
            Self::UnsupportedScheme { scheme } => write!(
                f,
                "TLS material source scheme {scheme:?} is not supported by this runtime loader"
            ),
            Self::Secret { source_id, details } => write!(
                f,
                "failed to resolve TLS material source {source_id:?}: {details:?}"
            ),
            Self::InvalidSource { source_id, details } => {
                write!(f, "invalid TLS material source {source_id:?}: {details:?}")
            }
            Self::IncompatibleSelector { source_id, rule } => {
                write!(f, "invalid TLS material source {source_id:?}: {rule}")
            }
            Self::Oversized { kind, max_bytes } => write!(
                f,
                "TLS {kind} material exceeds the configured maximum of \"{max_bytes}\" bytes"
            ),
            Self::DeadlineExceeded => f.write_str("TLS material source resolution timed out"),
            Self::ExecutorUnavailable => f.write_str("TLS material source executor is unavailable"),
        }
    }
}

impl std::error::Error for MaterialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // OS errors carry only a system error code and its fixed message.
            // Custom I/O errors can contain provider payloads and further raw
            // causes. Keep them accessible in the typed field, but never expose
            // them below the safely quoted Display through error-chain rendering.
            Self::Io { source, .. } if source.raw_os_error().is_some() => Some(source),
            _ => None,
        }
    }
}

impl MaterialError {
    /// Fixed-cardinality failure class safe for metrics, transition dedup, and
    /// the persisted event ring.
    pub fn failure_class(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::UnsupportedScheme { .. } => "unsupported_scheme",
            Self::Secret { .. } => "secret",
            Self::InvalidSource { .. } | Self::IncompatibleSelector { .. } => "invalid_source",
            Self::Oversized { .. } => "oversized",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::ExecutorUnavailable => "executor_unavailable",
        }
    }

    /// Event-log payload for a load failure.
    ///
    /// Closed classes for every variant except oversized, whose redacted
    /// Display (`exceeds the configured maximum`) is the stable classification
    /// the event log already documents. Dedup still keys on [`Self::failure_class`].
    pub fn event_detail(&self) -> String {
        match self {
            Self::Oversized { .. } => self.to_string(),
            _ => self.failure_class().to_string(),
        }
    }
}

pub struct MaterializedMaterial {
    pub bytes: SecretBytes,
    pub fingerprint: [u8; 32],
    pub version: Option<String>,
    pub fetched_at: SystemTime,
    pub source_kind: SourceScheme,
    /// **Operator-facing label only. Never an identity.**
    ///
    /// This is the redacted rendering of the source the material came from
    /// (`CertSource::redacted_source_id`): for a `vault://`/`aws://`/`azure://`/
    /// `gcp://` source it is the provider label with the identifier withheld, so
    /// two *different* references under one provider render identically. It is
    /// named `display_` rather than `source_id` precisely so that nothing can
    /// use it for equality, keying, filtering, or rotation detection by
    /// accident — every producer of this struct stamps a redacted value, and a
    /// consumer that needs to tell two sources apart must go back to the
    /// `CertSource` and call [`CertSource::source_id`].
    ///
    /// It exists as a field rather than being re-derived at each print site
    /// because it is interpolated into PEM-parse and verifier-construction
    /// failures across `tls::mod`, `tls::backend`, `dtls`, `identity::file_loader`,
    /// `config::types`, `config::mongo_store`, `ldap_auth`, `tcp_logging`,
    /// `ws_logging`, `soap_ws_security`, `spec_expose`, `http_client`, and
    /// `modes::mesh` — one producer is the only enforceable point.
    pub display_source_id: String,
    pub kind: MaterialKind,
}

impl fmt::Debug for MaterializedMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaterializedMaterial")
            .field("bytes", &self.bytes)
            .field("fingerprint", &hex::encode(self.fingerprint))
            .field("version", &self.version)
            .field("fetched_at", &self.fetched_at)
            .field("source_kind", &self.source_kind)
            // Redacted by construction — see the field's own documentation.
            .field("display_source_id", &self.display_source_id)
            .field("kind", &self.kind)
            .finish()
    }
}

impl MaterializedMaterial {
    /// `display_source_id` must already be redacted; callers pass
    /// [`CertSource::redacted_source_id`] or an equivalent non-secret label.
    pub fn from_bytes(
        bytes: Vec<u8>,
        source_kind: SourceScheme,
        display_source_id: String,
        kind: MaterialKind,
        version: Option<String>,
    ) -> Self {
        let mut fingerprint = [0_u8; 32];
        fingerprint.copy_from_slice(&Sha256::digest(&bytes));
        Self {
            bytes: SecretBytes::new(bytes),
            fingerprint,
            version,
            fetched_at: SystemTime::now(),
            source_kind,
            display_source_id,
            kind,
        }
    }
}

/// Synchronous materialization for startup paths.
pub fn load_material_blocking(
    source: &CertSource,
    fallback_kind: MaterialKind,
) -> Result<MaterializedMaterial, MaterialError> {
    let max_bytes = effective_tls_max_material_size_bytes()?;
    load_material_blocking_with(source, fallback_kind, max_bytes)
}

/// Synchronous materialization using an explicit byte ceiling.
///
/// Race-free for tests and for callers that already hold a validated snapshot
/// (for example `EnvConfig.tls_max_material_size_bytes`). Does not mutate any
/// process-global policy state. Validates `max_bytes` first so `0` /
/// `usize::MAX` cannot bypass the finite production posture.
pub fn load_material_blocking_with(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    load_material_blocking_with_tenant_roots(source, fallback_kind, max_bytes, None)
}

/// The shared loader with explicit roots for isolated regression tests.
/// Production callers use the immutable process policy via the public wrapper.
/// Production loads (no explicit roots) also honor the backend watcher's held
/// tenant refusals; see [`publish_held_refused_tenant_files`].
pub(crate) fn load_material_blocking_with_tenant_roots(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
    tenant_roots: Option<&[PathBuf]>,
) -> Result<MaterializedMaterial, MaterialError> {
    load_material_blocking_inner(
        source,
        fallback_kind,
        max_bytes,
        tenant_roots,
        tenant_roots.is_none(),
    )
}

/// The watcher's own fingerprint read. It must see a held tenant file
/// recover, so it alone ignores the hold it publishes.
pub(crate) fn load_material_blocking_for_watcher(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    load_material_blocking_inner(source, fallback_kind, max_bytes, None, false)
}

/// Async [`load_material_blocking_for_watcher`] on the shared executor.
pub(crate) async fn load_material_for_watcher(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let source = source.clone();
    effective_tls_source_executor()?
        .run_blocking(move || load_material_blocking_for_watcher(&source, fallback_kind, max_bytes))
        .await
}

/// Tenant file identifiers each watcher surface currently holds refused.
static HELD_REFUSED_TENANT_FILES: std::sync::LazyLock<
    arc_swap::ArcSwap<Vec<(&'static str, String)>>,
> = std::sync::LazyLock::new(|| arc_swap::ArcSwap::from_pointee(Vec::new()));

/// Publish the tenant files `surface`'s watcher last observed as refused.
///
/// Until the same watcher observes a file readable again, every production
/// load of that tenant reference fails closed. A cache, pool or client built
/// between two polls therefore cannot capture the file during a brief window
/// in which it resolved inside its root again: only the watcher's accepted
/// recovery, followed by its cache-draining rebuild, lifts the hold.
pub(crate) fn publish_held_refused_tenant_files(surface: &'static str, identifiers: Vec<String>) {
    let current = HELD_REFUSED_TENANT_FILES.load();
    let unchanged = current
        .iter()
        .filter(|(held_surface, _)| *held_surface == surface)
        .map(|(_, identifier)| identifier)
        .eq(identifiers.iter());
    if unchanged {
        return;
    }
    let _ = HELD_REFUSED_TENANT_FILES.rcu(|held| {
        let mut next: Vec<(&'static str, String)> = held
            .iter()
            .filter(|(held_surface, _)| *held_surface != surface)
            .cloned()
            .collect();
        next.extend(
            identifiers
                .iter()
                .map(|identifier| (surface, identifier.clone())),
        );
        next
    });
}

/// The watcher-facing tenant identifier of `source`, when it is a bound tenant
/// file reference.
pub(crate) fn tenant_file_identifier(source: &CertSource) -> Option<&str> {
    match source {
        CertSource::Uri(uri) if is_tenant_file_uri(uri) => Some(uri.identifier.as_str()),
        _ => None,
    }
}

fn tenant_file_held_refused(identifier: &str) -> bool {
    let held = HELD_REFUSED_TENANT_FILES.load();
    !held.is_empty() && held.iter().any(|(_, held)| held == identifier)
}

fn load_material_blocking_inner(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
    tenant_roots: Option<&[PathBuf]>,
    honor_watcher_hold: bool,
) -> Result<MaterializedMaterial, MaterialError> {
    let max_bytes = validate_explicit_tls_max_material_size_bytes(max_bytes)?;
    validate_source_field_kind(source, fallback_kind)?;
    match source {
        CertSource::Path(path) => load_file_material_with(path, fallback_kind, max_bytes),
        CertSource::InlinePem(secret) => {
            let pem = secret.expose_secret();
            enforce_material_byte_limit_with(pem.len(), fallback_kind, max_bytes)?;
            Ok(MaterializedMaterial::from_bytes(
                pem.as_bytes().to_vec(),
                SourceScheme::File,
                "inline-pem:<redacted>".to_string(),
                fallback_kind,
                None,
            ))
        }
        CertSource::Uri(uri) if uri.scheme == SourceScheme::File => {
            if uri.has_uri_userinfo() {
                return Err(MaterialError::InvalidSource {
                    source_id: uri.redacted_source_id(),
                    details: "file URI credentials are not permitted".to_string(),
                });
            }
            if is_tenant_file_uri(uri) {
                let path = tenant_file_uri_path(uri)?;
                if honor_watcher_hold && tenant_file_held_refused(&uri.identifier) {
                    return Err(invalid_tenant_file_source());
                }
                let effective_roots;
                let roots = match tenant_roots {
                    Some(roots) => roots,
                    None => {
                        effective_roots = effective_mesh_tenant_tls_file_roots();
                        &effective_roots
                    }
                };
                return load_tenant_file_material_with(&path, fallback_kind, roots, max_bytes);
            }
            let path =
                uri_file_path(&uri.identifier).ok_or_else(|| MaterialError::InvalidSource {
                    source_id: uri.redacted_source_id(),
                    details: "file URI has no path".to_string(),
                })?;
            let kind = if uri.kind == MaterialKind::Unknown {
                fallback_kind
            } else {
                uri.kind
            };
            load_file_material_with(Path::new(&path), kind, max_bytes)
        }
        CertSource::Uri(uri)
            if matches!(
                uri.scheme,
                SourceScheme::Vault | SourceScheme::Aws | SourceScheme::Azure | SourceScheme::Gcp
            ) =>
        {
            load_secret_material_with(uri, fallback_kind, max_bytes)
        }
        CertSource::Uri(uri) if uri.scheme == SourceScheme::K8sSecret => {
            load_k8s_secret_material_with(uri, fallback_kind, max_bytes)
        }
        CertSource::Uri(uri) if uri.scheme == SourceScheme::Acme => {
            load_acme_material_with(uri, fallback_kind, max_bytes)
        }
        CertSource::Uri(uri) if uri.scheme == SourceScheme::Managed => {
            load_managed_material_with(uri, fallback_kind, max_bytes)
        }
        // `system://` lands here on purpose. It names the built-in webpki trust
        // anchors, so there is nothing to materialize; every consumer must
        // branch on `CertSource::is_system_trust_roots` before reaching a
        // loader. `UnsupportedScheme` is the non-fatal outcome config
        // validation already treats as "not a loadable source", which is
        // exactly right here.
        CertSource::Uri(uri) => Err(MaterialError::UnsupportedScheme {
            scheme: uri.scheme.as_str(),
        }),
    }
}

/// Why a TLS material reference was refused for a namespace-scoped author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedMaterialReferenceRefusal {
    /// A `k8s://` reference naming a Secret outside the owning namespace, or
    /// one that does not parse as a Kubernetes Secret reference at all.
    ForeignNamespaceSecret,
    /// A store the gateway reaches with its own credentials (`vault`, `aws`,
    /// `azure`, `gcp`, `managed`, `acme`, `pkcs11`).
    GatewayCredentialStore,
    /// A path (or `file://`) on the gateway's own filesystem where the caller
    /// admits no files (no tenant file roots configured).
    GatewayLocalFile,
    /// A path that is not absolute, contains `..`, or does not stay under one
    /// of the configured tenant file roots (after symlink resolution, when
    /// checked at load time).
    FileOutsideTenantRoots,
}

impl ScopedMaterialReferenceRefusal {
    /// Fixed operator-facing reason. Never carries the configured value.
    pub fn reason(self) -> &'static str {
        match self {
            Self::ForeignNamespaceSecret => {
                "a Kubernetes Secret reference must name a Secret in the namespace of the \
                 resource that references it"
            }
            Self::GatewayCredentialStore => {
                "secret-manager, managed, ACME, and PKCS#11 stores are read with the gateway \
                 credentials and are not available to namespace-scoped configuration"
            }
            Self::GatewayLocalFile => {
                "files on the gateway filesystem are not available to namespace-scoped \
                 configuration"
            }
            Self::FileOutsideTenantRoots => {
                "a file must be an absolute path without `..` that stays, after symlink \
                 resolution, under a directory listed in `FERRUM_MESH_TENANT_TLS_FILE_ROOTS`"
            }
        }
    }
}

/// Decide whether a TLS material reference authored inside `owner_namespace`
/// may be resolved by the gateway on that author's behalf.
///
/// The gateway resolves every reference with its OWN identity — its Kubernetes
/// ServiceAccount, cloud credentials, managed store, and filesystem — so a
/// reference written by a namespace tenant must not reach material outside that
/// tenant's namespace. Admitted: inline PEM, the `system://` trust-root
/// sentinel, `k8s://<owner_namespace>/…`, and a local file only when it is
/// lexically contained in one of `tenant_file_roots` (see
/// [`check_tenant_file_path`]). An empty `tenant_file_roots` admits no file.
/// Every other scheme is refused.
///
/// This is a static check: it never resolves the reference, so its verdict
/// cannot disclose whether the referenced material exists. The node that
/// loads an admitted file re-checks it after symlink resolution with
/// [`check_tenant_file_reference_resolved`].
pub fn check_namespace_scoped_material_reference(
    value: &str,
    kind: MaterialKind,
    owner_namespace: &str,
    tenant_file_roots: &[PathBuf],
) -> Result<(), ScopedMaterialReferenceRefusal> {
    let uri = match CertSource::parse(value, kind) {
        CertSource::InlinePem(_) => return Ok(()),
        CertSource::Path(path) => return check_tenant_file_path(&path, tenant_file_roots),
        CertSource::Uri(uri) => uri,
    };
    match uri.scheme {
        SourceScheme::System => Ok(()),
        SourceScheme::File => {
            let path = if is_tenant_file_uri(&uri) {
                tenant_file_uri_path(&uri)
                    .map_err(|_| ScopedMaterialReferenceRefusal::FileOutsideTenantRoots)?
            } else {
                PathBuf::from(uri_file_path(&uri.identifier).unwrap_or_default())
            };
            check_tenant_file_path(&path, tenant_file_roots)
        }
        SourceScheme::K8sSecret => match K8sSecretReference::parse(&uri, kind) {
            Ok(reference)
                if !owner_namespace.is_empty() && reference.namespace == owner_namespace =>
            {
                Ok(())
            }
            _ => Err(ScopedMaterialReferenceRefusal::ForeignNamespaceSecret),
        },
        SourceScheme::Vault
        | SourceScheme::Aws
        | SourceScheme::Azure
        | SourceScheme::Gcp
        | SourceScheme::Acme
        | SourceScheme::Managed
        | SourceScheme::Pkcs11 => Err(ScopedMaterialReferenceRefusal::GatewayCredentialStore),
    }
}

/// Lexical tenant-file admission: `path` must be absolute, contain no `..`
/// component, and sit under one of `tenant_file_roots` (component-wise, so
/// `/certs-other` is not under `/certs`). An empty root list admits nothing.
pub fn check_tenant_file_path(
    path: &Path,
    tenant_file_roots: &[PathBuf],
) -> Result<(), ScopedMaterialReferenceRefusal> {
    if tenant_file_roots.is_empty() {
        return Err(ScopedMaterialReferenceRefusal::GatewayLocalFile);
    }
    let has_parent_component = path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    let contained = path.is_absolute()
        && !has_parent_component
        && tenant_file_roots
            .iter()
            .any(|root| tenant_path_has_root(path, root, true));
    if contained {
        Ok(())
    } else {
        Err(ScopedMaterialReferenceRefusal::FileOutsideTenantRoots)
    }
}

fn tenant_path_has_root(path: &Path, root: &Path, lexical: bool) -> bool {
    #[cfg(windows)]
    {
        windows_file::strip_root(path, root, lexical).is_some()
    }
    #[cfg(not(windows))]
    {
        let _ = lexical;
        path.starts_with(root)
    }
}

/// Load-time re-check of a tenant file reference on the node that reads it.
///
/// Non-file references pass (they were decided by
/// [`check_namespace_scoped_material_reference`]). A file must pass the
/// lexical check AND its symlink-resolved path must stay under the
/// symlink-resolved form of one of `tenant_file_roots`, so a link planted
/// inside a root cannot point the gateway at a file outside it. A path that
/// cannot be resolved (missing, unreadable directory) is refused.
pub fn check_tenant_file_reference_resolved(
    value: &str,
    kind: MaterialKind,
    tenant_file_roots: &[PathBuf],
) -> Result<(), ScopedMaterialReferenceRefusal> {
    let source = CertSource::parse(value, kind);
    let path = match &source {
        CertSource::Uri(uri) if is_tenant_file_uri(uri) => Some(
            tenant_file_uri_path(uri)
                .map_err(|_| ScopedMaterialReferenceRefusal::FileOutsideTenantRoots)?,
        ),
        _ => source.as_file_path(),
    };
    let Some(path) = path else {
        return Ok(());
    };
    check_tenant_file_path(&path, tenant_file_roots)?;
    let Ok(resolved) = std::fs::canonicalize(&path) else {
        return Err(ScopedMaterialReferenceRefusal::FileOutsideTenantRoots);
    };
    let contained = tenant_file_roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .any(|root| tenant_path_has_root(&resolved, &root, false));
    if contained {
        Ok(())
    } else {
        Err(ScopedMaterialReferenceRefusal::FileOutsideTenantRoots)
    }
}

/// Read the object securely opened beneath an allowed root, preserving the
/// original reference for rotation. Roots and their ancestors are trusted
/// operator inputs; components below an opened root may be replaced by tenants.
pub(crate) fn load_tenant_file_material_with(
    path: &Path,
    kind: MaterialKind,
    tenant_file_roots: &[PathBuf],
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let max_bytes = validate_explicit_tls_max_material_size_bytes(max_bytes)?;
    let invalid = || invalid_tenant_file_source();
    check_tenant_file_path(path, tenant_file_roots).map_err(|_| invalid())?;
    let resolved = std::fs::canonicalize(path).map_err(|_| invalid())?;
    let root = tenant_file_roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .find(|root| tenant_path_has_root(&resolved, root, false))
        .ok_or_else(invalid)?;
    // Canonicalization permits stable in-root links (including projected
    // Secret ..data links); the anchored walk refuses swapped symlink components.
    let file = open_resolved_tenant_file(&root, &resolved).map_err(|_| invalid())?;
    let metadata = file.metadata().map_err(|_| invalid())?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    if metadata.len() > max_bytes as u64 {
        return Err(MaterialError::Oversized { kind, max_bytes });
    }
    let bytes = read_bounded_material_bytes(file, kind, max_bytes)?;
    Ok(MaterializedMaterial::from_bytes(
        bytes,
        SourceScheme::File,
        path.display().to_string(),
        kind,
        None,
    ))
}

#[cfg(unix)]
pub(crate) fn open_resolved_tenant_file(
    root: &Path,
    resolved: &Path,
) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    let invalid = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let relative = resolved.strip_prefix(root).map_err(|_| invalid())?;
    let mut names = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => names.push(name),
            _ => return Err(invalid()),
        }
    }
    let Some((last, directories)) = names.split_last() else {
        return Err(invalid());
    };
    // The canonical root can be a real mount or resolve through an operator
    // alias (e.g. /var on macOS). Its ancestors are operator-controlled.
    let mut directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    for (name, is_directory) in directories
        .iter()
        .map(|name| (*name, true))
        .chain(std::iter::once((*last, false)))
    {
        let name = CString::new(name.as_bytes()).map_err(|_| invalid())?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if is_directory {
                libc::O_DIRECTORY
            } else {
                libc::O_NONBLOCK
            };
        // SAFETY: the directory descriptor is owned and open, and the name is
        // NUL-terminated. A successful descriptor is immediately owned by File.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned descriptor on success.
        directory = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(directory)
}

#[cfg(windows)]
pub(crate) fn open_resolved_tenant_file(
    root: &Path,
    resolved: &Path,
) -> std::io::Result<std::fs::File> {
    windows_file::open(root, resolved)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_resolved_tenant_file(
    _root: &Path,
    _resolved: &Path,
) -> std::io::Result<std::fs::File> {
    // No ordinary File::open fallback: std does not offer component-relative
    // no-reparse-point traversal on every supported non-Unix platform.
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Immutable process snapshot of `FERRUM_MESH_TENANT_TLS_FILE_ROOTS`.
///
/// Installed from `EnvConfig` so the Kubernetes translator, mesh slice
/// validation, and DestinationRule application share one validated value.
/// Identical reinstall is accepted; a different value fails closed.
static MESH_TENANT_TLS_FILE_ROOTS: OnceLock<Vec<PathBuf>> = OnceLock::new();

/// Install the validated tenant TLS file roots for this process.
pub fn install_mesh_tenant_tls_file_roots(roots: Vec<PathBuf>) -> Result<(), String> {
    let installed = MESH_TENANT_TLS_FILE_ROOTS.get_or_init(|| roots.clone());
    if *installed == roots {
        Ok(())
    } else {
        Err(format!(
            "{} is already installed with a different value for this process",
            crate::config::env_config::MESH_TENANT_TLS_FILE_ROOTS_KEY
        ))
    }
}

/// Effective tenant TLS file roots: the installed snapshot, or the shared
/// parse of the configured value when none is installed yet. A malformed
/// value admits no file here; `EnvConfig` refuses startup on the same value.
pub fn effective_mesh_tenant_tls_file_roots() -> Vec<PathBuf> {
    if let Some(roots) = MESH_TENANT_TLS_FILE_ROOTS.get() {
        return roots.clone();
    }
    crate::config::env_config::parse_mesh_tenant_tls_file_roots(
        crate::config::conf_file::resolve_ferrum_var(
            crate::config::env_config::MESH_TENANT_TLS_FILE_ROOTS_KEY,
        )
        .as_deref(),
    )
    .unwrap_or_default()
}

/// Reject explicit material selectors in a source reference that contradict
/// the material kind its configured field expects (issue #5959).
///
/// Besides the field it is configured in, a reference can name its material
/// through a `?kind=` hint, a scheme-specific fragment or data key
/// (`managed://…#cert`, `acme://…#key`, `k8s://…#ca.crt`, `vault://…#ca`), and
/// for `managed://` / `acme://` a collection path segment (`ca-bundles/`,
/// `certificates/`). Each used to be honored or ignored without consulting the
/// field, so `backend_tls_server_ca_cert_path:
/// managed://certificates/<id>#cert` loaded a leaf certificate and its chain
/// into a trust store. Now a CA field accepts only CA selectors (`#ca`,
/// `#ca-bundle`, `ca-bundles/`, Kubernetes `ca.crt`), a certificate field only
/// certificate selectors, and a key field only key selectors.
///
/// `field_kind` is the kind the owning field declares; `Unknown` means the
/// caller has no field kind and the reference's own selectors decide. Paths,
/// inline PEM, and `system://` carry no selectors. A Kubernetes data key or
/// provider secret field that names no material kind (`custom.pem`) is the
/// operator's own naming and stays admitted.
///
/// Every load ([`load_material_blocking_with`]) runs this before resolving
/// anything, and config validation runs it without loading
/// (`config::types::validate_tls_material_source_field` and `EnvConfig`
/// validation), so an incompatible reference is an admission error rather than
/// a handshake failure.
pub fn validate_source_field_kind(
    source: &CertSource,
    field_kind: MaterialKind,
) -> Result<(), MaterialError> {
    let CertSource::Uri(uri) = source else {
        return Ok(());
    };
    if field_kind == MaterialKind::Unknown || uri.scheme == SourceScheme::System {
        return Ok(());
    }
    if let Some(hint) = uri.options.get("kind") {
        let details = match MaterialKind::parse(hint) {
            Some(kind) if kind == field_kind => None,
            Some(kind) => Some(format!(
                "`kind` option selects {kind} material, but this field expects {field_kind} \
                 material"
            )),
            None => Some(format!(
                "`kind` option is not a recognized material kind; this field expects \
                 {field_kind} material"
            )),
        };
        if let Some(details) = details {
            return Err(incompatible_source_selector(uri, details));
        }
    }
    match uri.scheme {
        // Only a kind/collection contradiction is a fixed rule. Any other
        // parse failure (an invalid id, an unknown fragment) echoes part of the
        // reference, so it keeps the quoted, withheld `InvalidSource` form.
        SourceScheme::Managed => {
            crate::tls::managed::validate_source_reference_kind(&uri.identifier, field_kind)
                .map_err(|error| match error {
                    crate::tls::managed::ManagedTlsError::IncompatibleReference(_) => {
                        incompatible_source_selector(uri, error.to_string())
                    }
                    other => MaterialError::InvalidSource {
                        source_id: uri.redacted_source_id(),
                        details: other.to_string(),
                    },
                })
        }
        SourceScheme::Acme => {
            crate::tls::acme::validate_source_reference_kind(&uri.identifier, field_kind).map_err(
                |error| match error {
                    crate::tls::acme::AcmeError::IncompatibleReference(_) => {
                        incompatible_source_selector(uri, error.to_string())
                    }
                    other => MaterialError::InvalidSource {
                        source_id: uri.redacted_source_id(),
                        details: other.to_string(),
                    },
                },
            )
        }
        SourceScheme::K8sSecret => K8sSecretReference::parse(uri, field_kind).map(|_| ()),
        // Vault and AWS select a field of the stored secret with `#<field>`.
        // Field names are operator-chosen; only one that names a material kind
        // (a material-kind word or a well-known key such as `tls.crt`) is a
        // selector this check can contradict.
        SourceScheme::Vault | SourceScheme::Aws => {
            let selected = uri
                .identifier
                .split_once('#')
                .and_then(|(_, field)| well_known_material_key_kind(field));
            match selected {
                Some(kind) if kind != field_kind => {
                    let details = format!(
                        "secret field selects {kind} material, but this field expects \
                         {field_kind} material"
                    );
                    Err(incompatible_source_selector(uri, details))
                }
                _ => Ok(()),
            }
        }
        // These schemes carry no kind selector beyond the `kind` option
        // checked above (`System` already returned). Listed explicitly so a
        // new scheme must decide how its selectors are checked.
        SourceScheme::File
        | SourceScheme::Azure
        | SourceScheme::Gcp
        | SourceScheme::Pkcs11
        | SourceScheme::System => Ok(()),
    }
}

/// `rule` must be fixed text from closed vocabulary; see
/// [`MaterialError::IncompatibleSelector`].
fn incompatible_source_selector(uri: &CertSourceUri, rule: String) -> MaterialError {
    MaterialError::IncompatibleSelector {
        source_id: uri.redacted_source_id(),
        rule,
    }
}

impl TlsSourceExecutor {
    /// Build an isolated executor policy. Production installs one process-wide;
    /// the public constructor exists so deterministic tests can use a private
    /// semaphore and paused Tokio clock without mutating global state.
    pub fn new(max_blocking_concurrency: usize, deadline: Duration) -> Result<Self, MaterialError> {
        let max_deadline = Duration::from_secs(
            crate::config::env_config::HARD_MAX_TLS_SOURCE_LOAD_TIMEOUT_SECONDS,
        );
        if max_blocking_concurrency == 0
            || max_blocking_concurrency
                > crate::config::env_config::HARD_MAX_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY
            || deadline.is_zero()
            || deadline > max_deadline
        {
            return Err(MaterialError::InvalidSource {
                source_id: "tls-source-executor".to_string(),
                details: "TLS source execution policy is outside the supported bounds".to_string(),
            });
        }
        let background_permits = max_blocking_concurrency
            - tls_source_request_path_reserved_permits(max_blocking_concurrency);
        let prebuild_permits = tls_source_prebuild_permits(max_blocking_concurrency);
        Ok(Self {
            blocking_limit: Arc::new(Semaphore::new(max_blocking_concurrency)),
            background_limit: Arc::new(Semaphore::new(background_permits)),
            prebuild_limit: Arc::new(Semaphore::new(prebuild_permits)),
            released: Arc::new(Notify::new()),
            max_blocking_concurrency,
            deadline,
        })
    }

    /// Execute blocking source work without occupying a Tokio worker. The
    /// deadline includes semaphore admission. Once admitted, the owned permit
    /// moves into the blocking closure, so timing out the waiter cannot release
    /// capacity while an abandoned OS operation is still running.
    pub async fn run_blocking<T, F>(&self, operation: F) -> Result<T, MaterialError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, MaterialError> + Send + 'static,
    {
        self.run_blocking_result(operation).await?
    }

    /// Variant that preserves a caller-owned error type. This lets TLS
    /// rebuild closures run on the same executor without flattening their
    /// validation diagnostics into an executor failure.
    ///
    /// Every caller of this deadline-bound form is background work (runtime
    /// refreshes and reconcile), so it is admitted under
    /// [`TlsSourceAdmission::Background`] and cannot take the slots reserved
    /// for cold request-path backend TLS builds.
    pub async fn run_blocking_result<T, E, F>(
        &self,
        operation: F,
    ) -> Result<Result<T, E>, MaterialError>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce() -> Result<T, E> + Send + 'static,
    {
        let deadline = tokio::time::Instant::now() + self.deadline;
        let permits = tokio::time::timeout_at(deadline, self.admit(TlsSourceAdmission::Background))
            .await
            .map_err(|_| MaterialError::DeadlineExceeded)??;
        let operation_deadline = std::time::Instant::now() + self.deadline;
        let task = tokio::task::spawn_blocking(move || {
            let _permits = permits;
            let _deadline = TlsSourceOperationDeadline::enter(operation_deadline);
            operation()
        });
        let result = tokio::time::timeout_at(deadline, task)
            .await
            .map_err(|_| MaterialError::DeadlineExceeded)?
            .map_err(|_| MaterialError::ExecutorUnavailable)?;
        Ok(result)
    }

    /// Run blocking source work to completion with no caller-side deadline.
    ///
    /// For owners that bound their own waiters and want a slow but successful
    /// result instead of discarding it (the backend TLS config cache publishes
    /// a late success so the next request hits the cache). Admission still
    /// goes through the same process-wide semaphore, and once admitted the
    /// operation carries an absolute deadline of
    /// [`Self::background_build_deadline`] from admission. Every remote source
    /// wait inside it keeps the per-source budget [`Self::deadline`], capped by
    /// what remains of that operation deadline (see
    /// [`remaining_tls_source_operation_budget`]). Local blocking syscalls are
    /// not interruptible and are not bounded by either.
    ///
    /// Admitted as [`TlsSourceAdmission::RequestPath`]; see
    /// [`Self::run_blocking_result_to_completion_with`] for the background form.
    pub async fn run_blocking_result_to_completion<T, E, F>(
        &self,
        operation: F,
    ) -> Result<Result<T, E>, MaterialError>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce() -> Result<T, E> + Send + 'static,
    {
        self.run_blocking_result_to_completion_with(TlsSourceAdmission::RequestPath, operation)
            .await
    }

    /// [`Self::run_blocking_result_to_completion`] under an explicit admission
    /// class.
    pub async fn run_blocking_result_to_completion_with<T, E, F>(
        &self,
        admission: TlsSourceAdmission,
        operation: F,
    ) -> Result<Result<T, E>, MaterialError>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce() -> Result<T, E> + Send + 'static,
    {
        let permits = self.admit(admission).await?;
        self.run_admitted_to_completion(permits, operation).await
    }

    /// [`Self::run_blocking_result_to_completion`] for an operation whose
    /// permits the caller already holds (see [`Self::admit`]). The permits
    /// move into the blocking task and are released when it returns.
    pub async fn run_admitted_to_completion<T, E, F>(
        &self,
        permits: TlsSourcePermits,
        operation: F,
    ) -> Result<Result<T, E>, MaterialError>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce() -> Result<T, E> + Send + 'static,
    {
        let operation_deadline = std::time::Instant::now() + self.background_build_deadline();
        tokio::task::spawn_blocking(move || {
            let _permits = permits;
            let _deadline = TlsSourceOperationDeadline::enter(operation_deadline);
            operation()
        })
        .await
        .map_err(|_| MaterialError::ExecutorUnavailable)
    }

    /// Acquire the permits `admission` needs. Background work takes its
    /// class permit first and only then a process-wide one, so it never holds
    /// a process-wide slot while queued and can never occupy more than
    /// [`Self::background_blocking_concurrency`] of them. Prebuilds wait for
    /// idle capacity instead (see [`TlsSourceAdmission::Prebuild`]).
    ///
    /// Callers that must not publish work before it can run (the backend TLS
    /// config prebuild) admit first and then hand the permits to
    /// [`Self::run_admitted_to_completion`].
    pub async fn admit(
        &self,
        admission: TlsSourceAdmission,
    ) -> Result<TlsSourcePermits, MaterialError> {
        let background = match admission {
            TlsSourceAdmission::RequestPath => None,
            TlsSourceAdmission::Background => Some(
                Arc::clone(&self.background_limit)
                    .acquire_owned()
                    .await
                    .map_err(|_| MaterialError::ExecutorUnavailable)?,
            ),
            TlsSourceAdmission::Prebuild => return self.admit_prebuild().await,
        };
        let blocking = Arc::clone(&self.blocking_limit)
            .acquire_owned()
            .await
            .map_err(|_| MaterialError::ExecutorUnavailable)?;
        Ok(self.permits(blocking, background, None))
    }

    /// Prebuild admission. Queues only on the prebuild gate; the shared
    /// semaphores are only ever tried, so a prebuild never waits in line
    /// ahead of request-path or background work, and it is admitted only when
    /// that leaves a background slot free.
    async fn admit_prebuild(&self) -> Result<TlsSourcePermits, MaterialError> {
        if self.prebuild_concurrency() == 0 {
            return Err(MaterialError::ExecutorUnavailable);
        }
        let prebuild = Arc::clone(&self.prebuild_limit)
            .acquire_owned()
            .await
            .map_err(|_| MaterialError::ExecutorUnavailable)?;
        loop {
            let mut released = std::pin::pin!(self.released.notified());
            // Registered before the capacity check, so a release landing
            // between the check and the await still wakes this prebuild.
            released.as_mut().enable();
            if let Some((background, blocking)) = self.try_admit_idle_background() {
                return Ok(self.permits(blocking, Some(background), Some(prebuild)));
            }
            released.await;
        }
    }

    /// A background and a process-wide permit, only if both are free now and
    /// taking them still leaves a background slot free.
    fn try_admit_idle_background(&self) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let background_limit = Arc::clone(&self.background_limit);
        let background = background_limit.try_acquire_owned().ok()?;
        if self.background_limit.available_permits() == 0 {
            return None;
        }
        let blocking_limit = Arc::clone(&self.blocking_limit);
        let blocking = blocking_limit.try_acquire_owned().ok()?;
        Some((background, blocking))
    }

    fn permits(
        &self,
        blocking: OwnedSemaphorePermit,
        background: Option<OwnedSemaphorePermit>,
        prebuild: Option<OwnedSemaphorePermit>,
    ) -> TlsSourcePermits {
        TlsSourcePermits {
            blocking: Some(blocking),
            background,
            prebuild,
            released: Arc::clone(&self.released),
        }
    }

    /// Process-wide blocking admission bound. Reinstall equality uses this
    /// getter so the bin target and tests share one reader.
    pub fn max_blocking_concurrency(&self) -> usize {
        self.max_blocking_concurrency
    }

    /// Process-wide slots background work may occupy: the whole budget minus
    /// [`tls_source_request_path_reserved_permits`].
    pub fn background_blocking_concurrency(&self) -> usize {
        self.max_blocking_concurrency
            - tls_source_request_path_reserved_permits(self.max_blocking_concurrency)
    }

    /// Prebuilds that may run at once; see [`tls_source_prebuild_permits`].
    pub fn prebuild_concurrency(&self) -> usize {
        tls_source_prebuild_permits(self.max_blocking_concurrency)
    }

    /// Process-wide slots currently free, for tests that pin the reservation.
    pub fn available_blocking_permits(&self) -> usize {
        self.blocking_limit.available_permits()
    }

    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Whole-operation cap for [`Self::run_blocking_result_to_completion`]:
    /// [`TLS_SOURCE_BACKGROUND_BUILD_BUDGET_MULTIPLIER`] times the per-source
    /// budget [`Self::deadline`].
    pub fn background_build_deadline(&self) -> Duration {
        let multiplier = TLS_SOURCE_BACKGROUND_BUILD_BUDGET_MULTIPLIER;
        self.deadline.saturating_mul(multiplier)
    }
}

/// Permits one admitted executor operation holds until its blocking closure
/// returns. Dropped inside the blocking task, so a timed-out waiter cannot
/// release capacity while the abandoned operation still runs.
pub struct TlsSourcePermits {
    blocking: Option<OwnedSemaphorePermit>,
    background: Option<OwnedSemaphorePermit>,
    prebuild: Option<OwnedSemaphorePermit>,
    released: Arc<Notify>,
}

impl Drop for TlsSourcePermits {
    fn drop(&mut self) {
        // Give the capacity back before waking prebuilds that wait for idle
        // capacity, so a woken prebuild finds it.
        drop(self.blocking.take());
        drop(self.background.take());
        drop(self.prebuild.take());
        self.released.notify_waiters();
    }
}

/// Install the immutable process-wide TLS source execution policy.
pub fn install_tls_source_execution_policy(
    max_blocking_concurrency: usize,
    timeout_seconds: u64,
) -> Result<(), MaterialError> {
    let candidate = TlsSourceExecutor::new(
        max_blocking_concurrency,
        Duration::from_secs(timeout_seconds),
    )?;
    if let Some(existing) = TLS_SOURCE_EXECUTION_POLICY.get() {
        return if existing.max_blocking_concurrency() == candidate.max_blocking_concurrency()
            && existing.deadline() == candidate.deadline()
        {
            Ok(())
        } else {
            Err(MaterialError::InvalidSource {
                source_id: "tls-source-executor".to_string(),
                details: "TLS source execution policy is already installed with a different value"
                    .to_string(),
            })
        };
    }
    match TLS_SOURCE_EXECUTION_POLICY.set(candidate.clone()) {
        Ok(()) => Ok(()),
        Err(_) => match TLS_SOURCE_EXECUTION_POLICY.get() {
            Some(existing) => {
                if existing.max_blocking_concurrency() == candidate.max_blocking_concurrency()
                    && existing.deadline() == candidate.deadline()
                {
                    Ok(())
                } else {
                    Err(MaterialError::InvalidSource {
                        source_id: "tls-source-executor".to_string(),
                        details: "TLS source execution policy install raced with a different value"
                            .to_string(),
                    })
                }
            }
            None => Err(MaterialError::ExecutorUnavailable),
        },
    }
}

pub(crate) fn effective_tls_source_executor() -> Result<TlsSourceExecutor, MaterialError> {
    if let Some(executor) = TLS_SOURCE_EXECUTION_POLICY.get() {
        return Ok(executor.clone());
    }
    let (max_blocking_concurrency, timeout_seconds) =
        crate::config::env_config::parse_tls_source_execution_policy(
            crate::config::conf_file::resolve_ferrum_var(
                crate::config::env_config::TLS_SOURCE_MAX_BLOCKING_CONCURRENCY_KEY,
            )
            .as_deref(),
            crate::config::conf_file::resolve_ferrum_var(
                crate::config::env_config::TLS_SOURCE_LOAD_TIMEOUT_SECONDS_KEY,
            )
            .as_deref(),
        )
        .map_err(|details| MaterialError::InvalidSource {
            source_id: "tls-source-executor".to_string(),
            details,
        })?;
    let candidate = TlsSourceExecutor::new(
        max_blocking_concurrency,
        Duration::from_secs(timeout_seconds),
    )?;
    match TLS_SOURCE_EXECUTION_POLICY.set(candidate.clone()) {
        Ok(()) => Ok(candidate),
        Err(_) => TLS_SOURCE_EXECUTION_POLICY
            .get()
            .cloned()
            .ok_or(MaterialError::ExecutorUnavailable),
    }
}

pub(crate) async fn run_tls_source_blocking_result<T, E, F>(
    operation: F,
) -> Result<Result<T, E>, MaterialError>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    effective_tls_source_executor()?
        .run_blocking_result(operation)
        .await
}

/// Materialize one source on the shared bounded blocking executor.
pub async fn load_material(
    source: &CertSource,
    fallback_kind: MaterialKind,
) -> Result<MaterializedMaterial, MaterialError> {
    let max_bytes = effective_tls_max_material_size_bytes()?;
    load_material_with(source, fallback_kind, max_bytes).await
}

/// Materialize one source with an explicit byte ceiling on the shared bounded
/// blocking executor and under the configured end-to-end deadline.
pub async fn load_material_with(
    source: &CertSource,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let source = source.clone();
    effective_tls_source_executor()?
        .run_blocking(move || load_material_blocking_with(&source, fallback_kind, max_bytes))
        .await
}

/// Validate an explicit TLS material byte ceiling before any read, conversion,
/// clone, or store.
///
/// Rejects `0` (never unlimited). Caps values above
/// [`crate::config::env_config::HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES`] so
/// hostile callers cannot pass `usize::MAX` and make bounded readers
/// practically unbounded. Does not mutate process-global policy state.
pub fn validate_explicit_tls_max_material_size_bytes(
    max_bytes: usize,
) -> Result<usize, MaterialError> {
    if max_bytes < crate::config::env_config::MIN_TLS_MAX_MATERIAL_SIZE_BYTES {
        return Err(MaterialError::InvalidSource {
            source_id: "tls-material-size".to_string(),
            details: format!(
                "TLS material byte ceiling must be at least {} byte; 0 is not unlimited",
                crate::config::env_config::MIN_TLS_MAX_MATERIAL_SIZE_BYTES
            ),
        });
    }
    Ok(max_bytes.min(crate::config::env_config::HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES))
}

/// Install the validated TLS material byte ceiling for this process.
///
/// Accepts an identical repeated value. Fails closed when a different value is
/// already installed so `EnvConfig` cannot retain a field that disagrees with
/// the authoritative runtime ceiling. Does not silently rewrite `0` to `1`.
pub fn install_tls_max_material_size_bytes(max_bytes: usize) -> Result<(), MaterialError> {
    let validated = validate_explicit_tls_max_material_size_bytes(max_bytes)?;
    if let Some(existing) = TLS_MAX_MATERIAL_SIZE_BYTES.get() {
        return if *existing == validated {
            Ok(())
        } else {
            Err(MaterialError::InvalidSource {
                source_id: "tls-material-size".to_string(),
                details: "TLS material byte ceiling is already installed with a different value \
                     for this process"
                    .to_string(),
            })
        };
    }
    match TLS_MAX_MATERIAL_SIZE_BYTES.set(validated) {
        Ok(()) => Ok(()),
        Err(_) => match TLS_MAX_MATERIAL_SIZE_BYTES.get() {
            Some(existing) if *existing == validated => Ok(()),
            Some(_) => Err(MaterialError::InvalidSource {
                source_id: "tls-material-size".to_string(),
                details: "TLS material byte ceiling is already installed with a different value \
                     for this process"
                    .to_string(),
            }),
            None => Err(MaterialError::InvalidSource {
                source_id: "tls-material-size".to_string(),
                details: "TLS material byte ceiling install raced and left no installed value"
                    .to_string(),
            }),
        },
    }
}

/// Snapshot installed by [`install_tls_max_material_size_bytes`], if any.
pub fn installed_tls_max_material_size_bytes() -> Option<usize> {
    TLS_MAX_MATERIAL_SIZE_BYTES.get().copied()
}

/// Effective material byte ceiling from the immutable runtime snapshot, or the
/// shared EnvConfig/free-helper parse when no snapshot is installed yet.
pub fn effective_tls_max_material_size_bytes() -> Result<usize, MaterialError> {
    if let Some(max_bytes) = installed_tls_max_material_size_bytes() {
        return Ok(max_bytes);
    }
    // Shared EnvConfig/free-loader parse path; tests call
    // `parse_tls_max_material_size_bytes` directly for race-free env isolation.
    crate::config::env_config::parse_tls_max_material_size_bytes(
        crate::config::conf_file::resolve_ferrum_var(
            crate::config::env_config::TLS_MAX_MATERIAL_SIZE_BYTES_KEY,
        )
        .as_deref(),
    )
    .map_err(|details| MaterialError::InvalidSource {
        source_id: "tls-material-size".to_string(),
        details,
    })
}

/// Reject `len` when it exceeds an explicit TLS material byte ceiling.
///
/// Validates `max_bytes` first (`0` rejected; values above the hard maximum
/// capped) so public helpers remain safe for hostile/arbitrary ceilings.
pub fn enforce_material_byte_limit_with(
    len: usize,
    kind: MaterialKind,
    max_bytes: usize,
) -> Result<(), MaterialError> {
    let max_bytes = validate_explicit_tls_max_material_size_bytes(max_bytes)?;
    if len > max_bytes {
        return Err(MaterialError::Oversized { kind, max_bytes });
    }
    Ok(())
}

/// Admit a provider secret string by UTF-8 byte length before `into_bytes()`.
///
/// Shared compiled boundary used by every cloud provider scheme that routes
/// through [`load_secret_material_with`].
pub fn admit_provider_secret_string_before_into_bytes(
    byte_len: usize,
    kind: MaterialKind,
    max_bytes: usize,
) -> Result<(), MaterialError> {
    enforce_material_byte_limit_with(byte_len, kind, max_bytes)
}

/// Admit a Kubernetes Secret `ByteString` by length before clone.
pub fn admit_k8s_secret_bytes_before_clone(
    byte_len: usize,
    kind: MaterialKind,
    max_bytes: usize,
) -> Result<(), MaterialError> {
    enforce_material_byte_limit_with(byte_len, kind, max_bytes)
}

/// Read at most `max_bytes + 1` from `reader`, rejecting without retaining an
/// unbounded buffer. Used after any metadata precheck so growth/TOCTOU and
/// non-regular sources still terminate at the streaming budget.
pub fn read_bounded_material_bytes<R: Read>(
    reader: R,
    kind: MaterialKind,
    max_bytes: usize,
) -> Result<Vec<u8>, MaterialError> {
    let max_bytes = validate_explicit_tls_max_material_size_bytes(max_bytes)?;
    let limit_plus_one = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit_plus_one)
        .read_to_end(&mut bytes)
        .map_err(|source| MaterialError::Io {
            source_id: "bounded-material-reader".to_string(),
            source,
        })?;
    if bytes.len() > max_bytes {
        return Err(MaterialError::Oversized { kind, max_bytes });
    }
    Ok(bytes)
}

fn load_file_material_with(
    path: &Path,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    // Keep the path for typed callers; Display quotes it for withholding by
    // configuration diagnostics. Oversized rejections never include the path.
    let source_id = path.display().to_string();

    // Metadata precheck is only an optimization. Growth, non-regular files,
    // and TOCTOU still terminate via the bounded reader below.
    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.is_file()
        && metadata.len() > max_bytes as u64
    {
        return Err(MaterialError::Oversized {
            kind: fallback_kind,
            max_bytes,
        });
    }

    let file = std::fs::File::open(path).map_err(|source| MaterialError::Io {
        source_id: source_id.clone(),
        source,
    })?;
    // Keep `source_id` for the success path; move it into Io remapping only on
    // the error path so the success path does not need an avoidable clone.
    let bytes = match read_bounded_material_bytes(file, fallback_kind, max_bytes) {
        Ok(bytes) => bytes,
        Err(MaterialError::Io { source, .. }) => {
            return Err(MaterialError::Io { source_id, source });
        }
        Err(other) => return Err(other),
    };

    Ok(MaterializedMaterial::from_bytes(
        bytes,
        SourceScheme::File,
        source_id,
        fallback_kind,
        None,
    ))
}

fn load_secret_material_with(
    uri: &CertSourceUri,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    crate::fips::policy::check_external_secret_uri_scheme(uri.scheme.as_str()).map_err(
        |details| MaterialError::InvalidSource {
            source_id: uri.redacted_source_id(),
            details,
        },
    )?;

    if !secret_scheme_supported_in_build(uri.scheme) {
        return Err(MaterialError::UnsupportedScheme {
            scheme: uri.scheme.as_str(),
        });
    }

    // Provider-only, never the Vault path / ARN / Key Vault URL. This is both
    // the error wrapper's `source_id` and the materialized value's, because the
    // latter is interpolated into PEM-parse and verifier-construction failures
    // all over the tree (`tls::mod`, `identity::file_loader`, `ldap_auth`,
    // `tcp_logging`, `ws_logging`, `soap_ws_security`, `spec_expose`,
    // `http_client`, `mongo_store`, `modes::mesh`) — one producer is the only
    // place this can be enforced. `resolved.source` is the registry's
    // `<provider>:<identifier>` rendering and carries the reference too, so it
    // is deliberately not used here.
    let source_id = uri.redacted_source_id();
    let scheme = uri.scheme;
    let configured_version = uri.options.get("version").cloned();
    let key = format!("TLS {} material", uri.kind.as_str());
    let kind = if uri.kind == MaterialKind::Unknown {
        fallback_kind
    } else {
        uri.kind
    };

    // Azure: merge path `/<version>` with typed `?version=` (reject conflicts)
    // into the *fetch* reference only. Configured source identity stays on
    // `uri.identifier` + `uri.options` so distinct spellings do not collapse.
    let fetch_identifier = {
        #[cfg(feature = "secrets-azure")]
        {
            if scheme == SourceScheme::Azure {
                crate::secrets::azure_apply_tls_version_option(
                    &uri.identifier,
                    configured_version.as_deref(),
                    &key,
                )
                .map_err(|details| MaterialError::InvalidSource {
                    source_id: source_id.clone(),
                    details,
                })?
            } else {
                uri.identifier.clone()
            }
        }
        #[cfg(not(feature = "secrets-azure"))]
        {
            uri.identifier.clone()
        }
    };

    let resolved =
        resolve_secret_reference_blocking(scheme.as_str().to_string(), fetch_identifier, key)
            .map_err(|details| MaterialError::Secret {
                source_id: source_id.clone(),
                details,
            })?;

    // Shared admission helper: UTF-8 byte length before `into_bytes()` so an
    // oversized provider value never becomes a second full `Vec<u8>` allocation.
    admit_provider_secret_string_before_into_bytes(resolved.value.len(), kind, max_bytes)?;

    // Azure material reports the version Key Vault actually returned. Other
    // providers keep the historical configured `?version=` metadata label.
    let version = match scheme {
        #[cfg(feature = "secrets-azure")]
        SourceScheme::Azure => resolved.version,
        _ => configured_version,
    };

    Ok(MaterializedMaterial::from_bytes(
        resolved.value.into_bytes(),
        scheme,
        source_id,
        kind,
        version,
    ))
}

fn load_k8s_secret_material_with(
    uri: &CertSourceUri,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let reference = K8sSecretReference::parse(uri, fallback_kind)?;
    let fetched =
        resolve_k8s_secret_reference_blocking(reference.namespace.clone(), reference.name.clone())
            .map_err(|details| MaterialError::Secret {
                source_id: reference.source_id.clone(),
                details,
            })?;

    let value =
        fetched
            .data
            .get(&reference.data_key)
            .ok_or_else(|| MaterialError::InvalidSource {
                source_id: reference.source_id.clone(),
                details: format!(
                    "Kubernetes Secret {}/{} does not contain data key {}",
                    reference.namespace, reference.name, reference.data_key
                ),
            })?;

    // Shared admission helper: ByteString length before clone so an oversized
    // Secret entry is rejected without retaining a second copy.
    admit_k8s_secret_bytes_before_clone(value.0.len(), reference.kind, max_bytes)?;
    let bytes = value.0.clone();

    Ok(MaterializedMaterial::from_bytes(
        bytes,
        SourceScheme::K8sSecret,
        reference.source_id,
        reference.kind,
        fetched.resource_version,
    ))
}

fn load_managed_material_with(
    uri: &CertSourceUri,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let kind = if uri.kind == MaterialKind::Unknown {
        fallback_kind
    } else {
        uri.kind
    };
    let store = crate::tls::managed::global_store().map_err(|details| MaterialError::Secret {
        source_id: uri.redacted_source_id(),
        details,
    })?;
    let material = store
        .material_with_limit(&uri.identifier, kind, max_bytes)
        .map_err(|error| match error {
            crate::tls::managed::ManagedTlsError::MaterialTooLarge => {
                MaterialError::Oversized { kind, max_bytes }
            }
            crate::tls::managed::ManagedTlsError::InvalidConfiguration(details) => {
                MaterialError::InvalidSource {
                    source_id: "tls-material-size".to_string(),
                    details,
                }
            }
            other => MaterialError::InvalidSource {
                source_id: uri.redacted_source_id(),
                details: other.to_string(),
            },
        })?;
    // Common-load boundary: corrupted pre-existing state cannot bypass the
    // ceiling even if an older store skipped admission.
    enforce_material_byte_limit_with(material.bytes.len(), material.kind, max_bytes)?;
    Ok(MaterializedMaterial::from_bytes(
        material.bytes,
        SourceScheme::Managed,
        // `managed::ManagedMaterial`, not a `MaterializedMaterial`. This local
        // configuration id still needs quoting/sanitizing at diagnostic sites.
        material.source_id,
        material.kind,
        material.version,
    ))
}

fn load_acme_material_with(
    uri: &CertSourceUri,
    fallback_kind: MaterialKind,
    max_bytes: usize,
) -> Result<MaterializedMaterial, MaterialError> {
    let kind = if uri.kind == MaterialKind::Unknown {
        fallback_kind
    } else {
        uri.kind
    };
    let store =
        crate::tls::acme::global_certificate_store().map_err(|details| MaterialError::Secret {
            source_id: uri.redacted_source_id(),
            details,
        })?;
    let material = store
        .material_with_limit(&uri.identifier, kind, max_bytes)
        .map_err(|error| match error {
            crate::tls::acme::AcmeError::MaterialTooLarge => {
                MaterialError::Oversized { kind, max_bytes }
            }
            crate::tls::acme::AcmeError::InvalidConfiguration(details) => {
                MaterialError::InvalidSource {
                    source_id: "tls-material-size".to_string(),
                    details,
                }
            }
            other => MaterialError::InvalidSource {
                source_id: uri.redacted_source_id(),
                details: other.to_string(),
            },
        })?;
    enforce_material_byte_limit_with(material.bytes.len(), material.kind, max_bytes)?;
    Ok(MaterializedMaterial::from_bytes(
        material.bytes,
        SourceScheme::Acme,
        // `acme::AcmeMaterial`, not a `MaterializedMaterial`; like the managed
        // id above, this still needs quoting/sanitizing at diagnostic sites.
        material.source_id,
        material.kind,
        material.version,
    ))
}

#[derive(Debug)]
struct K8sSecretReference {
    namespace: String,
    name: String,
    data_key: String,
    kind: MaterialKind,
    source_id: String,
}

impl K8sSecretReference {
    fn parse(uri: &CertSourceUri, fallback_kind: MaterialKind) -> Result<Self, MaterialError> {
        let source_id = uri.source_id();
        let (path, fragment_key) = match uri.identifier.split_once('#') {
            Some((path, key)) => (path, Some(key)),
            None => (uri.identifier.as_str(), None),
        };
        let mut path_parts = path.split('/');
        let namespace = path_parts.next().unwrap_or_default();
        let name = path_parts.next().unwrap_or_default();
        if path_parts.next().is_some() || namespace.is_empty() || name.is_empty() {
            return Err(MaterialError::InvalidSource {
                source_id,
                details: "Kubernetes Secret source must be k8s://<namespace>/<secret>#<data-key>"
                    .to_string(),
            });
        }
        validate_k8s_identifier_component(&source_id, "namespace", namespace, 63)?;
        validate_k8s_identifier_component(&source_id, "secret name", name, 253)?;

        let option_key = uri.options.get("key").map(String::as_str);
        let data_key = match (fragment_key, option_key) {
            (Some(fragment), Some(option)) if fragment != option => {
                return Err(MaterialError::InvalidSource {
                    source_id,
                    details: "Kubernetes Secret source has conflicting fragment and key option"
                        .to_string(),
                });
            }
            (Some(fragment), _) => fragment.to_string(),
            (None, Some(option)) => option.to_string(),
            (None, None) => default_k8s_secret_key(uri.kind, fallback_kind)
                .ok_or_else(|| MaterialError::InvalidSource {
                    source_id: source_id.clone(),
                    details:
                        "Kubernetes Secret source must specify a data key for unknown material kind"
                            .to_string(),
                })?
                .to_string(),
        };
        validate_k8s_secret_data_key(&source_id, &data_key)?;

        let kind = if uri.kind == MaterialKind::Unknown {
            fallback_kind
        } else {
            uri.kind
        };
        // A well-known data key names its material; it must be the kind the
        // field expects, so `#tls.crt` cannot feed a CA field (issue #5959).
        if kind != MaterialKind::Unknown
            && let Some(selected) = well_known_material_key_kind(&data_key)
            && selected != kind
        {
            // Closed-vocabulary rule: rendered unquoted (issue #7720).
            return Err(MaterialError::IncompatibleSelector {
                source_id,
                rule: format!(
                    "Kubernetes Secret data key selects {selected} material, but this field \
                     expects {kind} material"
                ),
            });
        }
        let source_id = format!(
            "{}://{}/{}#{}",
            uri.scheme.as_str(),
            namespace,
            name,
            data_key
        );
        Ok(Self {
            namespace: namespace.to_string(),
            name: name.to_string(),
            data_key,
            kind,
            source_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct K8sSecretWatchTarget {
    pub namespace: String,
    pub name: String,
    pub source_id: String,
}

pub(crate) fn k8s_secret_watch_target(
    source: &CertSource,
    fallback_kind: MaterialKind,
) -> Option<Result<K8sSecretWatchTarget, MaterialError>> {
    let CertSource::Uri(uri) = source else {
        return None;
    };
    if uri.scheme != SourceScheme::K8sSecret {
        return None;
    }
    Some(
        K8sSecretReference::parse(uri, fallback_kind).map(|reference| K8sSecretWatchTarget {
            namespace: reference.namespace,
            name: reference.name,
            source_id: reference.source_id,
        }),
    )
}

fn default_k8s_secret_key(
    uri_kind: MaterialKind,
    fallback_kind: MaterialKind,
) -> Option<&'static str> {
    match if uri_kind == MaterialKind::Unknown {
        fallback_kind
    } else {
        uri_kind
    } {
        MaterialKind::Cert => Some("tls.crt"),
        MaterialKind::Key => Some("tls.key"),
        MaterialKind::CaBundle => Some("ca.crt"),
        MaterialKind::Crl => Some("tls.crl"),
        MaterialKind::Jwks => Some("jwks.json"),
        MaterialKind::Ocsp => Some("ocsp.der"),
        MaterialKind::Unknown => None,
    }
}

/// Material kind a Kubernetes Secret data key or a Vault/AWS secret field
/// names: the standard `kubernetes.io/tls` keys, the defaults
/// [`default_k8s_secret_key`] selects, or a key spelled as a material kind
/// (`ca`, `cert`, `key`). Any other key is operator naming and names no kind.
fn well_known_material_key_kind(key: &str) -> Option<MaterialKind> {
    match key {
        "tls.crt" => Some(MaterialKind::Cert),
        "tls.key" => Some(MaterialKind::Key),
        "ca.crt" => Some(MaterialKind::CaBundle),
        "tls.crl" => Some(MaterialKind::Crl),
        "jwks.json" => Some(MaterialKind::Jwks),
        "ocsp.der" => Some(MaterialKind::Ocsp),
        other => MaterialKind::parse(other).filter(|kind| *kind != MaterialKind::Unknown),
    }
}

fn validate_k8s_identifier_component(
    source_id: &str,
    label: &str,
    value: &str,
    max_len: usize,
) -> Result<(), MaterialError> {
    if value.is_empty() {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details: format!("Kubernetes Secret {label} is empty"),
        });
    }
    if value.len() > max_len {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details: format!("Kubernetes Secret {label} exceeds {max_len} bytes"),
        });
    }
    if value.chars().any(|ch| ch.is_control()) {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details: format!("Kubernetes Secret {label} contains a control character"),
        });
    }
    Ok(())
}

fn validate_k8s_secret_data_key(source_id: &str, key: &str) -> Result<(), MaterialError> {
    if key.is_empty() {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details: "Kubernetes Secret data key is empty".to_string(),
        });
    }
    if key.len() > 253 {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details: "Kubernetes Secret data key exceeds 253 bytes".to_string(),
        });
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(MaterialError::InvalidSource {
            source_id: source_id.to_string(),
            details:
                "Kubernetes Secret data key must contain only ASCII letters, digits, '.', '-', or '_'"
                    .to_string(),
        });
    }
    Ok(())
}

struct FetchedK8sSecret {
    data: std::collections::BTreeMap<String, k8s_openapi::ByteString>,
    resource_version: Option<String>,
}

fn resolve_k8s_secret_reference_blocking(
    namespace: String,
    name: String,
) -> Result<FetchedK8sSecret, String> {
    resolve_on_tls_source_runtime(async move {
        let client = crate::k8s_controller::try_default_kube_client()
            .await
            .map_err(|error| format!("failed to create Kubernetes client: {error}"))?;
        let secrets: kube::Api<k8s_openapi::api::core::v1::Secret> =
            kube::Api::namespaced(client, &namespace);
        let secret = secrets.get(&name).await.map_err(|error| {
            format!("failed to fetch Kubernetes Secret {namespace}/{name}: {error}")
        })?;
        let data = secret.data.unwrap_or_default();
        Ok(FetchedK8sSecret {
            data,
            resource_version: secret.metadata.resource_version,
        })
    })
}

// Each arm gates a DISTINCT `cfg!(feature = ...)`, so the
// `match_like_matches_macro` suggestion (`matches!(scheme, Vault | Aws | ...)`)
// is incorrect: in a build with only some providers enabled it would report
// every scheme as supported. clippy only sees the post-`cfg!`-expansion form
// (all arms collapse to the same bool when all features are on), hence the
// false positive — suppress it rather than change the semantics.
#[allow(clippy::match_like_matches_macro)]
fn secret_scheme_supported_in_build(scheme: SourceScheme) -> bool {
    match scheme {
        SourceScheme::Vault => cfg!(feature = "secrets-vault"),
        SourceScheme::Aws => cfg!(feature = "secrets-aws"),
        SourceScheme::Azure => cfg!(feature = "secrets-azure"),
        SourceScheme::Gcp => cfg!(feature = "secrets-gcp"),
        _ => false,
    }
}

fn resolve_secret_reference_blocking(
    scheme: String,
    identifier: String,
    key: String,
) -> Result<crate::secrets::ResolvedSecret, String> {
    resolve_on_tls_source_runtime(async move {
        crate::secrets::resolve_external_reference(&scheme, &identifier, &key).await
    })
}

fn tls_source_runtime_handle() -> Result<tokio::runtime::Handle, String> {
    match TLS_SOURCE_RUNTIME.get_or_init(|| {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("tls-source-runtime".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!(
                            "failed to create shared TLS source runtime: {error}"
                        )));
                        return;
                    }
                };
                if ready_tx.send(Ok(runtime.handle().clone())).is_err() {
                    return;
                }
                runtime.block_on(std::future::pending::<()>());
            })
            .map_err(|error| format!("failed to spawn shared TLS source runtime: {error}"))?;
        ready_rx
            .recv()
            .map_err(|_| "shared TLS source runtime exited during initialization".to_string())?
    }) {
        Ok(handle) => Ok(handle.clone()),
        Err(error) => Err(error.clone()),
    }
}

/// Test seam for `resolve_on_tls_source_runtime`'s budget handling. Not
/// used by production code.
#[doc(hidden)]
pub fn resolve_on_tls_source_runtime_for_test<T, F>(future: F) -> Result<T, String>
where
    T: Send + 'static,
    F: Future<Output = Result<T, String>> + Send + 'static,
{
    resolve_on_tls_source_runtime(future)
}

fn resolve_on_tls_source_runtime<T, F>(future: F) -> Result<T, String>
where
    T: Send + 'static,
    F: Future<Output = Result<T, String>> + Send + 'static,
{
    let handle = tls_source_runtime_handle()?;
    let budget = effective_tls_source_executor()
        .map_err(|_| "TLS source execution policy is unavailable".to_string())?
        .deadline();
    // Each source keeps the per-source budget, capped by what remains of the
    // enclosing executor operation's absolute deadline, so a build that
    // resolves several remote sources stays within that operation's cap.
    let deadline = remaining_tls_source_operation_budget(budget);
    if deadline.is_zero() {
        return Err("TLS source resolution deadline exceeded".to_string());
    }
    let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
    let task = handle.spawn(async move {
        let _ = result_tx.send(future.await);
    });
    match result_rx.recv_timeout(deadline) {
        Ok(result) => result,
        Err(_) => {
            task.abort();
            Err("TLS source resolution deadline exceeded".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n";

    #[test]
    fn parse_inline_pem() {
        let source = CertSource::parse(CERT, MaterialKind::Cert);
        assert!(matches!(source, CertSource::InlinePem(_)));
        assert!(!format!("{source:?}").contains("abc"));
    }

    #[test]
    fn inline_pool_key_component_is_hashed() {
        let source = CertSource::parse(CERT, MaterialKind::Cert);
        let component = source.pool_key_component();
        assert!(component.starts_with("inline-pem:sha256:"));
        assert!(!component.contains("BEGIN CERTIFICATE"));
        assert!(!component.contains("abc"));
    }

    #[test]
    fn parse_known_uri() {
        let source =
            CertSource::parse("vault://secret/data/edge#cert?poll=60s", MaterialKind::Cert);
        match source {
            CertSource::Uri(uri) => {
                assert_eq!(uri.scheme, SourceScheme::Vault);
                assert_eq!(uri.identifier, "secret/data/edge#cert");
                assert_eq!(uri.kind, MaterialKind::Cert);
                assert_eq!(uri.options.get("poll").map(String::as_str), Some("60s"));
            }
            other => panic!("expected uri, got {other:?}"),
        }
    }

    #[test]
    fn unknown_uri_like_value_stays_path() {
        let source = CertSource::parse("custom://thing", MaterialKind::Cert);
        assert!(matches!(source, CertSource::Path(_)));
    }

    #[test]
    fn non_begin_dashes_stay_path() {
        let source = CertSource::parse("-----not-a-pem-path", MaterialKind::Cert);
        assert!(matches!(source, CertSource::Path(_)));
    }

    #[test]
    fn file_uri_materializes_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cert.pem");
        std::fs::write(&path, CERT).expect("write cert");
        let source = CertSource::parse(format!("file://{}", path.display()), MaterialKind::Cert);
        let material = load_material_blocking(&source, MaterialKind::Cert).expect("load");
        assert_eq!(material.bytes.expose_secret(), CERT.as_bytes());
        assert_eq!(material.source_kind, SourceScheme::File);
    }

    #[test]
    fn k8s_secret_reference_defaults_tls_key_from_material_kind() {
        let source = CertSource::parse("k8s://edge/frontend", MaterialKind::Cert);
        let CertSource::Uri(uri) = source else {
            panic!("expected uri source");
        };

        let reference = K8sSecretReference::parse(&uri, MaterialKind::Cert).expect("reference");

        assert_eq!(reference.namespace, "edge");
        assert_eq!(reference.name, "frontend");
        assert_eq!(reference.data_key, "tls.crt");
        assert_eq!(reference.kind, MaterialKind::Cert);
        assert_eq!(reference.source_id, "k8s://edge/frontend#tls.crt");
    }

    #[test]
    fn k8s_secret_reference_accepts_query_key() {
        let source = CertSource::parse(
            "k8s://edge/frontend?kind=ca-bundle&key=custom.pem",
            MaterialKind::Cert,
        );
        let CertSource::Uri(uri) = source else {
            panic!("expected uri source");
        };

        let reference = K8sSecretReference::parse(&uri, MaterialKind::Cert).expect("reference");

        assert_eq!(reference.data_key, "custom.pem");
        assert_eq!(reference.kind, MaterialKind::CaBundle);
        assert_eq!(reference.source_id, "k8s://edge/frontend#custom.pem");
    }

    #[test]
    fn k8s_secret_reference_rejects_unknown_kind_without_key() {
        let source = CertSource::parse("k8s://edge/frontend", MaterialKind::Unknown);
        let CertSource::Uri(uri) = source else {
            panic!("expected uri source");
        };

        let error =
            K8sSecretReference::parse(&uri, MaterialKind::Unknown).expect_err("invalid source");

        assert!(matches!(error, MaterialError::InvalidSource { .. }));
    }

    #[test]
    fn k8s_secret_reference_rejects_conflicting_key_forms() {
        let source = CertSource::parse(
            "k8s://edge/frontend#tls.crt?key=other.crt",
            MaterialKind::Cert,
        );
        let CertSource::Uri(uri) = source else {
            panic!("expected uri source");
        };

        let error =
            K8sSecretReference::parse(&uri, MaterialKind::Cert).expect_err("invalid source");

        assert!(matches!(error, MaterialError::InvalidSource { .. }));
    }

    #[test]
    fn k8s_secret_reference_rejects_malformed_identifier() {
        let source = CertSource::parse("k8s://edge/frontend/extra#tls.crt", MaterialKind::Cert);
        let CertSource::Uri(uri) = source else {
            panic!("expected uri source");
        };

        let error =
            K8sSecretReference::parse(&uri, MaterialKind::Cert).expect_err("invalid source");

        assert!(matches!(error, MaterialError::InvalidSource { .. }));
    }

    #[cfg(not(feature = "secrets-vault"))]
    #[test]
    fn vault_uri_is_unsupported_when_feature_is_disabled() {
        let source = CertSource::parse("vault://secret/data/edge#cert", MaterialKind::Cert);
        let error = load_material_blocking(&source, MaterialKind::Cert).expect_err("unsupported");
        assert!(matches!(
            error,
            MaterialError::UnsupportedScheme { scheme: "vault" }
        ));
    }
}
