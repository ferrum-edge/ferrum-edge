use std::fmt::Display;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::sync::oneshot;

/// Sanitize one original diagnostic before it is joined or emitted.
///
/// Match complete configured URLs and registered secrets before removing quoted
/// spans: a quote inside a credential must not truncate it before matching.
pub fn sanitize_startup_cause(cause: impl Display, database_urls: &[&str]) -> String {
    let original = cause.to_string();
    let rendered = crate::config::db_backend::redact_error_text(&original, database_urls);
    let rendered = crate::secrets::redact_external_secret_values(&rendered);
    // A registered secret may itself be a quote or contain a closing delimiter.
    // If scrubbing changes the quote/escape syntax, scanning the rewritten text
    // could expose another supplied value. Withhold this cause in full instead.
    let quote_syntax = |ch: &char| matches!(ch, '\'' | '"' | '\\');
    if !original
        .chars()
        .filter(quote_syntax)
        .eq(rendered.chars().filter(quote_syntax))
    {
        return "<redacted diagnostic>".to_string();
    }
    crate::util::deserialization::sanitize_custom_message(&rendered)
}

/// Quote a configuration scalar after key-aware credential redaction.
///
/// The diagnostic renderer can withhold this span even when an unregistered
/// value starts with an apostrophe, contains quotes, or was parsed as a number.
pub fn quoted_config_value(env_key: &str, rendered: &str) -> String {
    if crate::secrets::is_external_secret_key(env_key) {
        crate::secrets::EXTERNAL_SECRET_PLACEHOLDER.to_string()
    } else {
        format!(
            "{:?}",
            crate::secrets::redact_external_secret_values(rendered)
        )
    }
}

/// Withhold one scalar at an early log boundary, preserving key-aware redaction.
///
/// Unlike a cause, a scalar contains no schema path or rejection reason to keep.
pub fn sanitize_startup_scalar(value: impl Display) -> String {
    let rendered = value.to_string();
    if rendered == crate::secrets::EXTERNAL_SECRET_PLACEHOLDER {
        return rendered;
    }
    sanitize_startup_cause(format!("{rendered:?}"), &[])
}

/// Log a Kubernetes identifier as is, and withhold anything else (issue #7819).
///
/// Pod and node fields (object names, namespaces, UIDs, node names, pod IPs) are
/// what anyone with `get pods` / `get nodes` already sees, and the only way to
/// correlate node-agent audit events with a workload. A value is shown only when
/// it is a DNS-1123 subdomain (at most 253 bytes of `[a-z0-9.-]`, starting and
/// ending alphanumeric: object names, namespaces, node names and UIDs) or a
/// parsed IP address. Anything else goes through [`sanitize_startup_scalar`]
/// unchanged, so a value with quotes, spaces, uppercase, path separators or
/// other document syntax is still withheld, and so is a value that contains a
/// registered external secret. Use it only for identifier fields, never for
/// configuration values, paths or provider text.
pub fn sanitize_k8s_identifier(value: impl Display) -> String {
    let rendered = value.to_string();
    if (is_dns1123_subdomain(&rendered) || rendered.parse::<std::net::IpAddr>().is_ok())
        && !contains_registered_secret(&rendered)
    {
        return rendered;
    }
    sanitize_startup_scalar(rendered)
}

/// Log a network interface name as is when it has the Linux interface-name
/// shape (1-15 bytes of `[A-Za-z0-9._-]`, not `.` or `..`), and withhold
/// anything else through [`sanitize_startup_scalar`] (issue #7819).
pub fn sanitize_interface_name(value: impl Display) -> String {
    let rendered = value.to_string();
    let shaped = (1..=15).contains(&rendered.len())
        && rendered != "."
        && rendered != ".."
        && rendered
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if shaped && !contains_registered_secret(&rendered) {
        return rendered;
    }
    sanitize_startup_scalar(rendered)
}

/// Log a configuration resource id as is when it has the shape every stored
/// resource id must have (1-254 bytes of `[A-Za-z0-9._-]`, starting with ASCII
/// alphanumeric or `_`), and withhold anything else through
/// [`sanitize_startup_scalar`].
pub fn sanitize_resource_identifier(value: impl Display) -> String {
    let rendered = value.to_string();
    let shaped = (1..=254).contains(&rendered.len())
        && rendered
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && rendered
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if shaped && !contains_registered_secret(&rendered) {
        return rendered;
    }
    sanitize_startup_scalar(rendered)
}

/// Log a plugin name as is when it has a safe identifier shape (1–128 bytes of
/// `[A-Za-z0-9_-]`, starting with ASCII alphanumeric or `_`), and withhold
/// anything else through [`sanitize_startup_scalar`].
pub fn sanitize_plugin_identifier(value: impl Display) -> String {
    let rendered = value.to_string();
    let shaped = (1..=128).contains(&rendered.len())
        && rendered
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && rendered
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if shaped && !contains_registered_secret(&rendered) {
        return rendered;
    }
    sanitize_startup_scalar(rendered)
}

/// [`sanitize_k8s_identifier`] for a value read from configuration variable
/// `env_key` (for example the node name). Withholds it whenever that variable
/// was resolved from an external secret, so no part of a secret-sourced value is
/// shown, however short.
pub fn sanitize_config_k8s_identifier(env_key: &str, value: impl Display) -> String {
    if crate::secrets::is_external_secret_key(env_key) {
        return sanitize_startup_scalar(value);
    }
    sanitize_k8s_identifier(value)
}

/// [`sanitize_interface_name`] for an interface read from configuration
/// variable `env_key`; withheld whenever that variable came from an external
/// secret. The textual secret pass skips derived list segments shorter than
/// three bytes, so it alone cannot cover one entry of a secret-sourced list.
pub fn sanitize_config_interface_name(env_key: &str, value: impl Display) -> String {
    if crate::secrets::is_external_secret_key(env_key) {
        return sanitize_startup_scalar(value);
    }
    sanitize_interface_name(value)
}

fn contains_registered_secret(rendered: &str) -> bool {
    crate::secrets::redact_external_secret_values(rendered) != rendered
}

/// RFC 1123 subdomain as Kubernetes validates it: at most 253 bytes of
/// dot-separated labels, each 1-63 bytes of `[a-z0-9-]` that starts and ends
/// with an alphanumeric.
fn is_dns1123_subdomain(value: &str) -> bool {
    let label_ok = |label: &str| {
        let bytes = label.as_bytes();
        (1..=63).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    };
    !value.is_empty() && value.len() <= 253 && value.split('.').all(label_ok)
}

/// Render only the ordered, independently sanitized startup cause chain.
///
/// Withhold quoted spans in EACH cause before joining: an unterminated quote in
/// one cause must not consume the next cause's field path or rejection reason.
/// Callers supply known database URLs without reading configuration during bootstrap.
/// Config parsers sanitize serde families structurally at admission. Semantic
/// validators must omit document values or use Debug-escaped double quotes.
/// TLS/provider loaders remain responsible for withholding key material and source
/// references at their typed boundaries; arbitrary secret text cannot be inferred here.
pub fn render_startup_error(error: anyhow::Error, database_urls: &[&str]) -> String {
    error
        .chain()
        .map(|cause| sanitize_startup_cause(cause, database_urls))
        .collect::<Vec<_>>()
        .join(": ")
}

/// Publish stream settings from the executable's accepted startup configuration.
///
/// Call after `EnvConfig::from_env()` succeeds and before mode dispatch or any
/// listener starts. The non-serving validation command must not call this seam.
#[doc(hidden)]
pub fn publish_gateway_stream_settings(env_config: &crate::config::EnvConfig) {
    env_config.publish_process_wide_stream_settings();
}

/// Install the executable's process buffer budgets, and the limit of the
/// `jwks_auth` verified-token cache, from its accepted configuration.
///
/// Call once during startup, before listeners or request-processing tasks start.
/// The limits retain their existing first-initialization-wins behavior;
/// changing a running process's limits requires a restart. Keeping this narrow
/// adapter in the library leaves the budget implementation private while the
/// executable owns CLI parsing, runtime construction and mode dispatch.
#[doc(hidden)]
pub fn initialize_gateway_buffer_budgets(env_config: &crate::config::EnvConfig) {
    // Publish the buffered-response bounds before any listener accepts traffic,
    // so the very first retained response is already charged against the
    // aggregate budget and can never fall back to an unlimited ceiling
    // (GHSA-pwcm-6rh8-f2gh).
    crate::proxy::response_buffer_budget::init(
        env_config.response_buffer_fallback_max_bytes,
        env_config.response_buffer_max_total_bytes,
    );

    // Same rule for the aggregate budget that bounds governed REQUEST decodes
    // (GHSA-3973-47g5-4mcx + GHSA-pwcm-6rh8-f2gh): published before the first
    // listener binds, so no governed compressed upload can ever be decoded
    // against a budget the operator did not configure.
    crate::proxy::response_buffer_budget::init_request_decode(
        env_config.request_decode_max_total_bytes,
    );

    // Same rule for the aggregate budget that bounds buffered client REQUEST
    // bodies (issue #4153). Published before the first listener binds, so the
    // very first prebuffered upload — which `waf` request-body inspection
    // reaches in the `authenticate` phase, before any principal is admitted —
    // is already collected under a finite ceiling and charged against the
    // aggregate budget.
    crate::proxy::response_buffer_budget::init_request_buffer(
        env_config.request_buffer_fallback_max_bytes,
        env_config.request_buffer_max_total_bytes,
    );

    crate::plugins::utils::verified_jwt_cache::init(env_config.jwks_verified_token_cache_max_bytes);
}

const SANITIZED_LISTENER_FAILURE: &str = "listener serve task exited after successful bind";

/// Durable, lock-free snapshot of serving listeners that exited after bind.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServingListenerFailure {
    pub listener: String,
    pub listen_port: u16,
    pub error: String,
    pub kind: ServingListenerFailureKind,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServingListenerFailureKind {
    ServeFailed,
}

#[derive(Debug, serde::Serialize)]
pub struct ServingListenerFailureSnapshot {
    pub failures_total: usize,
    pub failures: Vec<ServingListenerFailure>,
}

/// Failure-path-only recorder shared by listener tasks and authenticated admin
/// observability. Entries are monotonic for the process lifetime, matching the
/// sticky serving-degraded readiness signal.
#[derive(Debug)]
pub struct ServingListenerFailures {
    failures: arc_swap::ArcSwap<Vec<ServingListenerFailure>>,
}

impl Default for ServingListenerFailures {
    fn default() -> Self {
        Self {
            failures: arc_swap::ArcSwap::from_pointee(Vec::new()),
        }
    }
}

impl ServingListenerFailures {
    pub fn record(&self, listener: &str, listen_port: u16) {
        self.failures.rcu(|current| {
            if current
                .iter()
                .any(|failure| failure.listener == listener && failure.listen_port == listen_port)
            {
                return Arc::clone(current);
            }
            let mut updated = current.as_ref().clone();
            updated.push(ServingListenerFailure {
                listener: listener.to_string(),
                listen_port,
                // Never retain the underlying error: listener errors may carry
                // operator-controlled paths or metadata. The structured log is
                // the transient diagnostic; this durable surface is sanitized.
                error: SANITIZED_LISTENER_FAILURE.to_string(),
                kind: ServingListenerFailureKind::ServeFailed,
            });
            Arc::new(updated)
        });
    }

    pub fn snapshot(&self) -> ServingListenerFailureSnapshot {
        let failures = self.failures.load_full();
        ServingListenerFailureSnapshot {
            failures_total: failures.len(),
            failures: failures.as_ref().clone(),
        }
    }
}

/// Record that a serving listener/server task exited with an error after
/// startup and durably drive the shared readiness flags to not-ready.
///
/// Listener task closures (proxy HTTP/HTTPS/H3, admin HTTP/HTTPS, CP gRPC)
/// historically only logged the serve error and then returned, leaving the
/// process reporting `ready` on `/health` while a serving surface was silently
/// dead. Calling this on the error path emits a structured error log and drives
/// two flags:
///
/// * `serving_degraded` — a **sticky** monotonic signal set to `true` and never
///   unset. The `/health` readiness computation reports not-ready when this is
///   `true` OR `startup_ready` is `false`. It exists because `startup_ready`
///   alone is not durable: a mode's main startup path stores `startup_ready =
///   true` after the flip could already have fired (CP: the gRPC serve future
///   can error between the start signal and the main task's `store(true)`; DP:
///   every CP-reconnect snapshot re-stores `true`), which would re-mask the
///   outage. Because `serving_degraded` is never unset, a post-start serve
///   failure stays visible on `/health` across those later `store(true)` calls.
/// * `startup_ready` — flipped to `false` as a best-effort fast path so a probe
///   racing in before the next readiness read still observes not-ready
///   immediately. This store may be clobbered by a later `store(true)`; the
///   sticky `serving_degraded` flag is the durable guarantee.
///
/// Both stores use `Release` to pair with the `/health` `Acquire` loads, giving
/// the probe cross-task visibility of the flip.
pub fn flip_ready_off_on_listener_failure<E: Display>(
    startup_ready: &AtomicBool,
    serving_degraded: &AtomicBool,
    listener: &str,
    err: &E,
) {
    // Sticky: set once, never unset, so a later `startup_ready.store(true)`
    // on the mode's main startup path cannot re-mask this outage.
    serving_degraded.store(true, Ordering::Release);
    // Best-effort fast path; the durable guarantee is `serving_degraded`.
    startup_ready.store(false, Ordering::Release);
    tracing::error!(
        listener = listener,
        error = %sanitize_startup_cause(err, &[]),
        "Serving listener task exited with an error; marked serving degraded and flipped readiness to not-ready"
    );
}

/// Record a durable sanitized listener-failure snapshot and flip readiness via
/// the shared sticky degradation mechanism.
pub fn record_post_start_listener_failure<E: Display>(
    startup_ready: &AtomicBool,
    serving_degraded: &AtomicBool,
    failures: &ServingListenerFailures,
    listener: &str,
    listen_port: u16,
    err: &E,
) {
    failures.record(listener, listen_port);
    flip_ready_off_on_listener_failure(startup_ready, serving_degraded, listener, err);
}

/// Wait for one or more listener startup signals.
///
/// Each signal should be sent only after the listener has successfully bound
/// and is ready to accept traffic.
pub async fn wait_for_start_signals(
    signals: Vec<(String, oneshot::Receiver<()>)>,
    timeout: Duration,
) -> Result<(), anyhow::Error> {
    let deadline = tokio::time::Instant::now() + timeout;

    for (name, rx) in signals {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(anyhow::anyhow!(
                "Timed out waiting for {} to complete startup",
                name
            ));
        };

        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(anyhow::anyhow!("{} exited before completing startup", name));
            }
            Err(_) => {
                return Err(anyhow::anyhow!(
                    "Timed out waiting for {} to complete startup",
                    name
                ));
            }
        }
    }

    Ok(())
}

/// What SIGHUP means for a given operating mode.
///
/// Only file mode (and mesh mode when its config source is a local file/xDS
/// consumer) installs a real reload handler. Every other mode used to leave
/// SIGHUP at its POSIX default disposition, so a stray HUP — `ferrum-edge
/// reload` against a `pgrep`-resolved PID, a logrotate script, orchestration —
/// terminated the gateway with no drain. The process-wide handler in `main.rs`
/// registers a stream for every mode and logs this disposition instead.
///
/// Mode-gated so it is covered by external tests rather than an inline
/// `main.rs` test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighupDisposition {
    /// The mode owns a real SIGHUP reload handler; the process-wide task must
    /// stay silent beyond a debug record.
    ReloadsConfig,
    /// The mode has no SIGHUP reload path. The process-wide task logs this
    /// notice and keeps running.
    IgnoredWithNotice(&'static str),
}

/// Map an operating mode, plus the mesh config protocol for `Mesh`, to its
/// SIGHUP disposition (issue #7759).
///
/// A mesh data plane whose `FERRUM_MESH_CONFIG_PROTOCOL` is `file` or
/// `stock_xds` owns a real SIGHUP reload handler (the localized mesh document,
/// or the stock xDS policy document), exactly like file mode, so the
/// process-wide task stays silent for it instead of warning that the signal is
/// ignored right before the reload happens. `native` and the Ferrum-private
/// `xds` stream their config from the control plane and have no SIGHUP reload
/// path, so they keep a notice. An unparsable protocol (startup refuses it
/// anyway) keeps the protocol-agnostic mesh notice. Every other mode answers
/// exactly as [`sighup_disposition`].
pub fn sighup_disposition_for_mesh_protocol(
    mode: &crate::config::env_config::OperatingMode,
    mesh_config_protocol: &str,
) -> SighupDisposition {
    use crate::config::env_config::OperatingMode;
    use crate::modes::mesh::MeshConfigProtocol;

    if *mode != OperatingMode::Mesh {
        return sighup_disposition(mode);
    }
    match MeshConfigProtocol::parse(mesh_config_protocol) {
        Ok(MeshConfigProtocol::File | MeshConfigProtocol::StockXds) => {
            SighupDisposition::ReloadsConfig
        }
        Ok(MeshConfigProtocol::Native | MeshConfigProtocol::Xds) => {
            SighupDisposition::IgnoredWithNotice(
                "SIGHUP received: this mesh data plane receives its config from the control \
                 plane stream (FERRUM_MESH_CONFIG_PROTOCOL native or xds), which does not \
                 reload on SIGHUP. This process is ignoring the signal and will not terminate",
            )
        }
        Err(_) => sighup_disposition(mode),
    }
}

/// Map an operating mode to its SIGHUP disposition.
///
/// Every non-`File` notice ends with the operationally load-bearing fact: the
/// process is ignoring the signal and will not terminate. `Mesh` answers with
/// a protocol-agnostic notice here; the process-wide task uses
/// [`sighup_disposition_for_mesh_protocol`], which knows which mesh config
/// protocols reload on SIGHUP.
pub fn sighup_disposition(mode: &crate::config::env_config::OperatingMode) -> SighupDisposition {
    use crate::config::env_config::OperatingMode;

    match mode {
        OperatingMode::File => SighupDisposition::ReloadsConfig,
        OperatingMode::Mesh => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: mesh config reload is driven by the configured config source \
             (a local file or xDS source reloads on SIGHUP; native MeshSubscribe does not). \
             This process is ignoring the signal and will not terminate",
        ),
        OperatingMode::Database => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: this mode reloads via database polling \
             (`FERRUM_DB_POLL_INTERVAL`). This process is ignoring the signal and will not \
             terminate",
        ),
        OperatingMode::ControlPlane => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: this mode reloads via database polling \
             (`FERRUM_DB_POLL_INTERVAL`) and distributes config to data planes over gRPC. \
             This process is ignoring the signal and will not terminate",
        ),
        OperatingMode::DataPlane => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: this mode receives config from the control plane over gRPC. \
             This process is ignoring the signal and will not terminate",
        ),
        OperatingMode::Injector | OperatingMode::NodeAgent => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: this mode has no hot-reloadable config source; restart the \
             pod to pick up new settings. This process is ignoring the signal and will not \
             terminate",
        ),
        OperatingMode::Migrate => SighupDisposition::IgnoredWithNotice(
            "SIGHUP received: this mode is a one-shot command. This process is ignoring the \
             signal and will not terminate",
        ),
    }
}
