//! WebSocket access logging plugin — batched async log shipping over ws/wss.
//!
//! Serializes `TransactionSummary`, `StreamTransactionSummary`, and WebSocket
//! disconnect entries, then sends them to a remote WebSocket endpoint in batches.
//! Uses an mpsc channel to decouple the proxy hot path from network I/O: hooks
//! reserve a queue slot, then take a provisional aggregate byte reservation
//! before any serialization (or disconnect-field cloning), shrink that lease to
//! the exact retained charge after bounded serialization, and enqueue. A
//! background task drains the channel in configurable batch sizes with a flush
//! interval timer. The WebSocket connection is maintained persistently with
//! automatic reconnection on failure; establishment and write/flush progress
//! are bounded by documented timeouts.
//!
//! **Egress policy**: `ws_logging` dials outside the shared reqwest client, so
//! it owns the same strict connection-establishment path as `ldap_auth`. Every
//! connection *and reconnection* bypasses both DNS cache layers, resolves the
//! complete A+AAAA answer set, rejects the whole answer if any candidate is
//! denied by the backend egress policy, rechecks each concrete candidate
//! immediately before its socket is opened, and dials only screened addresses.
//! The configured hostname is retained for TLS SNI, certificate verification,
//! and the WebSocket `Host` authority — the screened IP is never substituted
//! into the TLS identity.
//!
//! **TLS**: For `wss://` endpoints, the plugin builds a `rustls::ClientConfig`
//! that follows the gateway's CA trust chain:
//! - Custom CA (`FERRUM_TLS_CA_BUNDLE_PATH`) → sole trust anchor (webpki roots excluded)
//! - No CA configured → webpki/system roots as default fallback
//! - `FERRUM_TLS_NO_VERIFY` → skip server certificate verification
//! - CRL list (`FERRUM_TLS_CRL_FILE_PATH`) is applied via `WebPkiServerVerifier`
//!   under the shared `tls::crl_policy`, so revoked log-sink certificates are
//!   rejected. Matches the proxy backend / DTLS / frontend mTLS surfaces.
//!
//! **Credentials**: collector credentials travel in `custom_headers` on the
//! upgrade request (values may embed one `${FERRUM_PLUGIN_SECRET_<NAME>}`
//! reference), never in the request URI: credential-shaped `endpoint_url`
//! query names and URL userinfo are refused at construction.

use async_trait::async_trait;
use futures_util::SinkExt;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{mpsc, watch};
use tokio::time::Duration;
use tracing::warn;
use url::{Host, Url};

use super::utils::byte_budget::{
    GrowableProcessReservation, ProcessByteReservation, RetainedByteCeiling, process_ceiling,
    serialize_bounded_record,
};
use super::utils::log_schema::view::{
    MetadataNested, emit_timestamp, extract_host_from_url, serialize_schema_metadata,
};
use super::utils::log_schema::{
    DerivedKind, EmittedKeys, MetadataPolicy, NativeText, SchemaCapabilities, SchemaSerializable,
    SchemaView, SummarySchema, TimestampFormat, resolve_schema,
};
use super::utils::plugin_secret_env::{resolve_plugin_secret_env, validate_plugin_secret_env_name};
use super::utils::sink_loss::{self, SinkLossReason};
use super::utils::{
    BatchConfigDefaults, MAX_BATCH_RETRIES, MAX_BATCH_RETRY_DELAY_MS, MAX_BATCH_SIZE,
    MAX_BUFFER_CAPACITY, PluginHttpClient, redacted_endpoint_url, validate_batch_config,
    wait_until_committed_or_closed,
};
use super::{
    ALL_PROTOCOLS, Direction, Plugin, ProxyProtocol, StreamTransactionSummary, TransactionSummary,
    WsDisconnectContext,
};
use crate::config::BackendEgressPolicy;
use crate::dns::{DnsCache, DnsConfig};
use crate::observability_delivery::DeliveryWorkerControl;
use crate::plugins::utils::log_sampling::warn_sampled;
use crate::tls::source::{CertSource, MaterialKind, load_material_blocking};
use crate::util::unknown_keys::reject_unknown_keys;

/// Authoritative closed set of top-level `ws_logging` configuration keys.
pub const WS_LOGGING_CONFIG_KEYS: &[&str] = &[
    "batch_size",
    "buffer_capacity",
    "buffer_max_bytes",
    "connect_timeout_ms",
    "custom_headers",
    "endpoint_url",
    "flush_interval_ms",
    "inbound_message_policy",
    "max_entry_bytes",
    "max_retries",
    "reconnect_delay_ms",
    "retry_delay_ms",
    "schema",
    "schema_ref",
    "write_timeout_ms",
];

/// Default / hard maxima for per-entry serialization and aggregate queued,
/// batch-assembly, and retry bytes: the shared sink byte-budget limits, so
/// this sink cannot drift from the others.
pub const WS_DEFAULT_MAX_ENTRY_BYTES: usize = super::utils::byte_budget::DEFAULT_MAX_ENTRY_BYTES;
pub const WS_MAX_MAX_ENTRY_BYTES: usize = super::utils::byte_budget::HARD_MAX_ENTRY_BYTES;
pub const WS_DEFAULT_BUFFER_MAX_BYTES: usize = super::utils::byte_budget::DEFAULT_BUFFER_MAX_BYTES;
pub const WS_MAX_BUFFER_MAX_BYTES: usize = super::utils::byte_budget::HARD_MAX_BUFFER_MAX_BYTES;

const WS_MIN_RESOURCE_BYTES: usize = super::utils::byte_budget::MIN_MAX_ENTRY_BYTES;
const WS_MIN_BUFFER_MAX_BYTES: usize = (WS_MIN_RESOURCE_BYTES + 1) * 2;
const WS_DROP_WARN_EVERY: u64 = 100;
/// Fixed `plugin` label for this sink's process-wide loss accounting.
const WS_PLUGIN_NAME: &str = "ws_logging";
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_WRITE_TIMEOUT_MS: u64 = 5_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_RETRY_DELAY_MS: u64 = MAX_BATCH_RETRY_DELAY_MS;
const MAX_RECONNECT_DELAY_MS: u64 = MAX_BATCH_RETRY_DELAY_MS;
const MAX_RETRIES: u64 = MAX_BATCH_RETRIES;
// Memory-pressure cleanup must not inherit the operator's batch flush delay.
const WS_CODEC_RECLAIM_INTERVAL: Duration = Duration::from_secs(1);

/// Largest batch payload a persistent connection keeps open after sending.
///
/// Tungstenite copies every outbound frame into a connection-owned output
/// buffer and only drains it on write, so the buffer's allocation stays at
/// the largest frame the connection ever sent. The batch's byte leases are
/// released once the send completes, so that allocation would otherwise sit
/// outside `buffer_max_bytes` and the process retained-byte ceiling for as
/// long as the connection lives. A successful send above this size closes
/// the connection, which frees the buffer; the next batch reconnects. A kept
/// connection therefore retains at most about twice this value (Vec growth)
/// of output capacity, independent of `batch_size` and `max_entry_bytes`.
pub const WS_MAX_PERSISTENT_FRAME_BYTES: usize = 1024 * 1024;

/// Per-frame slack in [`codec_output_charge`]: the frame header (at most 14
/// bytes) plus control frames (Pong / Close, at most 139 bytes each) that may
/// share the output buffer with a batch frame.
const WS_CODEC_FRAME_SLACK_BYTES: usize = 512;

/// Conservative upper bound on the output-buffer capacity tungstenite's codec
/// keeps after sending a `payload_len`-byte batch frame.
///
/// The codec reserves room for the whole frame and drains the buffer on write
/// without shrinking it. `Vec` growth at most doubles the largest single
/// reservation, so the capacity never exceeds twice the largest frame (plus
/// slack) the connection has sent. A kept connection holds this much against
/// the process retained-byte ceiling until it is dropped.
pub fn codec_output_charge(payload_len: usize) -> usize {
    payload_len
        .saturating_add(WS_CODEC_FRAME_SLACK_BYTES)
        .saturating_mul(2)
}

/// Upper bound on configured `custom_headers` entries.
pub const WS_MAX_CUSTOM_HEADERS: usize = 32;

/// Handshake headers tungstenite writes itself or that would change the
/// upgrade framing; `custom_headers` may not set them.
const WS_RESERVED_HANDSHAKE_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "proxy-connection",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-version",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Exact (lowercased, decoded) `endpoint_url` query parameter names refused
/// because they carry a reusable credential.
const CREDENTIAL_QUERY_PARAM_NAMES: &[&str] = &["jwt", "pass", "pwd", "sid", "sig", "signature"];

/// Substrings that mark a credential-bearing `endpoint_url` query parameter
/// name (`access_token`, `x-api-key`, `client_secret`, `sessionid`, ...).
/// Any name ending in `key` is refused as well (`auth_key`, `private_key`,
/// `routing_key`, ...).
const CREDENTIAL_QUERY_PARAM_MARKERS: &[&str] = &[
    "access_key",
    "accesskey",
    "api-key",
    "api_key",
    "apikey",
    "assertion",
    "auth",
    "bearer",
    "cookie",
    "credential",
    "passphrase",
    "passwd",
    "password",
    "secret",
    "session",
    "token",
];

/// Pre-serialized log entry admitted under slot + byte budgets.
///
/// Admission takes a provisional lease for the configured per-entry maximum
/// retained charge, then shrinks to the exact charge after bounded
/// serialization. The lease conservatively covers two copies of the entry plus
/// JSON-array framing. One copy is the queued entry; the second is the
/// contiguous batch payload allocated while entries are assembled and converted
/// into an `Arc<str>`. Keeping that reservation with the payload bounds both
/// the transient assembly peak and every retry, even while new records queue.
struct QueuedEntry {
    json: Box<str>,
    _lease: Arc<WsByteLease>,
}

/// Borrowed disconnect view used only for bounded admission serialization.
/// Holds references into the caller's `WsDisconnectContext` so attacker-shaped
/// strings/metadata are never deep-cloned before the aggregate byte gate.
#[derive(Clone, serde::Serialize)]
struct WsDisconnectLogEntry<'a> {
    event: &'static str,
    namespace: &'a str,
    proxy_id: &'a str,
    proxy_name: Option<&'a str>,
    client_ip: &'a str,
    consumer_username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_method: Option<&'static str>,
    backend_target: &'a str,
    http_method: &'a str,
    request_path: &'a str,
    handshake_status_code: u16,
    protocol: &'static str,
    listen_port: u16,
    connection_id: u64,
    duration_ms: f64,
    frames_client_to_backend: u64,
    frames_backend_to_client: u64,
    bytes_client_to_backend: u64,
    bytes_backend_to_client: u64,
    timestamp_connected: &'a str,
    timestamp_disconnected: &'a str,
    direction: Option<Direction>,
    io_side: Option<crate::proxy::tcp_proxy::StreamIoSide>,
    error_class: Option<crate::retry::ErrorClass>,
    #[serde(
        skip_serializing_if = "borrowed_metadata_is_empty",
        serialize_with = "serialize_borrowed_redacted_metadata"
    )]
    metadata: &'a crate::plugins::MetadataMap,
}

fn borrowed_metadata_is_empty(metadata: &&crate::plugins::MetadataMap) -> bool {
    metadata.is_empty()
}

fn serialize_borrowed_redacted_metadata<S>(
    metadata: &&crate::plugins::MetadataMap,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    crate::plugins::utils::metadata_redaction::serialize_redacted_metadata(metadata, serializer)
}

impl SchemaSerializable for WsDisconnectLogEntry<'_> {
    fn owns_native(&self, source: &str) -> bool {
        super::utils::log_schema::WS_DISCONNECT_FIELDS
            .iter()
            .any(|f| f.name == source)
    }

    fn native_text(&self, source: &str) -> NativeText<'_> {
        match source {
            "client_ip" => NativeText::Text(self.client_ip),
            "consumer_username" => NativeText::from_option(self.consumer_username),
            "backend_target" => NativeText::Text(self.backend_target),
            _ => NativeText::NotTransformable,
        }
    }

    fn metadata_value(&self, key: &str) -> Option<&str> {
        self.metadata.get(key).map(String::as_str)
    }

    fn serialize_native<S>(
        &self,
        source: &'static str,
        out_key: &str,
        ts_format: TimestampFormat,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        match source {
            "event" => map.serialize_entry(out_key, self.event),
            "namespace" => map.serialize_entry(out_key, self.namespace),
            "proxy_id" => map.serialize_entry(out_key, self.proxy_id),
            "proxy_name" => map.serialize_entry(out_key, &self.proxy_name),
            "client_ip" => map.serialize_entry(out_key, self.client_ip),
            "consumer_username" => map.serialize_entry(out_key, &self.consumer_username),
            "auth_method" => match self.auth_method {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "backend_target" => map.serialize_entry(out_key, self.backend_target),
            "http_method" => map.serialize_entry(out_key, self.http_method),
            "request_path" => map.serialize_entry(out_key, self.request_path),
            "handshake_status_code" => map.serialize_entry(out_key, &self.handshake_status_code),
            "protocol" => map.serialize_entry(out_key, self.protocol),
            "listen_port" => map.serialize_entry(out_key, &self.listen_port),
            "connection_id" => map.serialize_entry(out_key, &self.connection_id),
            "duration_ms" => map.serialize_entry(out_key, &self.duration_ms),
            "frames_client_to_backend" => {
                map.serialize_entry(out_key, &self.frames_client_to_backend)
            }
            "frames_backend_to_client" => {
                map.serialize_entry(out_key, &self.frames_backend_to_client)
            }
            "bytes_client_to_backend" => {
                map.serialize_entry(out_key, &self.bytes_client_to_backend)
            }
            "bytes_backend_to_client" => {
                map.serialize_entry(out_key, &self.bytes_backend_to_client)
            }
            "timestamp_connected" => {
                emit_timestamp(out_key, self.timestamp_connected, ts_format, map)
            }
            "timestamp_disconnected" => {
                emit_timestamp(out_key, self.timestamp_disconnected, ts_format, map)
            }
            "direction" => map.serialize_entry(out_key, &self.direction),
            "io_side" => map.serialize_entry(out_key, &self.io_side),
            "error_class" => map.serialize_entry(out_key, &self.error_class),
            "metadata" => {
                if !self.metadata.is_empty() {
                    map.serialize_entry(out_key, &MetadataNested(self.metadata))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn serialize_derived<S>(
        &self,
        kind: DerivedKind,
        out_key: &str,
        map: &mut S,
    ) -> Result<bool, S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        match kind {
            DerivedKind::StatusClass => map.serialize_entry(out_key, "none")?,
            DerivedKind::BackendHost => {
                let Some(host) = extract_host_from_url(self.backend_target) else {
                    return Ok(false);
                };
                map.serialize_entry(out_key, host)?;
            }
            DerivedKind::SummaryKind => {
                map.serialize_entry(out_key, "websocket_disconnect")?;
            }
            DerivedKind::Outcome => {
                let outcome = if self.error_class.is_some() {
                    "error"
                } else {
                    "ok"
                };
                map.serialize_entry(out_key, outcome)?;
            }
        }
        Ok(true)
    }

    fn serialize_metadata<S>(
        &self,
        policy: &MetadataPolicy,
        emitted: &EmittedKeys<'_>,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        serialize_schema_metadata(self.metadata, policy, emitted, map)
    }
}

impl<'a> From<&'a WsDisconnectContext> for WsDisconnectLogEntry<'a> {
    fn from(ctx: &'a WsDisconnectContext) -> Self {
        Self {
            event: "websocket_disconnect",
            namespace: ctx.namespace.as_str(),
            proxy_id: ctx.proxy_id.as_str(),
            proxy_name: ctx.proxy_name.as_deref(),
            client_ip: ctx.client_ip.as_str(),
            consumer_username: ctx.consumer_username.as_deref(),
            auth_method: ctx.auth_method,
            backend_target: ctx.backend_target.as_str(),
            http_method: ctx.http_method.as_str(),
            request_path: ctx.request_path.as_str(),
            handshake_status_code: ctx.handshake_status_code,
            protocol: "websocket",
            listen_port: ctx.listen_port,
            connection_id: ctx.connection_id,
            duration_ms: ctx.duration_ms,
            frames_client_to_backend: ctx.frames_client_to_backend,
            frames_backend_to_client: ctx.frames_backend_to_client,
            bytes_client_to_backend: ctx.bytes_client_to_backend,
            bytes_backend_to_client: ctx.bytes_backend_to_client,
            timestamp_connected: ctx.timestamp_connected.as_str(),
            timestamp_disconnected: ctx.timestamp_disconnected.as_str(),
            direction: ctx.direction,
            io_side: ctx.io_side,
            error_class: ctx.error_class,
            metadata: &ctx.metadata,
        }
    }
}

struct WsConfig {
    /// Canonical admitted URL handed to tungstenite as the *request*
    /// (Host authority + TLS SNI); the transport socket is opened separately
    /// against a policy-screened address.
    endpoint_url: String,
    /// Structurally redacted form used in every diagnostic (`scheme://host[:port]/redacted`).
    endpoint_url_for_logs: String,
    /// Configured hostname (or IP literal) resolved fresh before every dial.
    endpoint_hostname: String,
    /// Effective destination port (explicit, or the ws/wss default).
    endpoint_port: u16,
    /// Cache-bypassing resolver used for dial-time A+AAAA lookups.
    dns_cache: DnsCache,
    /// Active backend egress policy, rechecked immediately before each dial.
    backend_egress_policy: BackendEgressPolicy,
    connector: Option<tokio_tungstenite::Connector>,
    /// Admitted `custom_headers` shapes. A plugin-secret reference is resolved
    /// only on the serving node, in `start_background_tasks`.
    custom_header_specs: Vec<WsCustomHeaderSpec>,
    /// Resolved handshake headers, values marked sensitive. Empty until
    /// `start_background_tasks` resolves `custom_header_specs`. Carried on the
    /// upgrade request only, never in the request URI.
    custom_headers: Vec<(http::HeaderName, http::HeaderValue)>,
    /// `inbound_message_policy: ignore` — discard collector Text/Binary
    /// frames instead of invalidating the connection.
    ignore_inbound_messages: bool,
    batch_size: usize,
    flush_interval: Duration,
    max_retries: u32,
    retry_delay: Duration,
    reconnect_delay: Duration,
    connect_timeout: Duration,
    write_timeout: Duration,
    /// Retained-byte ceiling for record leases and the connection codec charge.
    ceiling: &'static RetainedByteCeiling,
    /// Ceiling headroom a kept connection must leave after its codec charge:
    /// one full batch of provisional record admissions
    /// (`batch_size * 2 * (max_entry_bytes + 1)`), so retaining the codec
    /// buffer can never starve this sink's own next batch.
    admission_reserve_bytes: usize,
}

struct WsByteLease {
    used_bytes: Arc<AtomicUsize>,
    /// Current retained charge. Atomic so a provisional reservation can shrink
    /// race-safely against `Drop` without temporarily releasing the whole lease.
    bytes: AtomicUsize,
    /// Matching reservation against the process-wide observability ceiling, so
    /// multiple `ws_logging` instances cannot multiply past the process total.
    process: ProcessByteReservation,
}

impl WsByteLease {
    /// Reduce this lease from its provisional charge to the exact retained
    /// charge. Never releases-and-reacquires; only subtracts the unused delta.
    /// No-op when `new_bytes` is not strictly smaller than the current charge.
    fn shrink_to(&self, new_bytes: usize) {
        let mut current = self.bytes.load(Ordering::Acquire);
        while new_bytes < current {
            match self.bytes.compare_exchange_weak(
                current,
                new_bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.used_bytes
                        .fetch_sub(current - new_bytes, Ordering::AcqRel);
                    self.process.shrink_to(new_bytes);
                    return;
                }
                Err(observed) => current = observed,
            }
        }
    }

    #[cfg(test)]
    fn charged_bytes(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }
}

impl Drop for WsByteLease {
    fn drop(&mut self) {
        let bytes = self.bytes.swap(0, Ordering::AcqRel);
        if bytes != 0 {
            self.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }
}

struct WsByteBudget {
    used_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    dropped_count: AtomicU64,
    /// Retained-byte ceiling shared across sinks: the process ceiling in
    /// production, a test-owned one under test.
    ceiling: &'static RetainedByteCeiling,
}

impl WsByteBudget {
    #[cfg(test)]
    fn new(max_bytes: usize) -> Self {
        Self::with_ceiling(max_bytes, process_ceiling())
    }

    fn with_ceiling(max_bytes: usize, ceiling: &'static RetainedByteCeiling) -> Self {
        Self {
            used_bytes: Arc::new(AtomicUsize::new(0)),
            max_bytes,
            dropped_count: AtomicU64::new(0),
            ceiling,
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    fn try_acquire(&self, bytes: usize) -> Option<Arc<WsByteLease>> {
        if bytes == 0 {
            return Some(Arc::new(WsByteLease {
                used_bytes: Arc::clone(&self.used_bytes),
                bytes: AtomicUsize::new(0),
                process: self.ceiling.try_acquire(0)?,
            }));
        }
        // Process ceiling first: a failed aggregate reservation must never
        // leave per-instance bytes held.
        let Some(process) = self.ceiling.try_acquire(bytes) else {
            self.record_drop(
                SinkLossReason::ByteBudget,
                "process-wide retained-byte ceiling exhausted",
            );
            return None;
        };
        let reserved = self
            .used_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes)
                    .filter(|next| *next <= self.max_bytes)
            });
        if reserved.is_err() {
            drop(process);
            self.record_drop(
                SinkLossReason::ByteBudget,
                "retained-content byte budget exhausted",
            );
            return None;
        }

        Some(Arc::new(WsByteLease {
            used_bytes: Arc::clone(&self.used_bytes),
            bytes: AtomicUsize::new(bytes),
            process,
        }))
    }

    /// Count one lost record on the instance tally and on the process-wide
    /// `ferrum_plugin_log_sink_records_dropped_total` family.
    fn record_drop(&self, loss_reason: SinkLossReason, reason: &str) {
        sink_loss::record_dropped(WS_PLUGIN_NAME, loss_reason, 1);
        let dropped = self.dropped_count.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped.is_multiple_of(WS_DROP_WARN_EVERY) {
            warn!(
                plugin = "ws_logging",
                "WebSocket logging: dropping entry because {} ({} dropped total; logging every {} drops)",
                reason,
                dropped,
                WS_DROP_WARN_EVERY,
            );
        }
    }
}

/// Conservative retained charge for one admitted entry: queued JSON plus the
/// contiguous reference-counted batch payload, each sized to `serialized_len`,
/// plus two bytes of JSON-array framing budget (`+1` before `*2`). Retries
/// clone only the payload handle.
fn retained_charge_for_serialized_len(serialized_len: usize) -> usize {
    serialized_len.saturating_add(1).saturating_mul(2)
}

pub struct WsLogging {
    buffer_capacity: usize,
    pending_config: Mutex<Option<WsConfig>>,
    sender: OnceLock<mpsc::Sender<QueuedEntry>>,
    worker: OnceLock<Arc<DeliveryWorkerControl>>,
    outstanding_count: Arc<AtomicUsize>,
    /// Releases the staged flush/connect loop after PluginCache publication.
    commit_tx: OnceLock<watch::Sender<bool>>,
    start_lock: Mutex<()>,
    schema: Option<Arc<SummarySchema>>,
    byte_budget: Arc<WsByteBudget>,
    max_entry_bytes: usize,
    endpoint_hostname: Option<String>,
}

impl WsLogging {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        Self::new_with_ceiling(config, http_client, process_ceiling())
    }

    /// Construct an instance whose record admission and connection codec
    /// charges reserve against `ceiling`. External tests reach this through
    /// `_test_support` with their own leaked ceiling, so assertions stay exact
    /// while other tests in the binary use the process-global counter.
    pub(crate) fn new_with_ceiling(
        config: &Value,
        http_client: PluginHttpClient,
        ceiling: &'static RetainedByteCeiling,
    ) -> Result<Self, String> {
        let Some(config_obj) = config.as_object() else {
            return Err("ws_logging: config must be a JSON object".to_string());
        };
        reject_unknown_keys(
            config_obj,
            "config",
            WS_LOGGING_CONFIG_KEYS,
            "ws_logging: `config`: ",
        )?;

        let endpoint_url = config
            .get("endpoint_url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "ws_logging: `endpoint_url` is required — logs will have nowhere to send"
                    .to_string()
            })?
            .to_string();
        let parsed_url = Url::parse(&endpoint_url)
            .map_err(|_| "ws_logging: invalid `endpoint_url`: invalid URL".to_string())?;
        match parsed_url.scheme() {
            "ws" | "wss" => {}
            scheme => {
                return Err(format!(
                    "ws_logging: `endpoint_url` must use ws:// or wss:// (got {scheme:?})"
                ));
            }
        }
        if !parsed_url.username().is_empty()
            || parsed_url.password().is_some()
            || endpoint_authority(&endpoint_url).is_some_and(|authority| authority.contains('@'))
        {
            return Err(
                "ws_logging: `endpoint_url` must not include URL user information".to_string(),
            );
        }
        if !has_non_empty_authority(&endpoint_url) {
            return Err(
                "ws_logging: `endpoint_url` must include a hostname or IP address".to_string(),
            );
        }
        if parsed_url.fragment().is_some() {
            return Err("ws_logging: `endpoint_url` must not include a fragment".to_string());
        }
        // `Url::parse` admits an explicit `:0`, which no collector can listen
        // on: every dial would fail and every batch would be discarded.
        if parsed_url.port() == Some(0) {
            return Err("ws_logging: `endpoint_url` port must be between 1 and 65535".to_string());
        }
        screen_endpoint_query_credentials(&parsed_url)?;
        let endpoint_hostname = endpoint_hostname(&parsed_url)?;
        let endpoint_url_for_logs = redacted_endpoint_url(&parsed_url);
        // `Url::parse` is more lenient than tungstenite's `http::Uri` request
        // builder (uppercase schemes, raw spaces, non-ASCII paths). Store the
        // canonical serialized URL so admission and the collector handshake share
        // one representation, then refuse values that still cannot be a request URI.
        let endpoint_url = parsed_url.as_str().to_string();
        if let Err(_error) = endpoint_url.parse::<http::Uri>() {
            return Err("ws_logging: invalid `endpoint_url`: invalid HTTP URI".to_string());
        }

        // Build TLS connector for wss:// using gateway CA/verify settings.
        // This is sync admission work (no Tokio spawn) and remains in `new`
        // so a bad CA/SNI config still fails before a generation is published.
        let connector = if parsed_url.scheme() == "wss" {
            Some(build_tls_connector(&http_client)?)
        } else {
            None
        };

        let batch_defaults = BatchConfigDefaults {
            batch_size_key: "batch_size",
            batch_size: 50,
            flush_interval_ms: 1000,
            min_flush_interval_ms: 100,
            buffer_capacity: 10_000,
            max_retries: 3,
            retry_delay_ms: 1000,
            min_retry_delay_ms: 1,
        };
        validate_batch_config(config, "ws_logging", batch_defaults)?;
        for key in [
            "reconnect_delay_ms",
            "connect_timeout_ms",
            "write_timeout_ms",
            "max_entry_bytes",
            "buffer_max_bytes",
        ] {
            if let Some(value) = config.get(key)
                && value.as_u64().is_none()
            {
                return Err(format!("ws_logging: `{key}` must be an unsigned integer"));
            }
        }

        let batch_size = bounded_u64(
            config,
            "batch_size",
            batch_defaults.batch_size,
            1,
            MAX_BATCH_SIZE as u64,
        )? as usize;
        let flush_interval_ms = bounded_u64(
            config,
            "flush_interval_ms",
            batch_defaults.flush_interval_ms,
            batch_defaults.min_flush_interval_ms,
            u64::MAX,
        )?;
        let buffer_capacity = bounded_u64(
            config,
            "buffer_capacity",
            batch_defaults.buffer_capacity,
            1,
            MAX_BUFFER_CAPACITY as u64,
        )? as usize;
        let max_retries = bounded_u64(
            config,
            "max_retries",
            batch_defaults.max_retries,
            0,
            MAX_RETRIES,
        )? as u32;
        let retry_delay_ms = bounded_u64(
            config,
            "retry_delay_ms",
            batch_defaults.retry_delay_ms,
            1,
            MAX_RETRY_DELAY_MS,
        )?;
        let reconnect_delay_ms = bounded_u64(
            config,
            "reconnect_delay_ms",
            5000,
            1,
            MAX_RECONNECT_DELAY_MS,
        )?;
        let connect_timeout_ms = bounded_u64(
            config,
            "connect_timeout_ms",
            DEFAULT_CONNECT_TIMEOUT_MS,
            MIN_TIMEOUT_MS,
            MAX_RETRY_DELAY_MS,
        )?;
        let write_timeout_ms = bounded_u64(
            config,
            "write_timeout_ms",
            DEFAULT_WRITE_TIMEOUT_MS,
            MIN_TIMEOUT_MS,
            MAX_RETRY_DELAY_MS,
        )?;
        let max_entry_bytes = bounded_u64(
            config,
            "max_entry_bytes",
            WS_DEFAULT_MAX_ENTRY_BYTES as u64,
            WS_MIN_RESOURCE_BYTES as u64,
            WS_MAX_MAX_ENTRY_BYTES as u64,
        )? as usize;
        let buffer_max_bytes = bounded_u64(
            config,
            "buffer_max_bytes",
            WS_DEFAULT_BUFFER_MAX_BYTES as u64,
            WS_MIN_BUFFER_MAX_BYTES as u64,
            WS_MAX_BUFFER_MAX_BYTES as u64,
        )? as usize;
        let minimum_buffer_max_bytes = max_entry_bytes.saturating_add(1).saturating_mul(2);
        if buffer_max_bytes < minimum_buffer_max_bytes {
            return Err(
                "ws_logging: `buffer_max_bytes` must be at least twice `max_entry_bytes` plus 2 bytes for conservative queue/batch accounting"
                    .to_string(),
            );
        }

        // ws_logging is the only caller that serializes WebSocket-disconnect
        // entries, so it opts into that field family. Every other logging
        // plugin uses the shared compiler under `SchemaCapabilities::BASE`.
        let schema = resolve_schema(config, "ws_logging", SchemaCapabilities::WS_LOGGING)?;
        // `ws_logging` dials outside the shared reqwest client, so it carries the
        // gateway policy and a cache-bypassing resolver itself. Cache-less
        // test/validation clients get a private resolver holding the same policy
        // rather than silently losing the screen (mirrors `ldap_auth`).
        let backend_egress_policy = http_client.backend_allow_ips().clone();
        let dns_cache = http_client.dns_cache().cloned().unwrap_or_else(|| {
            DnsCache::new(DnsConfig {
                backend_allow_ips: backend_egress_policy.clone(),
                ..DnsConfig::default()
            })
        });
        let endpoint_port = parsed_url.port_or_known_default().ok_or_else(|| {
            "ws_logging: `endpoint_url` has no port and no default port for its scheme".to_string()
        })?;
        let custom_header_specs = parse_ws_custom_headers(config)?;
        let ignore_inbound_messages = match config.get("inbound_message_policy").map(Value::as_str)
        {
            None | Some(Some("invalidate")) => false,
            Some(Some("ignore")) => true,
            Some(_) => {
                return Err(
                    "ws_logging: `inbound_message_policy` must be \"invalidate\" or \"ignore\""
                        .to_string(),
                );
            }
        };

        let ws_config = WsConfig {
            endpoint_url,
            endpoint_url_for_logs,
            endpoint_hostname: endpoint_hostname.clone(),
            endpoint_port,
            dns_cache,
            backend_egress_policy,
            connector,
            custom_header_specs,
            custom_headers: Vec::new(),
            ignore_inbound_messages,
            batch_size,
            flush_interval: Duration::from_millis(flush_interval_ms),
            max_retries,
            retry_delay: Duration::from_millis(retry_delay_ms),
            reconnect_delay: Duration::from_millis(reconnect_delay_ms),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
            write_timeout: Duration::from_millis(write_timeout_ms),
            ceiling,
            admission_reserve_bytes: retained_charge_for_serialized_len(max_entry_bytes)
                .saturating_mul(batch_size),
        };

        Ok(Self {
            buffer_capacity,
            pending_config: Mutex::new(Some(ws_config)),
            sender: OnceLock::new(),
            worker: OnceLock::new(),
            outstanding_count: Arc::new(AtomicUsize::new(0)),
            commit_tx: OnceLock::new(),
            start_lock: Mutex::new(()),
            schema,
            byte_budget: Arc::new(WsByteBudget::with_ceiling(buffer_max_bytes, ceiling)),
            max_entry_bytes,
            endpoint_hostname: Some(endpoint_hostname),
        })
    }

    fn queue_value<T>(&self, value: &T, kind: &str)
    where
        T: serde::Serialize,
    {
        let budget = self.byte_budget.as_ref();
        let Some(worker) = self.worker.get() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable before start_background_tasks",
            );
            return;
        };
        let Some(_admission) = worker.try_admit() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable during shutdown",
            );
            return;
        };
        let Some(sender) = self.sender.get() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable before start_background_tasks",
            );
            return;
        };
        let Ok(permit) = sender.try_reserve() else {
            budget.record_drop(SinkLossReason::QueueFull, "queue slot exhausted");
            return;
        };
        self.outstanding_count.fetch_add(1, Ordering::Relaxed);
        let Some((json, lease)) =
            serialize_under_byte_budget(&self.byte_budget, self.max_entry_bytes, value, kind)
        else {
            decrement_outstanding(&self.outstanding_count, 1);
            return;
        };
        permit.send(QueuedEntry {
            json,
            _lease: lease,
        });
        sink_loss::record_accepted(WS_PLUGIN_NAME, 1);
    }

    fn queue_http(&self, summary: &TransactionSummary) {
        match self.schema.as_deref() {
            Some(schema) if schema.applies_to_http() => {
                self.queue_value(&SchemaView { summary, schema }, "HTTP entry");
            }
            _ => self.queue_value(summary, "HTTP entry"),
        }
    }

    fn queue_stream(&self, summary: &StreamTransactionSummary) {
        match self.schema.as_deref() {
            Some(schema) if schema.applies_to_stream() => {
                self.queue_value(&SchemaView { summary, schema }, "stream entry");
            }
            _ => self.queue_value(summary, "stream entry"),
        }
    }

    fn queue_websocket(&self, ctx: &WsDisconnectContext) {
        // Slot first, then provisional aggregate bytes, then a borrowed
        // disconnect view (no deep clone of attacker-shaped strings/metadata).
        let budget = self.byte_budget.as_ref();
        let Some(worker) = self.worker.get() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable before start_background_tasks",
            );
            return;
        };
        let Some(_admission) = worker.try_admit() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable during shutdown",
            );
            return;
        };
        let Some(sender) = self.sender.get() else {
            budget.record_drop(
                SinkLossReason::Shutdown,
                "worker unavailable before start_background_tasks",
            );
            return;
        };
        let Ok(permit) = sender.try_reserve() else {
            budget.record_drop(SinkLossReason::QueueFull, "queue slot exhausted");
            return;
        };
        self.outstanding_count.fetch_add(1, Ordering::Relaxed);
        let provisional = retained_charge_for_serialized_len(self.max_entry_bytes);
        let Some(lease) = self.byte_budget.try_acquire(provisional) else {
            decrement_outstanding(&self.outstanding_count, 1);
            return;
        };
        let entry = WsDisconnectLogEntry::from(ctx);
        let serialize_result = match self.schema.as_deref() {
            Some(schema) if schema.applies_to_websocket_disconnect() => serialize_bounded_record(
                &SchemaView {
                    summary: &entry,
                    schema,
                },
                self.max_entry_bytes,
            ),
            _ => serialize_bounded_record(&entry, self.max_entry_bytes),
        };
        let bytes = match serialize_result {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                budget.record_drop(
                    SinkLossReason::RecordTooLarge,
                    "shortened entry exceeded max_entry_bytes",
                );
                decrement_outstanding(&self.outstanding_count, 1);
                return;
            }
            Err(error) => {
                budget.record_drop(SinkLossReason::SinkError, "entry serialization failed");
                warn!("WebSocket logging: failed to serialize WebSocket disconnect entry: {error}");
                decrement_outstanding(&self.outstanding_count, 1);
                return;
            }
        };
        let json = match String::from_utf8(bytes) {
            Ok(line) => line.into_boxed_str(),
            Err(error) => {
                budget.record_drop(SinkLossReason::SinkError, "serialized entry was not UTF-8");
                warn!(
                    "WebSocket logging: serialized WebSocket disconnect entry was not UTF-8: {error}"
                );
                decrement_outstanding(&self.outstanding_count, 1);
                return;
            }
        };
        let retained_bytes = retained_charge_for_serialized_len(json.len());
        lease.shrink_to(retained_bytes);
        permit.send(QueuedEntry {
            json,
            _lease: lease,
        });
        sink_loss::record_accepted(WS_PLUGIN_NAME, 1);
    }
}

/// Acquire a provisional max-entry aggregate reservation, serialize within the
/// per-entry bound (shortened when the record is larger), then shrink the lease
/// to the exact retained charge.
/// Returns `None` without invoking the serializer when the aggregate gate denies.
fn serialize_under_byte_budget<T>(
    byte_budget: &WsByteBudget,
    max_entry_bytes: usize,
    value: &T,
    kind: &str,
) -> Option<(Box<str>, Arc<WsByteLease>)>
where
    T: serde::Serialize,
{
    let provisional = retained_charge_for_serialized_len(max_entry_bytes);
    let lease = byte_budget.try_acquire(provisional)?;
    let bytes = match serialize_bounded_record(value, max_entry_bytes) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            byte_budget.record_drop(
                SinkLossReason::RecordTooLarge,
                "shortened entry exceeded max_entry_bytes",
            );
            return None;
        }
        Err(error) => {
            byte_budget.record_drop(SinkLossReason::SinkError, "entry serialization failed");
            warn!("WebSocket logging: failed to serialize {kind}: {error}");
            return None;
        }
    };
    match String::from_utf8(bytes) {
        Ok(line) => {
            let line = line.into_boxed_str();
            let retained_bytes = retained_charge_for_serialized_len(line.len());
            lease.shrink_to(retained_bytes);
            Some((line, lease))
        }
        Err(error) => {
            byte_budget.record_drop(SinkLossReason::SinkError, "serialized entry was not UTF-8");
            warn!("WebSocket logging: serialized {kind} was not UTF-8: {error}");
            None
        }
    }
}

fn bounded_u64(
    config: &Value,
    key: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, String> {
    let value = match config.get(key) {
        None => default,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| format!("ws_logging: `{key}` must be an unsigned integer"))?,
    };
    if !(minimum..=maximum).contains(&value) {
        return Err(format!(
            "ws_logging: `{key}` must be between {minimum} and {maximum}"
        ));
    }
    Ok(value)
}

fn endpoint_hostname(parsed_url: &Url) -> Result<String, String> {
    let host = parsed_url.host().ok_or_else(|| {
        "ws_logging: `endpoint_url` must include a hostname or IP address".to_string()
    })?;

    Ok(match host {
        Host::Domain(hostname) => hostname.to_string(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    })
}

fn has_non_empty_authority(endpoint_url: &str) -> bool {
    endpoint_authority(endpoint_url).is_some_and(|authority| !authority.is_empty())
}

fn endpoint_authority(endpoint_url: &str) -> Option<&str> {
    let (_, after_scheme) = endpoint_url.split_once(':')?;
    let authority_and_path = after_scheme.strip_prefix("//")?;
    let authority_end = authority_and_path
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_path.len());
    Some(&authority_and_path[..authority_end])
}

/// Refuse `endpoint_url` query parameters whose (decoded) name marks a
/// reusable credential.
///
/// The request target travels on the WebSocket request line, which proxies,
/// collectors, and dependency diagnostics routinely record, and the admitted
/// URL is ordinary configuration. Collector credentials belong in
/// `custom_headers`, whose values are marked sensitive, redacted from admin
/// projections, and never part of the URI. A name that is still
/// percent-encoded after one decode is refused too, so a layered encoding
/// cannot hide a credential name from this screen.
fn screen_endpoint_query_credentials(parsed_url: &Url) -> Result<(), String> {
    for (name, _) in parsed_url.query_pairs() {
        let lowered = name.to_ascii_lowercase();
        if lowered.contains('%') {
            return Err(
                "ws_logging: `endpoint_url` query parameter names must not be percent-encoded \
                 more than once"
                    .to_string(),
            );
        }
        if CREDENTIAL_QUERY_PARAM_NAMES.contains(&lowered.as_str())
            || lowered.ends_with("key")
            || CREDENTIAL_QUERY_PARAM_MARKERS
                .iter()
                .any(|marker| lowered.contains(marker))
        {
            return Err(format!(
                "ws_logging: `endpoint_url` query parameter {lowered:?} names a credential; send \
                 collector credentials in `custom_headers` (for example `Authorization`), which \
                 never appear in the request URI"
            ));
        }
    }
    Ok(())
}

/// One admitted `custom_headers` entry.
#[derive(Clone)]
struct WsCustomHeaderSpec {
    name: http::HeaderName,
    value: WsCustomHeaderValue,
}

#[derive(Clone)]
enum WsCustomHeaderValue {
    /// A literal value, already validated and marked sensitive.
    Literal(http::HeaderValue),
    /// `prefix${reference}suffix`: `reference` is an admitted
    /// `FERRUM_PLUGIN_SECRET_<NAME>` name whose value is read only on the
    /// serving node.
    SecretReference {
        prefix: String,
        reference: String,
        suffix: String,
    },
}

/// Parse `custom_headers`: a bounded object of header name to string value
/// added to the WebSocket upgrade request.
///
/// Admission is shape-only, so a control plane or `validate` run needs no
/// collector credential. Names the handshake owns, case-insensitive
/// duplicates, invalid names, and literal text that cannot form a header value
/// are refused. A value may embed one `${FERRUM_PLUGIN_SECRET_<NAME>}`
/// reference; its name is checked against the plugin-secret namespace here,
/// but the environment is not read (see [`resolve_ws_custom_headers`]).
/// Diagnostics name the header, never its value.
fn parse_ws_custom_headers(config: &Value) -> Result<Vec<WsCustomHeaderSpec>, String> {
    let Some(raw) = config.get("custom_headers") else {
        return Ok(Vec::new());
    };
    let map = raw.as_object().ok_or_else(|| {
        "ws_logging: `custom_headers` must be an object of header name to string value".to_string()
    })?;
    if map.len() > WS_MAX_CUSTOM_HEADERS {
        return Err(format!(
            "ws_logging: `custom_headers` may hold at most {WS_MAX_CUSTOM_HEADERS} headers"
        ));
    }
    let mut specs: Vec<WsCustomHeaderSpec> = Vec::with_capacity(map.len());
    for (key, value) in map {
        let name = http::HeaderName::from_bytes(key.as_bytes()).map_err(|_| {
            format!("ws_logging: `custom_headers` name {key:?} is not a valid HTTP header name")
        })?;
        if WS_RESERVED_HANDSHAKE_HEADERS.contains(&name.as_str()) {
            return Err(format!(
                "ws_logging: `custom_headers` cannot set `{name}`; the WebSocket handshake owns \
                 that header"
            ));
        }
        if specs.iter().any(|existing| existing.name == name) {
            return Err(format!(
                "ws_logging: `custom_headers` sets `{name}` more than once (header names are \
                 case-insensitive)"
            ));
        }
        let raw_value = value.as_str().ok_or_else(|| {
            format!("ws_logging: `custom_headers` value for `{name}` must be a string")
        })?;
        let value = parse_custom_header_value(name.as_str(), raw_value)?;
        specs.push(WsCustomHeaderSpec { name, value });
    }
    Ok(specs)
}

fn invalid_custom_header_value(name: &str) -> String {
    format!("ws_logging: `custom_headers` value for `{name}` is not a valid HTTP header value")
}

/// Shape-check one `custom_headers` value without reading the environment.
fn parse_custom_header_value(name: &str, raw: &str) -> Result<WsCustomHeaderValue, String> {
    let Some(start) = raw.find("${") else {
        let mut literal = crate::util::http_headers::header_value_from_text(raw)
            .map_err(|_| invalid_custom_header_value(name))?;
        literal.set_sensitive(true);
        return Ok(WsCustomHeaderValue::Literal(literal));
    };
    let label = format!("ws_logging: `custom_headers` value for `{name}`");
    let after_open = &raw[start + 2..];
    let Some(end) = after_open.find('}') else {
        return Err(format!("{label} has an unterminated `${{...}}` reference"));
    };
    let reference = &after_open[..end];
    let suffix = &after_open[end + 1..];
    if suffix.contains("${") {
        return Err(format!(
            "{label} may contain at most one `${{FERRUM_PLUGIN_SECRET_<NAME>}}` reference"
        ));
    }
    validate_plugin_secret_env_name(&label, reference)?;
    let prefix = &raw[..start];
    // The literal text around the reference must already be header-safe.
    crate::util::http_headers::header_value_from_text(&format!("{prefix}{suffix}"))
        .map_err(|_| invalid_custom_header_value(name))?;
    Ok(WsCustomHeaderValue::SecretReference {
        prefix: prefix.to_string(),
        reference: reference.to_string(),
        suffix: suffix.to_string(),
    })
}

/// Materialize admitted `custom_headers` on the serving node.
///
/// Called from `start_background_tasks`, before the worker is staged, so a
/// missing, empty, or header-invalid secret fails that plugin generation's
/// start (a config reload is rejected and the previous configuration keeps
/// serving; startup aborts) instead of sending a substituted credential.
/// Diagnostics never echo the referenced name or its value.
fn resolve_ws_custom_headers(
    specs: &[WsCustomHeaderSpec],
) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, String> {
    let mut headers = Vec::with_capacity(specs.len());
    for spec in specs {
        let value = match &spec.value {
            WsCustomHeaderValue::Literal(value) => value.clone(),
            WsCustomHeaderValue::SecretReference {
                prefix,
                reference,
                suffix,
            } => {
                let label = format!("ws_logging: `custom_headers` value for `{}`", spec.name);
                let secret = resolve_plugin_secret_env(&label, reference)?;
                let mut value = crate::util::http_headers::header_value_from_text(&format!(
                    "{prefix}{secret}{suffix}"
                ))
                .map_err(|_| invalid_custom_header_value(spec.name.as_str()))?;
                value.set_sensitive(true);
                value
            }
        };
        headers.push((spec.name.clone(), value));
    }
    Ok(headers)
}

/// Build a `tokio_tungstenite::Connector::Rustls` that follows the gateway's
/// CA trust chain: custom CA → sole anchor, no CA → webpki roots, no-verify →
/// skip verification entirely. The gateway's CRL list
/// (`FERRUM_TLS_CRL_FILE_PATH`) is applied via `WebPkiServerVerifier` so that
/// revoked log-sink certificates are rejected, matching the proxy backend /
/// DTLS / frontend mTLS surfaces.
fn build_tls_connector(
    http_client: &PluginHttpClient,
) -> Result<tokio_tungstenite::Connector, String> {
    let client_config = build_tls_client_config(
        http_client.tls_no_verify(),
        http_client.tls_ca_bundle_path(),
        http_client.tls_crls(),
        Some(http_client),
    )?;
    Ok(tokio_tungstenite::Connector::Rustls(Arc::new(
        client_config,
    )))
}

/// A rustls `ClientConfig` builder with the provider named explicitly, so the
/// sink does not depend on a process-default provider having been installed.
fn tls_client_config_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, String> {
    crate::tls::backend_client_config_builder(None)
        .map_err(|_| "ws_logging: failed to build TLS client configuration".to_string())
}

/// Build the `wss://` sink's rustls config from the gateway TLS inputs.
pub(crate) fn build_tls_client_config(
    tls_no_verify: bool,
    ca_bundle_path: Option<&str>,
    crls: &[rustls::pki_types::CertificateRevocationListDer<'static>],
    live_source: Option<&PluginHttpClient>,
) -> Result<rustls::ClientConfig, String> {
    // Build root certificate store following the gateway's CA trust chain:
    // - Custom CA configured → empty store + only that CA (CA exclusivity)
    // - No CA configured → webpki roots as default fallback
    let root_store = if let Some(ca_path) = ca_bundle_path {
        let source = CertSource::parse(ca_path, MaterialKind::CaBundle);
        let ca_material =
            load_material_blocking(&source, MaterialKind::CaBundle).map_err(|error| {
                format!(
                    "ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`: failed to load CA bundle ({})",
                    error.failure_class()
                )
            })?;
        crate::tls::root_cert_store_from_pem_bundle(
            ca_material.bytes.expose_secret(),
            "ws_logging CA bundle",
            &ca_material.display_source_id,
        )
        // The shared parser returns safe classifications and record ordinals.
        .map_err(|error| format!("ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`: {error}"))?
    } else {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };

    let mut client_config = if tls_no_verify {
        // No-verify path bypasses CRL checking entirely; warn below on first build.
        tls_client_config_builder()?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        // Apply gateway CRL list via `build_server_verifier_with_crls`, which
        // applies the shared `tls::crl_policy`. With a live source the
        // verifier follows CRL generations after a backend TLS reload
        // (#6651) instead of freezing the snapshot list.
        match live_source {
            Some(client) => {
                let verifier = client
                    .crl_server_verifier(root_store)
                    .map_err(|_| "ws_logging: failed to build TLS verifier".to_string())?;
                let mut config = tls_client_config_builder()?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
                if client.enforces_gateway_crls() {
                    config.resumption = rustls::client::Resumption::disabled();
                }
                config
            }
            None => {
                let verifier = crate::tls::build_server_verifier_with_crls(root_store, crls)
                    .map_err(|_| "ws_logging: failed to build TLS verifier".to_string())?;
                let mut config = tls_client_config_builder()?
                    .with_webpki_verifier(verifier)
                    .with_no_client_auth();
                // The connector is reused across reconnects; resumption would skip the
                // CRL expiration check on a resumed handshake.
                crate::tls::apply_crl_enforced_client_resumption(&mut config, crls);
                config
            }
        }
    };

    if tls_no_verify {
        warn!("WebSocket logging TLS certificate verification DISABLED (FERRUM_TLS_NO_VERIFY)");
        client_config
            .dangerous()
            .set_certificate_verifier(Arc::new(crate::tls::NoVerifier));
    }

    Ok(client_config)
}

#[async_trait]
impl Plugin for WsLogging {
    fn name(&self) -> &str {
        "ws_logging"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::WS_LOGGING
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::LOG
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        ALL_PROTOCOLS
    }

    fn start_background_tasks(&self) -> Result<(), String> {
        if self.sender.get().is_some() {
            return Ok(());
        }
        let _guard = self.start_lock.lock().map_err(|_| {
            "ws_logging: start lock poisoned; refusing to start flush worker".to_string()
        })?;
        if self.sender.get().is_some() {
            return Ok(());
        }
        let _runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            "ws_logging: start_background_tasks requires a Tokio runtime".to_string()
        })?;
        // The three activation slots are only ever filled together, under this
        // lock. Refuse up front, before any config is consumed, if one of them
        // is somehow already populated, so the `set` calls below cannot leave a
        // half-staged activation (a sender without its worker) that a later
        // call would mistake for a running one.
        if self.commit_tx.get().is_some() || self.worker.get().is_some() {
            return Err(
                "ws_logging: activation state is partially staged; refusing to start".to_string(),
            );
        }

        // Take pending config under the start lock. On any failure before the
        // sender is staged, restore it so activation remains retryable.
        let mut ws_config = {
            let mut pending = self
                .pending_config
                .lock()
                .map_err(|_| "ws_logging: pending config lock poisoned".to_string())?;
            pending.take().ok_or_else(|| {
                "ws_logging: flush worker config already consumed without an active sender"
                    .to_string()
            })?
        };
        // Collector credentials are materialized here, on the serving node,
        // never during shared admission. A failure restores the pending config
        // so activation stays retryable.
        match resolve_ws_custom_headers(&ws_config.custom_header_specs) {
            Ok(headers) => ws_config.custom_headers = headers,
            Err(error) => {
                if let Ok(mut pending) = self.pending_config.lock() {
                    *pending = Some(ws_config);
                }
                return Err(error);
            }
        }

        let (sender, receiver) = mpsc::channel(self.buffer_capacity);
        let (commit_tx, commit_rx) = watch::channel(false);
        let pending_count = Arc::clone(&self.outstanding_count);
        let (worker, close_rx) = DeliveryWorkerControl::new("ws_logging", move || {
            pending_count.load(Ordering::Relaxed) as u64
        });
        // Under start_lock both OnceLocks are empty; set the commit gate first
        // so a theoretical sender collision can still restore pending config.
        if self.commit_tx.set(commit_tx).is_err() {
            if let Ok(mut pending) = self.pending_config.lock() {
                *pending = Some(ws_config);
            }
            return Err(
                "ws_logging: commit gate already staged; refusing duplicate activation".to_string(),
            );
        }
        if self.sender.set(sender).is_err() {
            if let Ok(mut pending) = self.pending_config.lock() {
                *pending = Some(ws_config);
            }
            return Err(
                "ws_logging: flush worker already started; refusing duplicate activation"
                    .to_string(),
            );
        }
        if self.worker.set(Arc::clone(&worker)).is_err() {
            if let Ok(mut pending) = self.pending_config.lock() {
                *pending = Some(ws_config);
            }
            worker.abort();
            return Err(
                "ws_logging: lifecycle worker already staged; refusing duplicate activation"
                    .to_string(),
            );
        }
        // Sender is staged: Drop of WsLogging closes the channel / commit gate
        // and the flush loop exits without connect/flush side effects when
        // commit never ran. Config is intentionally consumed on success.
        let completion = worker.completion();
        let worker_drain_control = Arc::clone(&worker);
        let outstanding_count = Arc::clone(&self.outstanding_count);
        let task = tokio::spawn(async move {
            let mut completion = completion;
            flush_loop(
                receiver,
                ws_config,
                commit_rx,
                worker_drain_control,
                close_rx,
                outstanding_count,
            )
            .await;
            completion.complete();
        });
        worker
            .install_abort_handle(task.abort_handle())
            .map_err(|error| format!("ws_logging: {error}"))?;
        drop(task);
        crate::observability_delivery::register_worker(worker);
        Ok(())
    }

    fn commit_background_tasks(&self) {
        if let Some(commit_tx) = self.commit_tx.get() {
            let _ = commit_tx.send(true);
        }
    }

    fn requires_ws_disconnect_hooks(&self) -> bool {
        true
    }

    async fn on_stream_disconnect(&self, summary: &StreamTransactionSummary) {
        self.queue_stream(summary);
    }

    async fn on_ws_disconnect(&self, ctx: &WsDisconnectContext) {
        self.queue_websocket(ctx);
    }

    async fn log(&self, summary: &TransactionSummary) {
        self.queue_http(summary);
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        self.endpoint_hostname
            .as_ref()
            .map(|h| vec![h.clone()])
            .unwrap_or_default()
    }
}

impl Drop for WsLogging {
    fn drop(&mut self) {
        let committed = self
            .commit_tx
            .get()
            .is_some_and(|commit_tx| *commit_tx.borrow());
        let _ = self.sender.take();
        if let Some(worker) = self.worker.get() {
            if committed {
                worker.close_admission();
            } else {
                worker.abort();
            }
        }
    }
}

/// Background task that maintains a persistent WebSocket connection and
/// flushes batched log entries as JSON text messages.
///
/// Remains dormant until the owning PluginCache generation commits; dropping
/// the commit sender without publication exits with no connect/flush work.
async fn flush_loop(
    mut receiver: mpsc::Receiver<QueuedEntry>,
    cfg: WsConfig,
    commit_rx: watch::Receiver<bool>,
    worker: Arc<DeliveryWorkerControl>,
    mut close_rx: watch::Receiver<bool>,
    outstanding_count: Arc<AtomicUsize>,
) {
    if !wait_until_committed_or_closed(commit_rx, close_rx.clone()).await {
        drop(receiver);
        return;
    }

    let mut buffer: Vec<QueuedEntry> = Vec::with_capacity(cfg.batch_size);
    let mut timer = tokio::time::interval(cfg.flush_interval);
    let mut reclaim_timer =
        tokio::time::interval(cfg.flush_interval.min(WS_CODEC_RECLAIM_INTERVAL));
    reclaim_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut closing = *close_rx.borrow();
    if closing {
        worker.wait_for_admissions().await;
        receiver.close();
    }
    timer.tick().await;
    reclaim_timer.tick().await;

    // Lazily connect — the first flush attempt will establish the connection.
    let mut ws_conn: Option<WsConnection> = None;

    loop {
        tokio::select! {
            biased;

            _ = close_rx.changed(), if !closing => {
                closing = true;
                worker.wait_for_admissions().await;
                receiver.close();
            }

            // Check pressure before receiving more entries so a continuously
            // ready queue cannot starve cleanup. This does not flush a partial
            // batch or change the configured delivery interval.
            _ = reclaim_timer.tick() => {
                let rejections = cfg.ceiling.rejections();
                if let Some(conn) = ws_conn.take_if(|conn| {
                    conn.codec_charge.held() > 0
                        && conn.observed_ceiling_rejections != rejections
                }) {
                    retire_connection(&cfg, conn).await;
                }
            }

            msg = receiver.recv() => {
                match msg {
                    Some(entry) => {
                        buffer.push(entry);
                        if buffer.len() >= cfg.batch_size {
                            let batch = std::mem::take(&mut buffer);
                            let batch_len = batch.len();
                            ws_conn = send_batch(&cfg, batch, ws_conn).await;
                            decrement_outstanding(&outstanding_count, batch_len);
                        }
                    }
                    None => {
                        // Channel closed — flush remaining entries and exit.
                        if !buffer.is_empty() {
                            let batch = std::mem::take(&mut buffer);
                            let batch_len = batch.len();
                            let _ = send_batch(&cfg, batch, ws_conn).await;
                            decrement_outstanding(&outstanding_count, batch_len);
                        }
                        break;
                    }
                }
            }

            _ = timer.tick() => {
                if !buffer.is_empty() {
                    let batch = std::mem::take(&mut buffer);
                    let batch_len = batch.len();
                    ws_conn = send_batch(&cfg, batch, ws_conn).await;
                    decrement_outstanding(&outstanding_count, batch_len);
                }
            }

            _ = wait_drain_done(&ws_conn) => {
                // Drain finished (application frame / Close / read error).
                // Invalidate the complete connection so the next send reconnects
                // and control-frame handling is not left abandoned on a stale socket.
                if ws_conn.as_ref().is_some_and(|c| c.drain_finished()) {
                    ws_conn = None;
                }
            }
        }
    }
}

/// Bytes still available under `ceiling`.
fn ceiling_headroom(ceiling: &RetainedByteCeiling) -> usize {
    ceiling.max().saturating_sub(ceiling.used())
}

/// Close an idle kept connection gracefully (bounded by `write_timeout`),
/// releasing its codec buffer and the charge that covers it.
async fn retire_connection(cfg: &WsConfig, mut conn: WsConnection) {
    let _ = tokio::time::timeout(cfg.write_timeout, conn.sink.close()).await;
}

fn decrement_outstanding(outstanding_count: &AtomicUsize, count: usize) {
    let _ = outstanding_count.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_sub(count))
    });
}

async fn wait_drain_done(conn: &Option<WsConnection>) {
    match conn {
        Some(c) => {
            let mut rx = c.drain_done.clone();
            if *rx.borrow() {
                return;
            }
            let _ = rx.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

type WsSink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::protocol::Message,
>;

/// A live WebSocket connection paired with the abort handle for its
/// drain task and a completion signal. Dropping the connection aborts the
/// drain task so the underlying `WebSocketStream` — held alive by
/// `futures_util::stream::split`'s `BiLock` while either half lives —
/// is released immediately. Without this, a `sink.send(...)` failure
/// that drops only the sink leaves the read half (and the underlying
/// TCP/TLS stream) alive until the peer eventually closes, briefly
/// stacking two drain tasks + two connections during a reconnect.
///
/// The plugin is write-only. Unexpected Text/Binary frames (unless
/// `inbound_message_policy: ignore`), server Close,
/// or read errors mark the connection finished so the flush loop invalidates
/// the complete connection (sink + drain) rather than leaving an unpolled
/// read half while the writer keeps the stale socket selected.
struct WsConnection {
    sink: WsSink,
    drain: tokio::task::AbortHandle,
    drain_done: watch::Receiver<bool>,
    /// Charge for the codec's retained output buffer against the process
    /// retained-byte ceiling ([`codec_output_charge`] of the largest frame this
    /// connection sent). It only grows, matching the buffer, and is released
    /// when the connection (and with it the buffer) drops.
    codec_charge: GrowableProcessReservation,
    /// Refusals preceding the latest successful retention/headroom check.
    /// Only newer pressure can invalidate that decision on an idle tick.
    observed_ceiling_rejections: u64,
}

impl WsConnection {
    fn drain_finished(&self) -> bool {
        *self.drain_done.borrow()
    }
}

impl Drop for WsConnection {
    fn drop(&mut self) {
        self.drain.abort();
    }
}

struct BatchPayload {
    /// Tungstenite's UTF-8 payload wraps ref-counted `Bytes`: construction
    /// consumes the batch `String` without copying, and each retry clones only
    /// the buffer handle rather than the attacker-sized payload.
    json: tokio_tungstenite::tungstenite::Utf8Bytes,
    /// Keep the conservative byte reservations alive for the payload's full
    /// send/retry lifetime after the individual queued JSON allocations drop.
    _leases: Vec<Arc<WsByteLease>>,
}

fn build_batch_payload(entries: Vec<QueuedEntry>) -> BatchPayload {
    let mut total = 2; // `[` `]`
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            total += 1;
        }
        total += entry.json.len();
    }
    let mut out = String::with_capacity(total);
    let mut leases = Vec::with_capacity(entries.len());
    out.push('[');
    for (idx, entry) in entries.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&entry.json);
        leases.push(entry._lease);
    }
    out.push(']');
    BatchPayload {
        json: out.into(),
        _leases: leases,
    }
}

/// Attempt to send a batch over the WebSocket connection. Returns the
/// connection on success, or `None` if the connection was lost and
/// could not be re-established within the retry budget.
///
/// The pre-built `Arc<str>` payload is reused across retries so attacker-shaped
/// records are not re-cloned or re-serialized on each attempt. A write timeout
/// or send error invalidates the complete [`WsConnection`] (including its drain
/// task) before retry/reconnect. Delivery is at-least-once: a timeout after
/// partial transport progress may cause the collector to receive a duplicate
/// when the batch is retried on a fresh socket.
async fn send_batch(
    cfg: &WsConfig,
    batch: Vec<QueuedEntry>,
    mut conn: Option<WsConnection>,
) -> Option<WsConnection> {
    let total_attempts = cfg.max_retries.saturating_add(1);
    let entry_count = batch.len();
    let payload = build_batch_payload(batch);

    for attempt in 1..=total_attempts {
        if conn.as_ref().is_some_and(|c| c.drain_finished()) {
            conn = None;
        }

        // Ensure we have a live connection. Exactly one back-off is charged
        // between two attempts — `reconnect_delay` after a failed connection,
        // `retry_delay` after a failed send — and none after the final
        // attempt, which can no longer be followed by anything.
        if conn.is_none() {
            conn = connect(cfg).await;
            if conn.is_none() {
                warn_sampled!(
                    "WebSocket logging: connection to {} failed (attempt {}/{})",
                    cfg.endpoint_url_for_logs,
                    attempt,
                    total_attempts,
                );
                if attempt < total_attempts {
                    tokio::time::sleep(cfg.reconnect_delay).await;
                }
                continue;
            }
        }

        if let Some(ref mut ws) = conn {
            let msg = tokio_tungstenite::tungstenite::protocol::Message::Text(payload.json.clone());
            match tokio::time::timeout(cfg.write_timeout, ws.sink.send(msg)).await {
                Ok(Ok(())) => {
                    // The batch's byte leases end with `payload`; from here
                    // only the codec's output buffer still holds this frame's
                    // worth of capacity. Keep the connection only when that
                    // capacity is charged against the ceiling AND the ceiling
                    // still has room for a full batch of record admissions;
                    // otherwise (frame above the persistent ceiling, growth
                    // refused, or too little headroom left) close it, which
                    // frees the buffer and its charge, and the next batch
                    // reconnects.
                    let sent_len = payload.json.len();
                    drop(payload);
                    let retained = codec_output_charge(sent_len);
                    let charged = ws.codec_charge.held();
                    // Snapshot BEFORE checking retention: refusals preceding
                    // this fresh decision are stale, while one racing the
                    // checks must remain visible to the idle reclaimer.
                    let rejections = cfg.ceiling.rejections();
                    let keep = sent_len <= WS_MAX_PERSISTENT_FRAME_BYTES
                        && (retained <= charged || ws.codec_charge.try_grow(retained - charged))
                        && ceiling_headroom(cfg.ceiling) >= cfg.admission_reserve_bytes;
                    if !keep {
                        let _ = tokio::time::timeout(cfg.write_timeout, ws.sink.close()).await;
                        return None;
                    }
                    ws.observed_ceiling_rejections = rejections;
                    return conn;
                }
                Ok(Err(e)) => {
                    warn_sampled!(
                        "WebSocket logging: send failed to {}: {e} (attempt {}/{})",
                        cfg.endpoint_url_for_logs,
                        attempt,
                        total_attempts,
                    );
                    // Connection is broken — dropping `conn` aborts the
                    // drain task so the underlying stream is released
                    // immediately rather than lingering alongside the
                    // reconnect attempt.
                    conn = None;
                    if attempt < total_attempts {
                        tokio::time::sleep(cfg.retry_delay).await;
                    }
                }
                Err(_) => {
                    warn_sampled!(
                        "WebSocket logging: write/flush timeout to {} after {:?} (attempt {}/{})",
                        cfg.endpoint_url_for_logs,
                        cfg.write_timeout,
                        attempt,
                        total_attempts,
                    );
                    conn = None;
                    if attempt < total_attempts {
                        tokio::time::sleep(cfg.retry_delay).await;
                    }
                }
            }
        }
    }

    // Post-admission loss: these records were already counted as accepted.
    // Count every discarded RECORD, matching the shared batching sender and
    // the `batch_discard` sink-loss contract.
    sink_loss::record_dropped(
        WS_PLUGIN_NAME,
        SinkLossReason::BatchDiscard,
        entry_count as u64,
    );
    warn!(
        "WebSocket logging batch discarded after {} attempts ({} entries lost)",
        total_attempts, entry_count,
    );
    conn
}

/// Why a connection attempt failed before a usable WebSocket existed.
///
/// Split so an egress-policy refusal is reported distinctly from an ordinary
/// transport/handshake failure. Both carry only sanitized text: the endpoint is
/// referenced through `endpoint_url_for_logs`, never the dial URL.
enum WsConnectError {
    Egress(String),
    Handshake(tokio_tungstenite::tungstenite::Error),
}

/// Screen one dial candidate against the active backend egress policy.
///
/// Kept as a standalone helper so it can be called both over the complete
/// answer set and again immediately before each socket is opened.
fn screen_ws_dial_candidate(cfg: &WsConfig, candidate: IpAddr) -> Result<(), String> {
    match cfg.backend_egress_policy.deny_reason(&candidate) {
        // The address is deliberately included: it is a resolved destination
        // address, not credential or endpoint-userinfo material (the endpoint
        // string itself is only ever logged in its redacted form).
        Some(reason) => Err(format!(
            "dial candidate {candidate} denied by backend egress policy: {reason}"
        )),
        None => Ok(()),
    }
}

/// Resolve the configured endpoint fresh and open a TCP socket to a screened
/// address.
///
/// Bypasses both DNS cache layers, screens the complete A+AAAA answer set as
/// one atomic decision (a mixed allowed/denied answer fails closed rather than
/// letting an allowed decoy make a rebinding answer look safe), then rechecks
/// each concrete candidate immediately before its socket is opened. Only
/// screened addresses are dialed; the hostname is never handed to a client that
/// could re-resolve it.
async fn connect_screened_stream(
    cfg: &WsConfig,
    deadline: tokio::time::Instant,
) -> Result<tokio::net::TcpStream, String> {
    let candidates = cfg
        .dns_cache
        .resolve_all_fresh(&cfg.endpoint_hostname)
        .await
        .map_err(|error| format!("dial-time DNS resolution failed: {error}"))?;

    for &candidate in &candidates {
        screen_ws_dial_candidate(cfg, candidate)?;
    }

    // Deliberately re-screened inside the dial loop so the policy decision
    // stays adjacent to the dial, and so a plugin instance whose active policy
    // is stricter than the resolver's still fails closed.
    dial_screened_candidates(&candidates, cfg.endpoint_port, deadline, |candidate| {
        screen_ws_dial_candidate(cfg, candidate)
    })
    .await
}

/// The time one dial candidate may spend connecting.
///
/// While more than one candidate remains, each gets an equal share of what is
/// left of the establishment budget, so a candidate that silently drops SYNs
/// (a broken IPv6 route ahead of a healthy IPv4 address) cannot spend the
/// whole `connect_timeout_ms` and starve the rest. The last candidate gets no
/// slice of its own (`None`): the outer establishment deadline bounds it, as
/// it bounds a single-address endpoint.
#[doc(hidden)]
pub fn candidate_connect_slice(
    remaining: Duration,
    remaining_candidates: usize,
) -> Option<Duration> {
    if remaining_candidates <= 1 {
        return None;
    }
    let share = u32::try_from(remaining_candidates).unwrap_or(u32::MAX);
    Some(remaining / share)
}

/// Dial `candidates` in order on `port`, re-screening each with `screen`
/// immediately before its socket is opened and bounding every non-final
/// attempt by [`candidate_connect_slice`] of the time left before `deadline`.
/// Returns the first connected stream; a screen refusal fails the whole dial.
#[doc(hidden)]
pub async fn dial_screened_candidates<F>(
    candidates: &[IpAddr],
    port: u16,
    deadline: tokio::time::Instant,
    screen: F,
) -> Result<tokio::net::TcpStream, String>
where
    F: Fn(IpAddr) -> Result<(), String>,
{
    let mut last_connect_error = None;
    for (index, &candidate) in candidates.iter().enumerate() {
        screen(candidate)?;
        let socket_addr = SocketAddr::new(candidate, port);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let attempt = tokio::net::TcpStream::connect(socket_addr);
        let result = match candidate_connect_slice(remaining, candidates.len() - index) {
            Some(slice) => tokio::time::timeout(slice, attempt)
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "candidate connect time slice elapsed",
                    ))
                }),
            None => attempt.await,
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last_connect_error = Some((socket_addr, error)),
        }
    }

    match last_connect_error {
        Some((socket_addr, error)) => Err(format!(
            "all screened connection candidates failed; last dial to {socket_addr} failed: {error}"
        )),
        None => Err("dial-time DNS resolution returned no connection candidates".to_string()),
    }
}

/// Establish a new WebSocket connection to the configured endpoint.
///
/// Resolves and screens the destination through [`connect_screened_stream`],
/// then runs the TLS + WebSocket handshake over that screened socket with
/// `client_async_tls_with_config`. The canonical admitted endpoint URL is
/// what tungstenite turns into the client request, so the configured
/// hostname remains the TLS SNI / certificate-verification identity and the
/// WebSocket `Host` authority — the screened IP is never substituted into
/// the TLS identity. The pre-built TLS connector keeps `wss://` on the gateway's CA
/// trust chain, CRL list, and `FERRUM_TLS_NO_VERIFY` setting. The entire
/// establishment path (DNS, TCP, TLS, and WebSocket Upgrade) is bounded by
/// `connect_timeout`.
///
/// `tokio_tungstenite` handles WebSocket control frames (Ping / Pong /
/// server-initiated Close) inside its `Stream` impl while the read half
/// is being polled. We don't consume any inbound application messages
/// — log shipping is write-only — but if we just `drop` the read half
/// the server stops getting Pong replies to its Pings, and after the
/// server's ping timeout it tears the connection down. Worse, a
/// server-initiated Close goes unobserved until the next `send` errors
/// out, by which time the kernel receive buffer may have filled. Spawn
/// a small drain task that polls the read side and discards every
/// message; that drives the protocol forward without doing anything
/// with the data. Unexpected Text/Binary frames mark the connection
/// finished so the flush loop invalidates both halves together.
async fn connect(cfg: &WsConfig) -> Option<WsConnection> {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};

    // ws_logging is intentionally write-only. Keep inbound parsing bounded
    // to control resource usage if the remote endpoint (or path to it) sends
    // unexpected payload data.
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(64 << 10);
    ws_cfg.max_frame_size = Some(16 << 10);

    let deadline = tokio::time::Instant::now() + cfg.connect_timeout;
    let connect_fut = async {
        let stream = connect_screened_stream(cfg, deadline)
            .await
            .map_err(WsConnectError::Egress)?;
        // A fresh request per handshake (tungstenite mints a new
        // `Sec-WebSocket-Key`). Credentials ride `custom_headers`, never the
        // admitted URI, whose query names were screened at construction.
        let mut request = cfg
            .endpoint_url
            .as_str()
            .into_client_request()
            .map_err(WsConnectError::Handshake)?;
        for (name, value) in &cfg.custom_headers {
            request.headers_mut().insert(name.clone(), value.clone());
        }
        tokio_tungstenite::client_async_tls_with_config(
            request,
            stream,
            Some(ws_cfg),
            cfg.connector.clone(),
        )
        .await
        .map_err(WsConnectError::Handshake)
    };

    match tokio::time::timeout_at(deadline, connect_fut).await {
        Ok(Ok((stream, _response))) => {
            let (sink, mut read) = stream.split();
            let (done_tx, done_rx) = watch::channel(false);
            let ignore_inbound_messages = cfg.ignore_inbound_messages;
            // Drain the read half so tungstenite can service Ping/Pong
            // and server-initiated Close frames. Mark finished on Close or
            // read error (and on application data unless
            // `inbound_message_policy: ignore`) so the writer cannot keep
            // selecting a read-dead socket. Ignored frames are already bounded
            // by `max_message_size` / `max_frame_size` and dropped unread.
            let drain = tokio::spawn(async move {
                while let Some(item) = read.next().await {
                    match item {
                        Ok(Message::Text(_)) | Ok(Message::Binary(_))
                            if ignore_inbound_messages => {}
                        Ok(Message::Text(_)) | Ok(Message::Binary(_)) => {
                            let _ = done_tx.send(true);
                            break;
                        }
                        Ok(Message::Close(_)) => {
                            let _ = done_tx.send(true);
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let _ = done_tx.send(true);
                            break;
                        }
                    }
                }
                let _ = done_tx.send(true);
            });
            Some(WsConnection {
                sink,
                drain: drain.abort_handle(),
                drain_done: done_rx,
                codec_charge: GrowableProcessReservation::new(cfg.ceiling),
                observed_ceiling_rejections: cfg.ceiling.rejections(),
            })
        }
        // No back-off here: the caller (`send_batch`) owns the retry ladder and
        // charges `reconnect_delay` once between attempts, never after the last.
        Ok(Err(WsConnectError::Egress(reason))) => {
            warn_sampled!(
                "WebSocket logging: refusing to connect to {}: {reason}",
                cfg.endpoint_url_for_logs,
            );
            None
        }
        Ok(Err(WsConnectError::Handshake(e))) => {
            warn_sampled!(
                "WebSocket logging: failed to connect to {}: {e}",
                cfg.endpoint_url_for_logs,
            );
            None
        }
        Err(_) => {
            warn_sampled!(
                "WebSocket logging: connect timeout to {} after {:?}",
                cfg.endpoint_url_for_logs,
                cfg.connect_timeout,
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::sync::atomic::AtomicBool;
    use std::thread;

    fn disconnect_entry<'a>(metadata: &'a crate::plugins::MetadataMap) -> WsDisconnectLogEntry<'a> {
        WsDisconnectLogEntry {
            event: "websocket_disconnect",
            namespace: "ferrum",
            proxy_id: "p1",
            proxy_name: Some("things-ws"),
            client_ip: "10.0.0.1",
            consumer_username: Some("alice"),
            auth_method: None,
            backend_target: "wss://backend.example.com:9000/ws",
            http_method: "GET",
            request_path: "/ws",
            handshake_status_code: 101,
            protocol: "websocket",
            listen_port: 8080,
            connection_id: 7,
            duration_ms: 42.0,
            frames_client_to_backend: 3,
            frames_backend_to_client: 5,
            bytes_client_to_backend: 128,
            bytes_backend_to_client: 256,
            timestamp_connected: "2026-01-01T00:00:00+00:00",
            timestamp_disconnected: "2026-01-01T00:00:42+00:00",
            direction: None,
            io_side: None,
            error_class: None,
            metadata,
        }
    }

    fn serialize_disconnect(entry: &WsDisconnectLogEntry<'_>, raw_schema: Value) -> Value {
        let schema =
            SummarySchema::compile(&raw_schema, "ws_logging", SchemaCapabilities::WS_LOGGING)
                .unwrap();
        let view = SchemaView {
            summary: entry,
            schema: &schema,
        };
        serde_json::to_value(view).unwrap()
    }

    #[test]
    fn ws_disconnect_flatten_keeps_metadata_named_like_unowned_http_natives() {
        // Round-3 regression: a WebSocket-disconnect entry is serialized through
        // a `summary_type: http` ws_logging schema, whose native specs include
        // HTTP-only fields (`response_status_code`, ...) that
        // `WsDisconnectLogEntry::serialize_native` never emits. Those specs
        // must NOT reserve the flatten output key, so disconnect metadata
        // sharing the name survives under the default `on_collision: skip`.
        // `http_method` / `request_path` ARE disconnect natives (the handshake
        // method and original path), so they win over same-named metadata.
        let mut metadata = crate::plugins::MetadataMap::default();
        metadata.insert("http_method".to_string(), "POST".to_string());
        metadata.insert("request_path".to_string(), "/live".to_string());
        metadata.insert("response_status_code".to_string(), "101".to_string());
        // A metadata key colliding with a native the disconnect entry DOES own
        // must still yield to the native value.
        metadata.insert("namespace".to_string(), "shadow".to_string());
        let entry = disconnect_entry(&metadata);

        let v = serialize_disconnect(
            &entry,
            json!({
                "summary_type": "http",
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );

        assert_eq!(v.get("http_method").and_then(Value::as_str), Some("GET"));
        assert_eq!(v.get("request_path").and_then(Value::as_str), Some("/ws"));
        assert_eq!(
            v.get("response_status_code").and_then(Value::as_str),
            Some("101")
        );
        // Owned + emitted native wins; the colliding metadata value is dropped.
        assert_eq!(v.get("namespace").and_then(Value::as_str), Some("ferrum"));
        // The disconnect's own native fields still serialize.
        assert_eq!(
            v.get("event").and_then(Value::as_str),
            Some("websocket_disconnect")
        );
        assert_eq!(
            v.get("bytes_client_to_backend").and_then(Value::as_u64),
            Some(128)
        );
        assert_eq!(
            v.get("timestamp_connected").and_then(Value::as_str),
            Some("2026-01-01T00:00:00+00:00")
        );
    }

    #[test]
    fn redacted_endpoint_strips_path_and_query() {
        let url = Url::parse("wss://collector.example/ingest?token=secret-token").unwrap();
        assert_eq!(
            redacted_endpoint_url(&url),
            "wss://collector.example/redacted"
        );
    }

    #[test]
    fn denied_provisional_reservation_skips_serialization() {
        struct Probe<'a>(&'a AtomicBool);
        impl Serialize for Probe<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.store(true, Ordering::SeqCst);
                serializer.serialize_str("probe")
            }
        }

        let budget = WsByteBudget::new(64);
        let _hold = budget
            .try_acquire(64)
            .expect("fill budget so provisional max-entry charge is denied");
        let ran = AtomicBool::new(false);
        let admitted = serialize_under_byte_budget(&budget, 1024, &Probe(&ran), "probe");
        assert!(
            admitted.is_none(),
            "denied aggregate reservation must fail closed"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "serializer must not run when provisional aggregate reservation is denied"
        );
        assert_eq!(budget.used(), 64);
    }

    #[test]
    fn provisional_reservation_shrinks_to_exact_charge_and_releases_on_drop() {
        let budget = WsByteBudget::new(1_048_576);
        let max_entry_bytes = 4096;
        let provisional = retained_charge_for_serialized_len(max_entry_bytes);
        let (json, lease) =
            serialize_under_byte_budget(&budget, max_entry_bytes, &json!({"k":"v"}), "http")
                .expect("admit small entry");
        let exact = retained_charge_for_serialized_len(json.len());
        assert!(
            exact < provisional,
            "exact charge must be below provisional max"
        );
        assert_eq!(lease.charged_bytes(), exact);
        assert_eq!(budget.used(), exact);

        drop(lease);
        assert_eq!(
            budget.used(),
            0,
            "drop must release the shrunk charge exactly"
        );
    }

    #[test]
    fn serialize_error_path_releases_provisional_reservation() {
        struct AlwaysFails;
        impl Serialize for AlwaysFails {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("forced serialize failure"))
            }
        }

        let budget = WsByteBudget::new(1_048_576);
        let admitted = serialize_under_byte_budget(&budget, 1024, &AlwaysFails, "broken");
        assert!(admitted.is_none());
        assert_eq!(
            budget.used(),
            0,
            "failed serialization must release the provisional lease"
        );
    }

    #[test]
    fn byte_budget_cannot_oversubscribe_or_underflow_under_concurrent_shrink() {
        const MAX_BYTES: usize = 10_000;
        let budget = Arc::new(WsByteBudget::new(MAX_BYTES));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let budget = Arc::clone(&budget);
            handles.push(thread::spawn(move || {
                for _ in 0..200 {
                    let Some(lease) = budget.try_acquire(500) else {
                        continue;
                    };
                    assert!(budget.used() <= MAX_BYTES);
                    lease.shrink_to(120);
                    assert_eq!(lease.charged_bytes(), 120);
                    assert!(budget.used() <= MAX_BYTES);
                    drop(lease);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("budget worker");
        }
        assert_eq!(
            budget.used(),
            0,
            "all leases must release without underflow wrap"
        );
    }

    #[test]
    fn shrink_racing_drop_never_underflows_budget() {
        let budget = WsByteBudget::new(1_000);
        let lease = budget.try_acquire(400).expect("lease");
        let lease2 = Arc::clone(&lease);
        let shrinker = thread::spawn(move || {
            lease2.shrink_to(50);
        });
        drop(lease);
        shrinker.join().expect("shrinker");
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn borrowed_disconnect_view_native_and_custom_schema_match_without_metadata_clone() {
        let source = include_str!("ws_logging.rs");
        // concat! keeps the forbidden needle out of the source as one literal so
        // this assertion cannot match itself.
        let owned_metadata_clone = concat!("metadata: ctx.metadata", ".clone()");
        assert!(
            !source.contains(owned_metadata_clone),
            "queue path must not deep-clone disconnect metadata before admission"
        );
        assert!(
            source.contains("metadata: &ctx.metadata"),
            "disconnect view must borrow metadata by reference"
        );

        let mut metadata = crate::plugins::MetadataMap::default();
        metadata.insert("correlation_id".to_string(), "cid-9".to_string());
        metadata.insert("authorization".to_string(), "Bearer secret".to_string());
        let ctx = WsDisconnectContext {
            namespace: "ferrum".to_string(),
            proxy_id: "proxy-ws".to_string(),
            proxy_lifecycle_generation: None,
            proxy_name: Some("websocket-proxy".to_string()),
            client_ip: "127.0.0.1".to_string(),
            backend_target: "ws://backend.local/chat".to_string(),
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port: 8080,
            duration_ms: 250.0,
            frames_client_to_backend: 3,
            frames_backend_to_client: 4,
            bytes_client_to_backend: 128,
            bytes_backend_to_client: 256,
            timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
            timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
            direction: Some(Direction::ClientToBackend),
            io_side: Some(crate::proxy::tcp_proxy::StreamIoSide::Write),
            error_class: Some(crate::retry::ErrorClass::ConnectionReset),
            consumer_username: Some("alice".to_string()),
            principal_origin: Some(crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            auth_method: Some("jwt_auth"),
            connection_id: 0,
            metadata,
        };
        let entry = WsDisconnectLogEntry::from(&ctx);

        let native = serde_json::to_value(&entry).expect("native serialize");
        assert_eq!(native["event"], "websocket_disconnect");
        assert_eq!(native["bytes_client_to_backend"], 128);
        assert_eq!(native["bytes_backend_to_client"], 256);
        assert_eq!(native["timestamp_connected"], "2026-01-01T00:00:00+00:00");
        assert_eq!(
            native["timestamp_disconnected"],
            "2026-01-01T00:00:01+00:00"
        );
        assert_eq!(native["metadata"]["correlation_id"], "cid-9");
        assert_eq!(native["metadata"]["authorization"], "[REDACTED]");
        // Pointer equality proves the view still aliases the context map.
        assert!(std::ptr::eq(entry.metadata, &ctx.metadata));

        let custom = serialize_disconnect(
            &entry,
            json!({
                "summary_type": "http",
                "rename": { "event": "kind" },
                "derived_fields": [
                    { "name": "record_type", "kind": "summary_kind" },
                    { "name": "outcome", "kind": "outcome" },
                    { "name": "backend_host", "kind": "backend_host" }
                ],
                "metadata": { "mode": "flatten", "prefix": "meta_" }
            }),
        );
        assert_eq!(custom["kind"], "websocket_disconnect");
        assert_eq!(custom["record_type"], "websocket_disconnect");
        assert_eq!(custom["outcome"], "error");
        assert_eq!(custom["backend_host"], "backend.local");
        assert_eq!(custom["meta_correlation_id"], "cid-9");
        assert_eq!(custom["meta_authorization"], "[REDACTED]");
        assert_eq!(custom["bytes_client_to_backend"], 128);
        assert_eq!(custom["timestamp_connected"], "2026-01-01T00:00:00+00:00");
    }
}
