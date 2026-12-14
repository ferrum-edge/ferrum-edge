//! Serde wrapper that applies a [`SummarySchema`] at serialize time.
//!
//! `SchemaView<'a, T: SchemaSerializable>` implements [`serde::Serialize`]
//! by walking the compiled `fields` vec and dispatching native field
//! emission to the typed summary via the trait. Static and derived fields
//! are handled inline; metadata is delegated back through
//! `serialize_redacted_metadata` so redaction is preserved on every path.

use std::collections::HashSet;

use serde::Serializer;
use serde::ser::{Serialize, SerializeMap};

use super::{
    CollisionMode, DerivedKind, FieldSpec, HTTP_FIELDS, MetadataPolicy, NativeText, STREAM_FIELDS,
    SummarySchema, TimestampFormat,
};
use crate::plugins::utils::metadata_redaction::{
    REDACTED_PLACEHOLDER, RedactedSummaryMetadata, is_internal_only_metadata_key,
    metadata_value_is_redacted_for_summary,
};
use crate::plugins::{StreamTransactionSummary, TransactionSummary};

/// Output keys already claimed by the schema's own fields, consulted by
/// `flatten` metadata to decide whether a promoted metadata key collides.
///
/// The bulk of the set — every static key, and every native key on a schema
/// that is not capability-scoped — is invariant across records and lives on
/// the compiled [`SummarySchema::flatten_reserved`], borrowed here rather than
/// rebuilt. Only the genuinely per-record reservations are pushed into
/// `per_record`: derived keys, which reserve only when the value was actually
/// emitted, and (under a capability schema) the native keys the concrete entry
/// kind owns. Those are borrowed `&str` from the compiled schema, so nothing
/// is cloned. In the common case — a BASE schema with no derived fields —
/// `per_record` stays empty and never allocates.
pub struct EmittedKeys<'s> {
    reserved: &'s HashSet<Box<str>>,
    per_record: Vec<&'s str>,
}

impl<'s> EmittedKeys<'s> {
    fn new(schema: &'s SummarySchema) -> Self {
        Self {
            reserved: &schema.flatten_reserved,
            per_record: Vec::new(),
        }
    }

    /// Claim an output key for this record only.
    fn reserve(&mut self, out_key: &'s str) {
        self.per_record.push(out_key);
    }

    /// `true` when some field of this record already owns `key`.
    pub(crate) fn contains(&self, key: &str) -> bool {
        self.reserved.contains(key) || self.per_record.contains(&key)
    }
}

/// Bridge between a typed summary and the schema serializer. Each native
/// field name is dispatched here so the typed value is emitted with
/// `serialize_entry` — no intermediate `serde_json::Value`.
pub trait SchemaSerializable {
    /// Emit a native field by its source name under `out_key`. No-op if
    /// `source` doesn't match a field on this struct (schema may include
    /// fields from the other summary type in `SummaryType::Both` mode).
    /// Native `skip_serializing_if` semantics are preserved.
    fn serialize_native<S>(
        &self,
        source: &'static str,
        out_key: &str,
        ts_format: TimestampFormat,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: SerializeMap;

    /// `true` when `source` is a native field of THIS entry kind. Used to
    /// scope flatten-collision reservation per entry kind under a
    /// capability schema, where one `summary_type` is shared by more than one
    /// entry kind. A native spec reserves its flatten output key only when the
    /// concrete entry owns it, so a field owned by *another* entry kind — a
    /// WebSocket-disconnect field (`event`, `direction`, `io_side`) on an HTTP
    /// summary, or an HTTP-only field (`http_method`, `request_path`,
    /// `response_status_code`) on a WebSocket-disconnect entry — does not
    /// reserve, and a flattened metadata key of that name survives instead of
    /// being silently dropped. BASE schemas reserve every native key
    /// unconditionally and never consult this, so BASE callers are unaffected.
    fn owns_native(&self, source: &str) -> bool;

    /// Emit a derived value under `out_key`. Returns `Ok(false)` when the
    /// kind doesn't apply to this summary type (e.g. `StatusClass` on a
    /// stream summary) so the caller knows whether the key was emitted.
    fn serialize_derived<S>(
        &self,
        kind: DerivedKind,
        out_key: &str,
        map: &mut S,
    ) -> Result<bool, S::Error>
    where
        S: SerializeMap;

    /// String view of a transformable native field (`schema.transforms`).
    ///
    /// Return [`NativeText::Text`] for every field in
    /// [`super::transform::TRANSFORMABLE_FIELDS`] this entry kind carries with
    /// a value, and [`NativeText::Absent`] when it carries the field without
    /// one. The default, [`NativeText::NotTransformable`], makes the projection
    /// DROP a transformed field rather than emit it untransformed, so an entry
    /// kind that forgets to expose a field fails closed. Only the
    /// transaction-summary family admits `transforms` at compile time.
    fn native_text(&self, _source: &str) -> NativeText<'_> {
        NativeText::NotTransformable
    }

    /// Raw (unredacted) metadata value for `key`, used by `flatten` +
    /// `on_collision: overwrite` to substitute the metadata value in place of
    /// the colliding field so the record carries each key exactly once. The
    /// caller applies redaction and internal-key omission. Entry kinds without
    /// a metadata map keep the default `None`.
    fn metadata_value(&self, _key: &str) -> Option<&str> {
        None
    }

    /// `true` for a `request_mirror` shadow summary, whose own
    /// `MIRROR_SUMMARY_SAFE_METADATA_KEYS` values are reviewed for logging.
    fn is_mirror_summary(&self) -> bool {
        false
    }

    /// Emit metadata according to `policy`. Sensitive keys must be
    /// redacted; pass `emitted` so flatten can avoid colliding with
    /// already-emitted top-level keys.
    fn serialize_metadata<S>(
        &self,
        policy: &MetadataPolicy,
        emitted: &EmittedKeys<'_>,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: SerializeMap;
}

/// Schema-aware view over a typed summary.
pub struct SchemaView<'a, T: SchemaSerializable> {
    pub summary: &'a T,
    pub schema: &'a SummarySchema,
}

impl<'a, T: SchemaSerializable> Serialize for SchemaView<'a, T> {
    fn serialize<S>(&self, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Bind the compiled schema once: every borrow below (the reservation
        // set and each output key) lives as long as the schema itself, not as
        // long as this `&self`.
        let schema: &'a SummarySchema = self.schema;
        let mut map = ser.serialize_map(None)?;

        // The emitted-key set is ONLY consulted by `flatten_metadata` for
        // collision detection. For `Nested` / `Omit` policies it is dead
        // weight, so nothing is reserved at all. Under `Flatten` the
        // invariant half of the set is already compiled onto the schema
        // (`SummarySchema::flatten_reserved`) and is borrowed, not rebuilt;
        // only per-record reservations are pushed below.
        let track_emitted = matches!(schema.metadata, MetadataPolicy::Flatten { .. });
        let mut emitted = EmittedKeys::new(schema);
        if track_emitted && schema.capability_scoped {
            // A capability schema resolves native ownership per entry kind, so
            // its native reservations really are per record. One reservation
            // up front beats growing the vec field by field.
            emitted.per_record.reserve(schema.fields.len());
        }

        // `flatten` + `on_collision: overwrite`: a metadata entry whose
        // promoted key collides with one of the schema's own fields replaces
        // that field's value IN PLACE, so the record carries the key exactly
        // once (a duplicate JSON key would make the line's meaning depend on
        // the downstream parser). `flatten_metadata` then skips every reserved
        // key, which is exactly the set substituted here.
        let overwrite_prefix: Option<Option<&'a str>> = match &schema.metadata {
            MetadataPolicy::Flatten {
                prefix,
                on_collision: CollisionMode::Overwrite,
            } => Some(prefix.as_deref()),
            _ => None,
        };

        for spec in &schema.fields {
            match spec {
                FieldSpec::Native {
                    source,
                    out_key,
                    is_timestamp,
                    // `extension` is consulted only by `order` completeness in
                    // compilation; flatten reservation below keys off
                    // `owns_native`, which subsumes it.
                    extension: _,
                    transform,
                } => {
                    let ts_format = if *is_timestamp {
                        schema.timestamp_format
                    } else {
                        TimestampFormat::Rfc3339
                    };
                    // A key reserves (and is therefore substitutable) for this
                    // entry when the schema is not capability-scoped, or when
                    // the concrete entry kind owns the field — see below.
                    let replacement = match overwrite_prefix {
                        Some(prefix)
                            if !schema.capability_scoped || self.summary.owns_native(source) =>
                        {
                            flatten_overwrite_value(self.summary, prefix, out_key)
                        }
                        _ => None,
                    };
                    if let Some(value) = replacement {
                        map.serialize_entry(out_key.as_str(), value)?;
                    } else if let Some(transform) = transform {
                        match self.summary.native_text(source) {
                            NativeText::Text(text) => {
                                transform.serialize_entry(out_key, text, &mut map)?;
                            }
                            // No value to transform: native serialization
                            // keeps its exact null-or-skip behavior.
                            NativeText::Absent => {
                                self.summary
                                    .serialize_native(source, out_key, ts_format, &mut map)?;
                            }
                            // Fail closed: never emit a transformed field raw.
                            NativeText::NotTransformable => {}
                        }
                    } else {
                        self.summary
                            .serialize_native(source, out_key, ts_format, &mut map)?;
                    }
                    // Reserve the output key for flatten-collision detection.
                    //
                    // A BASE schema (`capability_scoped == false`) is only ever
                    // applied to the single entry kind its `summary_type`
                    // names, so every native key reserves unconditionally —
                    // byte-identical to pre-capability behavior for every
                    // non-`ws_logging` plugin.
                    //
                    // A capability schema (`ws_logging`) shares one
                    // `summary_type` (`http` / `both`) across more than one
                    // entry kind: a `WsDisconnectLogEntry` flows through an
                    // `http` schema whose native specs include HTTP-only fields
                    // (`http_method`, `request_path`, `response_status_code`, …)
                    // that the disconnect entry never serializes — and,
                    // symmetrically, an ordinary HTTP summary flows through the
                    // same schema whose specs include WebSocket-disconnect
                    // fields (`event`, `direction`, `io_side`, …) it never
                    // serializes. Reserve a key only when the concrete entry
                    // actually owns it, so a flattened metadata key sharing a
                    // native name owned by *another* entry kind survives
                    // instead of being silently dropped under `on_collision:
                    // skip`. `extension` is unused here (kept for `order`
                    // completeness) because `owns_native` subsumes it.
                    //
                    // A non-capability schema reserved every native key at
                    // compile time, so only the capability case reserves here.
                    if track_emitted && schema.capability_scoped && self.summary.owns_native(source)
                    {
                        emitted.reserve(out_key);
                    }
                }
                FieldSpec::Static { out_key, value } => {
                    // Static keys are unconditional and already compiled into
                    // `SummarySchema::flatten_reserved`.
                    match overwrite_prefix
                        .and_then(|prefix| flatten_overwrite_value(self.summary, prefix, out_key))
                    {
                        Some(replacement) => map.serialize_entry(out_key, replacement)?,
                        None => map.serialize_entry(out_key, value)?,
                    }
                }
                FieldSpec::Derived { out_key, kind } => {
                    match overwrite_prefix
                        .and_then(|prefix| flatten_overwrite_value(self.summary, prefix, out_key))
                    {
                        Some(replacement) => {
                            map.serialize_entry(out_key, replacement)?;
                            emitted.reserve(out_key);
                        }
                        None => {
                            let emitted_now =
                                self.summary.serialize_derived(*kind, out_key, &mut map)?;
                            if track_emitted && emitted_now {
                                emitted.reserve(out_key);
                            }
                        }
                    }
                }
            }
        }

        self.summary
            .serialize_metadata(&schema.metadata, &emitted, &mut map)?;

        map.end()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn emit_timestamp<S: SerializeMap>(
    out_key: &str,
    rfc3339: &str,
    ts_format: TimestampFormat,
    map: &mut S,
) -> Result<(), S::Error> {
    match ts_format {
        TimestampFormat::Rfc3339 => map.serialize_entry(out_key, rfc3339),
        TimestampFormat::EpochMs => match crate::time_compat::parse_rfc3339_chrono(rfc3339) {
            Ok(dt) => map.serialize_entry(out_key, &dt.unix_timestamp_millis()),
            Err(_) => map.serialize_entry(out_key, rfc3339),
        },
        TimestampFormat::EpochS => match crate::time_compat::parse_rfc3339_chrono(rfc3339) {
            Ok(dt) => map.serialize_entry(out_key, &dt.unix_timestamp()),
            Err(_) => map.serialize_entry(out_key, rfc3339),
        },
    }
}

pub(crate) fn extract_host_from_url(s: &str) -> Option<&str> {
    // Strip scheme.
    let after_scheme = if let Some(idx) = s.find("://") {
        &s[idx + 3..]
    } else {
        s
    };
    // Take up to next `/`, `?`, or `#`.
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let host_port = &after_scheme[..end];
    if host_port.is_empty() {
        return None;
    }
    // Trim trailing port. IPv6 is bracketed: `[::1]:8080`.
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return Some(&rest[..end]);
    }
    Some(match host_port.rfind(':') {
        Some(idx) => &host_port[..idx],
        None => host_port,
    })
}

pub(crate) fn status_class(code: u16) -> &'static str {
    match code {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// The redacted metadata value that `flatten` + `on_collision: overwrite`
/// substitutes for the schema field emitted under `out_key`, if the record's
/// metadata carries the key that promotes onto it.
fn flatten_overwrite_value<'v, T: SchemaSerializable>(
    summary: &'v T,
    prefix: Option<&str>,
    out_key: &str,
) -> Option<&'v str> {
    let key = match prefix {
        Some(prefix) => out_key.strip_prefix(prefix)?,
        None => out_key,
    };
    if is_internal_only_metadata_key(key) {
        return None;
    }
    let value = summary.metadata_value(key)?;
    Some(
        if metadata_value_is_redacted_for_summary(key, summary.is_mirror_summary()) {
            REDACTED_PLACEHOLDER
        } else {
            value
        },
    )
}

/// The flattened output key; borrows `key` when there is no prefix, so an
/// unprefixed flatten allocates nothing per metadata entry.
fn flatten_key<'k>(key: &'k str, prefix: Option<&str>) -> std::borrow::Cow<'k, str> {
    match prefix {
        Some(p) => {
            let mut out = String::with_capacity(p.len() + key.len());
            out.push_str(p);
            out.push_str(key);
            std::borrow::Cow::Owned(out)
        }
        None => std::borrow::Cow::Borrowed(key),
    }
}

// ---------------------------------------------------------------------------
// Impl for TransactionSummary
// ---------------------------------------------------------------------------

impl SchemaSerializable for TransactionSummary {
    fn owns_native(&self, source: &str) -> bool {
        HTTP_FIELDS.iter().any(|f| f.name == source)
    }

    fn native_text(&self, source: &str) -> NativeText<'_> {
        match source {
            "client_ip" => NativeText::Text(&self.client_ip),
            "consumer_username" => NativeText::from_option(self.consumer_username.as_deref()),
            "request_path" => NativeText::Text(&self.request_path),
            "request_user_agent" => NativeText::from_option(self.request_user_agent.as_deref()),
            "backend_target" => NativeText::from_option(self.backend_target.as_deref()),
            "backend_resolved_ip" => NativeText::from_option(self.backend_resolved_ip.as_deref()),
            _ => NativeText::NotTransformable,
        }
    }

    fn metadata_value(&self, key: &str) -> Option<&str> {
        self.metadata.get(key).map(String::as_str)
    }

    fn is_mirror_summary(&self) -> bool {
        self.mirror
    }

    fn serialize_native<S>(
        &self,
        source: &'static str,
        out_key: &str,
        ts_format: TimestampFormat,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: SerializeMap,
    {
        match source {
            "namespace" => map.serialize_entry(out_key, &self.namespace),
            "timestamp_received" => {
                emit_timestamp(out_key, &self.timestamp_received, ts_format, map)
            }
            "client_ip" => map.serialize_entry(out_key, &self.client_ip),
            "consumer_username" => map.serialize_entry(out_key, &self.consumer_username),
            "auth_method" => match self.auth_method {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "http_method" => map.serialize_entry(out_key, &self.http_method),
            "request_path" => map.serialize_entry(out_key, &self.request_path),
            "proxy_id" => match &self.proxy_id {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "proxy_name" => match &self.proxy_name {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "backend_target" => map.serialize_entry(out_key, &self.backend_target),
            "backend_resolved_ip" => match &self.backend_resolved_ip {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "response_status_code" => map.serialize_entry(out_key, &self.response_status_code),
            "grpc_status" => match self.grpc_status() {
                Some(value) => map.serialize_entry(out_key, &value),
                None => Ok(()),
            },
            "latency_total_ms" => map.serialize_entry(out_key, &self.latency_total_ms),
            "latency_gateway_processing_ms" => {
                map.serialize_entry(out_key, &self.latency_gateway_processing_ms)
            }
            "latency_backend_ttfb_ms" => {
                map.serialize_entry(out_key, &self.latency_backend_ttfb_ms)
            }
            "latency_backend_total_ms" => {
                map.serialize_entry(out_key, &self.latency_backend_total_ms)
            }
            "latency_plugin_execution_ms" => {
                map.serialize_entry(out_key, &self.latency_plugin_execution_ms)
            }
            "latency_plugin_external_io_ms" => {
                map.serialize_entry(out_key, &self.latency_plugin_external_io_ms)
            }
            "latency_gateway_overhead_ms" => {
                map.serialize_entry(out_key, &self.latency_gateway_overhead_ms)
            }
            "request_user_agent" => map.serialize_entry(out_key, &self.request_user_agent),
            "response_streamed" => {
                if self.response_streamed {
                    map.serialize_entry(out_key, &true)
                } else {
                    Ok(())
                }
            }
            "client_disconnected" => {
                if self.client_disconnected {
                    map.serialize_entry(out_key, &true)
                } else {
                    Ok(())
                }
            }
            "error_class" => match &self.error_class {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "body_error_class" => match &self.body_error_class {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "body_completed" => {
                if self.body_completed {
                    map.serialize_entry(out_key, &true)
                } else {
                    Ok(())
                }
            }
            "response_delivery" => map.serialize_entry(out_key, &self.response_delivery),
            "bytes_sent" => {
                if self.bytes_sent != 0 {
                    map.serialize_entry(out_key, &self.bytes_sent)
                } else {
                    Ok(())
                }
            }
            "bytes_received" => {
                if self.bytes_received != 0 {
                    map.serialize_entry(out_key, &self.bytes_received)
                } else {
                    Ok(())
                }
            }
            // Native serialization emits both counters only when nonzero
            // (zero means "not gRPC"). Keep the same guard so a schema-shaped
            // record matches the unschemed line field for field.
            "grpc_request_messages" => {
                if self.grpc_request_messages != 0 {
                    map.serialize_entry(out_key, &self.grpc_request_messages)
                } else {
                    Ok(())
                }
            }
            "grpc_response_messages" => {
                if self.grpc_response_messages != 0 {
                    map.serialize_entry(out_key, &self.grpc_response_messages)
                } else {
                    Ok(())
                }
            }
            "mirror" => {
                if self.mirror {
                    map.serialize_entry(out_key, &true)
                } else {
                    Ok(())
                }
            }
            // `TransactionSummary.metadata` has `serialize_with` but no
            // `skip_serializing_if` — emitted unconditionally to match
            // native serde output. Stream's `metadata` (below) carries
            // `skip_serializing_if = "HashMap::is_empty"` and so guards
            // empty maps explicitly. Keep both branches aligned with
            // their native struct attributes.
            "metadata" => map.serialize_entry(
                out_key,
                &RedactedSummaryMetadata {
                    metadata: &self.metadata,
                    mirror: self.mirror,
                },
            ),
            // Unknown / stream-only sources are silently skipped — compile()
            // already validated names against the registry for the schema's
            // summary_type. SummaryType::Both schemas legitimately include
            // names that don't apply here.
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
        S: SerializeMap,
    {
        match kind {
            DerivedKind::StatusClass => {
                let s = status_class(self.response_status_code);
                map.serialize_entry(out_key, s)?;
                Ok(true)
            }
            DerivedKind::BackendHost => match &self.backend_target {
                Some(url) => match extract_host_from_url(url) {
                    Some(h) => {
                        map.serialize_entry(out_key, h)?;
                        Ok(true)
                    }
                    None => Ok(false),
                },
                None => Ok(false),
            },
            DerivedKind::SummaryKind => {
                map.serialize_entry(out_key, "http")?;
                Ok(true)
            }
            DerivedKind::Outcome => {
                let is_error = self.response_status_code >= 500 || self.is_terminal_failure();
                map.serialize_entry(out_key, if is_error { "error" } else { "ok" })?;
                Ok(true)
            }
        }
    }

    fn serialize_metadata<S>(
        &self,
        policy: &MetadataPolicy,
        emitted: &EmittedKeys<'_>,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: SerializeMap,
    {
        serialize_summary_schema_metadata(&self.metadata, self.mirror, policy, emitted, map)
    }
}

// ---------------------------------------------------------------------------
// Impl for StreamTransactionSummary
// ---------------------------------------------------------------------------

impl SchemaSerializable for StreamTransactionSummary {
    fn owns_native(&self, source: &str) -> bool {
        STREAM_FIELDS.iter().any(|f| f.name == source)
    }

    fn native_text(&self, source: &str) -> NativeText<'_> {
        match source {
            "client_ip" => NativeText::Text(&self.client_ip),
            "consumer_username" => NativeText::from_option(self.consumer_username.as_deref()),
            "backend_target" => NativeText::Text(&self.backend_target),
            "backend_resolved_ip" => NativeText::from_option(self.backend_resolved_ip.as_deref()),
            "sni_hostname" => NativeText::from_option(self.sni_hostname.as_deref()),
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
        S: SerializeMap,
    {
        match source {
            "namespace" => map.serialize_entry(out_key, &self.namespace),
            "proxy_id" => map.serialize_entry(out_key, &self.proxy_id),
            "proxy_name" => map.serialize_entry(out_key, &self.proxy_name),
            "client_ip" => map.serialize_entry(out_key, &self.client_ip),
            "consumer_username" => match &self.consumer_username {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "auth_method" => match self.auth_method {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "backend_target" => map.serialize_entry(out_key, &self.backend_target),
            "backend_resolved_ip" => match &self.backend_resolved_ip {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "protocol" => map.serialize_entry(out_key, &self.protocol),
            "listen_port" => map.serialize_entry(out_key, &self.listen_port),
            "duration_ms" => map.serialize_entry(out_key, &self.duration_ms),
            "bytes_sent" => map.serialize_entry(out_key, &self.bytes_sent),
            "bytes_received" => map.serialize_entry(out_key, &self.bytes_received),
            "connection_error" => map.serialize_entry(out_key, &self.connection_error),
            "error_class" => match &self.error_class {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "disconnect_direction" => match &self.disconnect_direction {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "disconnect_cause" => match &self.disconnect_cause {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "timestamp_connected" => {
                emit_timestamp(out_key, &self.timestamp_connected, ts_format, map)
            }
            "timestamp_disconnected" => {
                emit_timestamp(out_key, &self.timestamp_disconnected, ts_format, map)
            }
            "sni_hostname" => match &self.sni_hostname {
                Some(v) => map.serialize_entry(out_key, v),
                None => Ok(()),
            },
            "metadata" => {
                // `StreamTransactionSummary.metadata` carries
                // `skip_serializing_if = "HashMap::is_empty"` in its
                // serde attribute; preserve that here so schema output
                // matches native output for empty-metadata stream
                // summaries. HTTP's branch (above) emits unconditionally
                // because its native attribute has no skip guard.
                if !self.metadata.is_empty() {
                    map.serialize_entry(out_key, &MetadataNested(&self.metadata))?;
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
        S: SerializeMap,
    {
        use crate::plugins::DisconnectCause;
        match kind {
            DerivedKind::StatusClass => {
                // Stream summaries have no HTTP status — emit a stable
                // sentinel so dashboards don't see the key occasionally
                // missing.
                map.serialize_entry(out_key, "none")?;
                Ok(true)
            }
            DerivedKind::BackendHost => match extract_host_from_url(&self.backend_target) {
                Some(h) => {
                    map.serialize_entry(out_key, h)?;
                    Ok(true)
                }
                None => Ok(false),
            },
            DerivedKind::SummaryKind => {
                map.serialize_entry(out_key, "stream")?;
                Ok(true)
            }
            DerivedKind::Outcome => {
                let is_error = self.connection_error.is_some()
                    || self.error_class.is_some()
                    || matches!(self.disconnect_cause, Some(DisconnectCause::BackendError));
                map.serialize_entry(out_key, if is_error { "error" } else { "ok" })?;
                Ok(true)
            }
        }
    }

    fn serialize_metadata<S>(
        &self,
        policy: &MetadataPolicy,
        emitted: &EmittedKeys<'_>,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: SerializeMap,
    {
        serialize_schema_metadata(&self.metadata, policy, emitted, map)
    }
}

// ---------------------------------------------------------------------------
// Metadata helpers
// ---------------------------------------------------------------------------

/// Wrapper that serializes a metadata HashMap with redaction. Used when
/// metadata is emitted as a nested object.
pub(crate) struct MetadataNested<'a, MS = std::collections::hash_map::RandomState>(
    pub(crate) &'a std::collections::HashMap<String, String, MS>,
);

impl<MS: std::hash::BuildHasher> Serialize for MetadataNested<'_, MS> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        crate::plugins::utils::metadata_redaction::serialize_redacted_metadata(self.0, ser)
    }
}

fn flatten_metadata<MS: std::hash::BuildHasher, S>(
    metadata: &std::collections::HashMap<String, String, MS>,
    mirror_summary: bool,
    prefix: Option<&str>,
    emitted: &EmittedKeys<'_>,
    map: &mut S,
) -> Result<(), S::Error>
where
    S: SerializeMap,
{
    // A promoted key is never re-checked against an earlier promoted key:
    // `flatten_key` prepends one constant prefix, so it is injective over the
    // metadata map's already-unique keys and two metadata entries cannot
    // produce the same output key.
    for (key, value) in metadata {
        if is_internal_only_metadata_key(key) {
            continue;
        }
        let out_key = flatten_key(key, prefix);
        // A reserved key is never emitted a second time. Under `skip` the
        // schema's own field keeps it; under `overwrite` `SchemaView` already
        // wrote this metadata value in that field's place.
        if emitted.contains(&out_key) {
            continue;
        }
        if metadata_value_is_redacted_for_summary(key, mirror_summary) {
            map.serialize_entry(&out_key, REDACTED_PLACEHOLDER)?;
        } else {
            map.serialize_entry(&out_key, value)?;
        }
    }
    Ok(())
}

/// Apply the compiled metadata policy for a schema-serializable entry.
///
/// The nested form is emitted by `serialize_native`; this helper owns the
/// omit / flatten behavior shared by the built-in summary types and
/// WebSocket disconnect entries.
pub(crate) fn serialize_schema_metadata<MS: std::hash::BuildHasher, S>(
    metadata: &std::collections::HashMap<String, String, MS>,
    policy: &MetadataPolicy,
    emitted: &EmittedKeys<'_>,
    map: &mut S,
) -> Result<(), S::Error>
where
    S: SerializeMap,
{
    serialize_summary_schema_metadata(metadata, false, policy, emitted, map)
}

/// [`serialize_schema_metadata`] for a transaction summary that may be a
/// `request_mirror` shadow summary (`mirror_summary`).
pub(crate) fn serialize_summary_schema_metadata<MS: std::hash::BuildHasher, S>(
    metadata: &std::collections::HashMap<String, String, MS>,
    mirror_summary: bool,
    policy: &MetadataPolicy,
    emitted: &EmittedKeys<'_>,
    map: &mut S,
) -> Result<(), S::Error>
where
    S: SerializeMap,
{
    match policy {
        MetadataPolicy::Nested | MetadataPolicy::Omit => Ok(()),
        MetadataPolicy::Flatten {
            prefix,
            on_collision: _,
        } => flatten_metadata(metadata, mirror_summary, prefix.as_deref(), emitted, map),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{
        Direction, DisconnectCause, StreamTransactionSummary, TransactionSummary,
    };
    use serde_json::{Value, json};

    fn http_summary() -> TransactionSummary {
        TransactionSummary {
            namespace: "ferrum".into(),
            timestamp_received: "2026-05-11T12:00:00Z".into(),
            client_ip: "10.0.0.1".into(),
            consumer_username: Some("alice".into()),
            principal_origin: Some(crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            http_method: "GET".into(),
            request_path: "/api/v1/things".into(),
            proxy_id: Some("p1".into()),
            proxy_name: Some("things-api".into()),
            backend_target: Some("https://backend.example.com:8443/things".into()),
            response_status_code: 200,
            latency_total_ms: 12.5,
            bytes_received: 1024,
            grpc_request_messages: 0,
            grpc_response_messages: 0,
            metadata: crate::plugins::MetadataMap::from_iter([
                ("trace_id".to_string(), "abc-123".to_string()),
                ("authorization".to_string(), "Bearer secret".to_string()),
            ]),
            ..TransactionSummary::default()
        }
    }

    fn stream_summary() -> StreamTransactionSummary {
        StreamTransactionSummary {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum".into(),
            proxy_id: "tcp-p1".into(),
            proxy_lifecycle_generation: None,
            proxy_name: Some("postgres-front".into()),
            client_ip: "10.0.0.2".into(),
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            backend_target: "10.5.0.10:5432".into(),
            backend_resolved_ip: None,
            protocol: "tcp".into(),
            listen_port: 5432,
            duration_ms: 100.0,
            bytes_sent: 200,
            bytes_received: 400,
            connection_error: None,
            error_class: None,
            disconnect_direction: Some(Direction::BackendToClient),
            disconnect_cause: Some(DisconnectCause::GracefulShutdown),
            timestamp_connected: "2026-05-11T12:00:00Z".into(),
            timestamp_disconnected: "2026-05-11T12:01:40Z".into(),
            sni_hostname: None,
            metadata: crate::plugins::MetadataMap::from_iter([(
                "session_id".to_string(),
                "xyz".to_string(),
            )]),
        }
    }

    fn serialize_via(summary: &TransactionSummary, raw_schema: Value) -> Value {
        let schema =
            SummarySchema::compile(&raw_schema, "test", super::super::SchemaCapabilities::BASE)
                .unwrap();
        let view = SchemaView {
            summary,
            schema: &schema,
        };
        serde_json::to_value(view).unwrap()
    }

    fn serialize_stream(summary: &StreamTransactionSummary, raw_schema: Value) -> Value {
        let schema =
            SummarySchema::compile(&raw_schema, "test", super::super::SchemaCapabilities::BASE)
                .unwrap();
        let view = SchemaView {
            summary,
            schema: &schema,
        };
        serde_json::to_value(view).unwrap()
    }

    fn serialize_via_ws(summary: &TransactionSummary, raw_schema: Value) -> Value {
        let schema = SummarySchema::compile(
            &raw_schema,
            "ws_logging",
            super::super::SchemaCapabilities::WS_LOGGING,
        )
        .unwrap();
        let view = SchemaView {
            summary,
            schema: &schema,
        };
        serde_json::to_value(view).unwrap()
    }

    #[test]
    fn http_entry_in_ws_schema_does_not_reserve_ws_only_keys_for_flatten() {
        // Regression for the Codex finding: under the WS capability the
        // compiled fields vec carries native `event` / `direction` / `io_side`
        // specs, but an ORDINARY HTTP summary never serializes them. Those
        // specs must NOT reserve the output key, so a flattened metadata key
        // sharing the name survives instead of being silently dropped.
        let mut s = http_summary();
        s.metadata
            .insert("event".to_string(), "from-metadata".to_string());
        s.metadata.insert("direction".to_string(), "up".to_string());
        s.metadata.insert("io_side".to_string(), "read".to_string());
        let v = serialize_via_ws(
            &s,
            json!({
                "summary_type": "http",
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );
        // The key survives; its value is redacted because `event` is not an
        // allowlisted metadata name (fail closed, issue #6619).
        assert_eq!(v.get("event").and_then(Value::as_str), Some("[REDACTED]"));
        assert_eq!(v.get("direction").and_then(Value::as_str), Some("up"));
        assert_eq!(v.get("io_side").and_then(Value::as_str), Some("read"));
    }

    #[test]
    fn base_native_key_still_reserved_in_flatten_collision() {
        // BASE unchanged: a base native field that DID serialize reserves its
        // key, so a flattened metadata key of the same name is skipped.
        let mut s = http_summary();
        s.metadata
            .insert("namespace".to_string(), "from-metadata".to_string());
        let v = serialize_via(
            &s,
            json!({
                "summary_type": "http",
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );
        // Native namespace wins; the colliding metadata value is dropped.
        assert_eq!(v.get("namespace").and_then(Value::as_str), Some("ferrum"));
    }

    #[test]
    fn http_entry_in_ws_both_schema_does_not_reserve_unowned_base_keys_for_flatten() {
        // Round-3 regression: under the WS capability a `both` schema carries
        // native specs for BOTH entry kinds — including stream-only base
        // fields such as `protocol` that an ordinary HTTP summary never
        // serializes. Those specs must NOT reserve the flatten output key, so
        // a metadata key sharing the name survives; a native the HTTP entry
        // DOES own still wins.
        let mut s = http_summary();
        s.metadata
            .insert("protocol".to_string(), "from-metadata".to_string());
        s.metadata
            .insert("namespace".to_string(), "shadow".to_string());
        let v = serialize_via_ws(
            &s,
            json!({
                "summary_type": "both",
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );
        // Stream-only native the HTTP entry does not own → metadata survives.
        // (Its value is redacted: `protocol` is not an allowlisted name.)
        assert_eq!(
            v.get("protocol").and_then(Value::as_str),
            Some("[REDACTED]")
        );
        // Owned + emitted native → native value wins, metadata dropped.
        assert_eq!(v.get("namespace").and_then(Value::as_str), Some("ferrum"));
    }

    #[test]
    fn base_both_schema_reserves_unowned_native_key_for_flatten() {
        // BASE stays byte-identical to pre-capability behavior: EVERY native
        // spec reserves its flatten key unconditionally, even a stream-only
        // field the HTTP entry never serializes. The colliding metadata value
        // is therefore dropped (and no top-level `protocol` is written), exactly
        // as on `main`.
        let mut s = http_summary();
        s.metadata
            .insert("protocol".to_string(), "from-metadata".to_string());
        let v = serialize_via(
            &s,
            json!({
                "summary_type": "both",
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );
        assert!(v.get("protocol").is_none());
    }

    #[test]
    fn rename_emits_new_key() {
        let v = serialize_via(
            &http_summary(),
            json!({ "summary_type": "http", "rename": { "proxy_id": "route_id" } }),
        );
        assert_eq!(v.get("route_id").and_then(Value::as_str), Some("p1"));
        assert!(v.get("proxy_id").is_none());
    }

    #[test]
    fn omit_drops_field() {
        let v = serialize_via(
            &http_summary(),
            json!({ "summary_type": "http", "omit": ["namespace"] }),
        );
        assert!(v.get("namespace").is_none());
    }

    #[test]
    fn static_field_emitted_as_literal() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "static_fields": { "env": "production", "shard": 7 }
            }),
        );
        assert_eq!(v.get("env").and_then(Value::as_str), Some("production"));
        assert_eq!(v.get("shard").and_then(Value::as_u64), Some(7));
    }

    #[test]
    fn derived_status_class_2xx() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "derived_fields": [{ "name": "status_class", "kind": "status_class" }]
            }),
        );
        assert_eq!(v.get("status_class").and_then(Value::as_str), Some("2xx"));
    }

    #[test]
    fn derived_outcome_error_on_5xx() {
        let mut s = http_summary();
        s.response_status_code = 503;
        let v = serialize_via(
            &s,
            json!({
                "summary_type": "http",
                "derived_fields": [{ "name": "outcome", "kind": "outcome" }]
            }),
        );
        assert_eq!(v.get("outcome").and_then(Value::as_str), Some("error"));
    }

    #[test]
    fn derived_backend_host_extracts_host() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "derived_fields": [{ "name": "backend_host", "kind": "backend_host" }]
            }),
        );
        assert_eq!(
            v.get("backend_host").and_then(Value::as_str),
            Some("backend.example.com")
        );
    }

    #[test]
    fn derived_backend_host_ipv6_bracketed() {
        let mut s = http_summary();
        s.backend_target = Some("https://[2001:db8::1]:8443/path".into());
        let v = serialize_via(
            &s,
            json!({
                "summary_type": "http",
                "derived_fields": [{ "name": "backend_host", "kind": "backend_host" }]
            }),
        );
        assert_eq!(
            v.get("backend_host").and_then(Value::as_str),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn derived_summary_kind_http() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "derived_fields": [{ "name": "kind", "kind": "summary_kind" }]
            }),
        );
        assert_eq!(v.get("kind").and_then(Value::as_str), Some("http"));
    }

    #[test]
    fn derived_summary_kind_stream() {
        let v = serialize_stream(
            &stream_summary(),
            json!({
                "summary_type": "stream",
                "derived_fields": [{ "name": "kind", "kind": "summary_kind" }]
            }),
        );
        assert_eq!(v.get("kind").and_then(Value::as_str), Some("stream"));
    }

    #[test]
    fn metadata_nested_redacts_sensitive() {
        let v = serialize_via(&http_summary(), json!({ "summary_type": "http" }));
        let md = v.get("metadata").and_then(Value::as_object).unwrap();
        assert_eq!(
            md.get("authorization").and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(md.get("trace_id").and_then(Value::as_str), Some("abc-123"));
    }

    #[test]
    fn metadata_flatten_promotes_keys() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "metadata": { "mode": "flatten", "prefix": "meta_" }
            }),
        );
        assert_eq!(
            v.get("meta_trace_id").and_then(Value::as_str),
            Some("abc-123")
        );
        assert_eq!(
            v.get("meta_authorization").and_then(Value::as_str),
            Some("[REDACTED]")
        );
        // The nested object should NOT also be present.
        assert!(v.get("metadata").is_none());
    }

    #[test]
    fn metadata_omit_drops_completely() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "metadata": { "mode": "omit" }
            }),
        );
        assert!(v.get("metadata").is_none());
        assert!(v.get("trace_id").is_none());
        assert!(v.get("authorization").is_none());
    }

    #[test]
    fn metadata_flatten_skip_collision() {
        let mut s = http_summary();
        s.metadata
            .insert("env".to_string(), "from-metadata".to_string());
        let v = serialize_via(
            &s,
            json!({
                "summary_type": "http",
                "static_fields": { "env": "production" },
                "metadata": { "mode": "flatten", "on_collision": "skip" }
            }),
        );
        assert_eq!(v.get("env").and_then(Value::as_str), Some("production"));
    }

    #[test]
    fn order_with_wildcard_positions_first() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "order": ["timestamp_received", "response_status_code", "*"]
            }),
        );
        // Just smoke-check both fields present and the rest is there too.
        assert!(v.get("timestamp_received").is_some());
        assert!(v.get("response_status_code").is_some());
        assert!(v.get("namespace").is_some());
    }

    #[test]
    fn timestamp_epoch_ms_converts() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "timestamp_format": "epoch_ms"
            }),
        );
        let ts = v.get("timestamp_received").and_then(Value::as_i64).unwrap();
        // 2026-05-11T12:00:00Z = 1778500800 seconds since epoch = 1778500800000 ms.
        assert_eq!(ts, 1778500800000);
    }

    #[test]
    fn timestamp_epoch_s_converts() {
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "timestamp_format": "epoch_s"
            }),
        );
        let ts = v.get("timestamp_received").and_then(Value::as_i64).unwrap();
        assert_eq!(ts, 1778500800);
    }

    #[test]
    fn timestamp_parse_failure_falls_back_to_string() {
        let mut s = http_summary();
        s.timestamp_received = "not-a-date".into();
        let v = serialize_via(
            &s,
            json!({ "summary_type": "http", "timestamp_format": "epoch_ms" }),
        );
        assert_eq!(
            v.get("timestamp_received").and_then(Value::as_str),
            Some("not-a-date")
        );
    }

    #[test]
    fn http_only_field_silently_skipped_on_stream() {
        // schema_type=Both, applied to a stream summary — request_path
        // does not exist on stream and should be silently skipped.
        let v = serialize_stream(&stream_summary(), json!({ "summary_type": "both" }));
        assert!(v.get("request_path").is_none());
        // Stream-specific fields should still emit.
        assert!(v.get("bytes_sent").is_some());
    }

    #[test]
    fn stream_only_field_silently_skipped_on_http() {
        let v = serialize_via(&http_summary(), json!({ "summary_type": "both" }));
        assert!(v.get("bytes_sent").is_none());
        assert!(v.get("request_path").is_some());
    }

    #[test]
    fn redaction_cannot_be_bypassed_via_rename() {
        // Even when metadata is renamed via the schema, sensitive keys
        // inside it must still be redacted.
        let v = serialize_via(
            &http_summary(),
            json!({
                "summary_type": "http",
                "rename": { "metadata": "tags" }
            }),
        );
        let tags = v.get("tags").and_then(Value::as_object).unwrap();
        assert_eq!(
            tags.get("authorization").and_then(Value::as_str),
            Some("[REDACTED]")
        );
    }

    #[test]
    fn skip_serializing_if_preserved_for_zero_bytes_sent() {
        // Default http_summary() has bytes_sent = 0 → should be skipped.
        let v = serialize_via(&http_summary(), json!({ "summary_type": "http" }));
        assert!(v.get("bytes_sent").is_none());
    }

    #[test]
    fn skip_serializing_if_preserved_for_false_mirror() {
        let v = serialize_via(&http_summary(), json!({ "summary_type": "http" }));
        assert!(v.get("mirror").is_none());
    }
}
