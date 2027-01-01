//! Explicit, fail-closed verification and namespace replacement contracts.

use std::collections::{BTreeMap, HashSet};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use serde_json::json;
use tracing::error;

use super::audit::{self, AuditActor};
use super::backup::{
    ApiSpecsBackupSection, BackupCounts, BackupPayload, ConditionalBackupMetadata, RestorePayload,
};
use super::crud::{self, AdminResource};
use super::preconditions::{self, IfMatch};
use super::{AdminState, BackupExportPayload, json_response};
use crate::config::db_backend::{
    ApiSpecDocumentTooLarge, AtomicBatchGraph, BatchConfigWriteMode, ConditionalNamespaceRestore,
    ConditionalNamespaceSnapshot, DatabaseBackend, NamespacePreconditionFailed,
    NamespaceSnapshotTooLarge, SnapshotDataIntegrityError, SnapshotDigest,
    is_namespace_snapshot_too_large,
};
use crate::config::db_loader::{is_row_decode_rejection, is_undecodable_sql_value};
use crate::config::types::{Consumer, PluginConfig, Proxy, Upstream, validate_resource_id};

pub(super) fn parse_backup_opt_in(query: Option<&str>) -> Result<bool, &'static str> {
    let mut found = None;
    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if key == "conditional" {
            if found.is_some() || !matches!(value.as_ref(), "true" | "false") {
                return Err("conditional must occur once with value true or false");
            }
            found = Some(value == "true");
        }
    }
    Ok(found.unwrap_or(false))
}

/// MAC domain for namespace snapshot tags. `v2` digests stored spec content
/// instead of embedding it; `v1` tags issued before that change no longer
/// match and fail closed with `412`.
const NAMESPACE_SNAPSHOT_TAG_KIND: &str = "namespace_snapshot.v2";

/// Keyed state token for one namespace snapshot. It identifies the stored
/// namespace state, not any response body: the conditional backup carries it
/// as its `ETag` although two exports of unchanged state differ in bytes
/// (`exported_at`), so it is only a `POST /restore` `If-Match` precondition,
/// never a cache validator.
fn namespace_tag(
    state: &AdminState,
    namespace: &str,
    digest: &SnapshotDigest,
) -> Result<String, anyhow::Error> {
    let key = state
        .jwt_manager
        .resource_etag_key()
        .ok_or_else(|| anyhow::anyhow!("Namespace ETag key unavailable"))?;
    Ok(preconditions::snapshot_etag(
        &key,
        NAMESPACE_SNAPSHOT_TAG_KIND,
        namespace,
        digest,
    ))
}

fn row_tags<R: AdminResource>(
    state: &AdminState,
    rows: &[R],
) -> Result<BTreeMap<String, String>, anyhow::Error> {
    rows.iter()
        .map(|row| {
            let tag = crud::current_etag(state, row)
                .ok_or_else(|| anyhow::anyhow!("Resource ETag unavailable"))?;
            Ok((row.id().to_string(), preconditions::quoted(&tag)))
        })
        .collect()
}

fn unavailable() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"error": "Authoritative conditional snapshot unavailable"}),
    )
}

/// `507`: the namespace is too large to fence; nothing was materialized or applied.
pub(super) fn snapshot_too_large() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::INSUFFICIENT_STORAGE,
        &json!({"error": NamespaceSnapshotTooLarge.to_string()}),
    )
}

fn store_error(error: &anyhow::Error) -> Response<Full<Bytes>> {
    if is_namespace_snapshot_too_large(error) {
        return snapshot_too_large();
    }
    if error
        .chain()
        .any(|cause| cause.is::<ApiSpecDocumentTooLarge>())
    {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({"error": ApiSpecDocumentTooLarge.to_string()}),
        );
    }
    if let Some(unsupported) = crate::config::db_backend::atomic_batch_unsupported(error) {
        return super::atomic_batch_unsupported_response(unsupported);
    }
    if error
        .chain()
        .any(|cause| cause.is::<NamespacePreconditionFailed>())
    {
        return json_response(
            StatusCode::PRECONDITION_FAILED,
            &json!({"error": "Namespace changed; conditional restore was not applied"}),
        );
    }
    // No raw driver errors: they may contain stored credential material.
    super::warn_persistence_failure_redacted("conditional_namespace_operation");
    unavailable()
}

/// The stored resource that cannot be decoded, when that is why the store
/// failed. Any other failure, such as an outage, names none.
pub(super) fn undecodable_resource(error: &anyhow::Error) -> Option<&SnapshotDataIntegrityError> {
    error.chain().find_map(|cause| cause.downcast_ref())
}

/// [`store_error`] for a restore. A stored resource that cannot be decoded gets
/// the same `500` as without `If-Match`: a retry does not repair it, so it must
/// not look like an outage.
///
/// The store decodes the namespace before the first delete, both for the
/// precondition and again inside the replacement transaction, which rolls back
/// on this error. So the body's "NOT deleted" holds for both.
fn restore_error(namespace: &str, error: &anyhow::Error) -> Response<Full<Bytes>> {
    let Some(integrity_error) = undecodable_resource(error) else {
        return store_error(error);
    };
    error!(
        namespace = %namespace,
        "Conditional restore: aborting — a stored resource cannot be decoded; existing config NOT deleted"
    );
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &super::restore_data_integrity_body(integrity_error),
    )
}

/// [`store_error`] for a conditional backup, which names a stored resource that
/// cannot be decoded as [`restore_error`] does. Every conditional restore needs
/// the tag from this backup, so this is where a client meets the resource first.
fn backup_error(namespace: &str, error: &anyhow::Error) -> Response<Full<Bytes>> {
    let Some(integrity_error) = undecodable_resource(error) else {
        return store_error(error);
    };
    error!(
        namespace = %namespace,
        "Conditional backup: a stored resource cannot be decoded; no namespace ETag issued"
    );
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &backup_data_integrity_body(integrity_error),
    )
}

/// The `500` body of a conditional backup that a stored resource stops.
pub(super) fn backup_data_integrity_body(
    integrity_error: &SnapshotDataIntegrityError,
) -> serde_json::Value {
    json!({
        "error": "Conditional backup aborted: the stored configuration contains a data-integrity error, so no namespace ETag was issued. Repair the identified stored resource before retrying.",
        "backup_error_details": [super::data_integrity_error_detail(integrity_error)],
        "failure_class": "data_integrity",
    })
}

/// [`store_error`] for a consumer verification, which says when the consumer is
/// there but cannot be decoded. SQL marks such a row as a decode rejection, or
/// the driver already fails to decode it, and MongoDB names the document.
fn verification_error(
    namespace: &str,
    consumer_id: &str,
    error: &anyhow::Error,
) -> Response<Full<Bytes>> {
    if undecodable_resource(error).is_none()
        && !is_row_decode_rejection(error)
        && !is_undecodable_sql_value(error)
    {
        return store_error(error);
    }
    error!(
        namespace = %namespace,
        "Consumer verification: the stored consumer cannot be decoded"
    );
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({
            "error": "Consumer verification aborted: the stored consumer contains a data-integrity error. Repair it before retrying.",
            "verification_error_details": [
                {"resource_type": "consumer", "resource_id": consumer_id}
            ],
            "failure_class": "data_integrity",
        }),
    )
}

pub(super) async fn consumer_verification(
    state: &AdminState,
    actor: &AuditActor,
    id: &str,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(message) = validate_resource_id(id) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": message}),
        ));
    }
    let Some(db) = &state.db else {
        return Ok(unavailable());
    };
    let consumer = match db.get_consumer(namespace, id).await {
        Ok(Some(consumer)) => consumer,
        Ok(None) => {
            return Ok(json_response(
                StatusCode::NOT_FOUND,
                &json!({"error": "Consumer not found"}),
            ));
        }
        Err(error) => return Ok(verification_error(namespace, id, &error)),
    };
    let Some(tag) = crud::current_etag(state, &consumer) else {
        return Ok(unavailable());
    };
    let body = match serde_json::to_value(&consumer) {
        Ok(body) => body,
        Err(_) => return Ok(unavailable()),
    };
    let event = audit::AuditEvent::new(
        actor,
        "consumer_verification",
        "consumer",
        id,
        namespace,
        json!({"credential_complete": true}),
    )
    .with_request_context(request_ctx)
    .with_outcome(audit::outcome::SUCCESS);
    if audit::admit_security_sensitive_event(
        state.db.as_ref(),
        &event,
        state.admin_audit_fallback_dir.as_deref(),
    )
    .await
    .is_err()
    {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "Consumer verification aborted: security audit record could not be admitted"
            }),
        ));
    }
    let response = json_response(StatusCode::OK, &body);
    Ok(with_tag(response, &preconditions::quoted(&tag)))
}

fn with_tag(mut response: Response<Full<Bytes>>, tag: &str) -> Response<Full<Bytes>> {
    let Ok(value) = crate::util::http_headers::header_value_from_text(tag) else {
        return unavailable();
    };
    response.headers_mut().insert(hyper::header::ETAG, value);
    response.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    response
}

fn serialize_snapshot(
    state: &AdminState,
    namespace: &str,
    snapshot: &ConditionalNamespaceSnapshot,
) -> Result<(Vec<u8>, String), anyhow::Error> {
    let config = &snapshot.config;
    // The registry section comes from the snapshot's own registry row, which
    // is a member of the namespace ETag's representation: the body and the
    // `ETag` always describe one generation (issue #7532).
    let namespace_registry = snapshot
        .namespace_record
        .as_ref()
        .map(super::backup::NamespaceRegistryBackupSection::from_record);
    let tag = namespace_tag(state, namespace, &snapshot.digest()?)?;
    let metadata = ConditionalBackupMetadata {
        namespace_etag: preconditions::quoted(&tag),
        row_etags: BTreeMap::from([
            ("proxies", row_tags::<Proxy>(state, &config.proxies)?),
            ("consumers", row_tags::<Consumer>(state, &config.consumers)?),
            ("upstreams", row_tags::<Upstream>(state, &config.upstreams)?),
            (
                "plugin_configs",
                row_tags::<PluginConfig>(state, &config.plugin_configs)?,
            ),
        ]),
    };
    let specs = ApiSpecsBackupSection::from_specs(&snapshot.api_specs);
    let backup = BackupPayload {
        version: &config.version,
        ferrum_version: crate::FERRUM_VERSION,
        exported_at: crate::time_compat::UtcTimestamp::now().to_rfc3339(),
        source: "database",
        counts: BackupCounts {
            proxies: config.proxies.len(),
            consumers: config.consumers.len(),
            upstreams: config.upstreams.len(),
            plugin_configs: config.plugin_configs.len(),
            api_specs: snapshot.api_specs.len(),
            gateway_trust_bundles: config.gateway_trust_bundles.len(),
        },
        proxies: &config.proxies,
        consumers: &config.consumers,
        upstreams: &config.upstreams,
        plugin_configs: &config.plugin_configs,
        api_specs: Some(&specs),
        gateway_trust_bundles: Some(&config.gateway_trust_bundles),
        // Part of the namespace ETag: a conditional restore of this body is
        // refused (`412`) once the registry row changed, and otherwise writes
        // the row inside its replacement transaction.
        namespace_registry: namespace_registry.as_ref(),
        conditional: Some(&metadata),
    };
    Ok((serde_json::to_vec(&backup)?, metadata.namespace_etag))
}

pub(super) async fn backup(
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
    resource_filter: Option<&HashSet<&str>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let result = async {
        if resource_filter.is_some() {
            return Err(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "Conditional backup requires a full unfiltered namespace export"}),
            ));
        }
        let db = state.db.as_ref().ok_or_else(unavailable)?;
        let snapshot = db
            .load_conditional_namespace_snapshot(namespace)
            .await
            .map_err(|error| backup_error(namespace, &error))?;
        let (body_bytes, tag) =
            serialize_snapshot(state, namespace, &snapshot).map_err(|error| {
                if is_namespace_snapshot_too_large(&error) {
                    snapshot_too_large()
                } else {
                    unavailable()
                }
            })?;
        let config = snapshot.config;
        let response = super::finalize_backup_export(
            state,
            actor,
            namespace,
            request_ctx,
            BackupExportPayload {
                resource_filter: None,
                source: "database",
                body_bytes,
                proxy_count: config.proxies.len(),
                consumer_count: config.consumers.len(),
                plugin_config_count: config.plugin_configs.len(),
                upstream_count: config.upstreams.len(),
                api_specs_count: snapshot.api_specs.len(),
                gateway_trust_bundles_count: config.gateway_trust_bundles.len(),
            },
        )
        .await;
        Ok((response, tag))
    }
    .await;
    match result {
        // The `ETag` here is the namespace state token, not a body validator.
        Ok((response, tag)) => Ok(if response.status().is_success() {
            with_tag(response, &tag)
        } else {
            response
        }),
        Err(response) => {
            let (category, outcome) = match response.status() {
                StatusCode::BAD_REQUEST => (
                    audit::failure_category::VALIDATION_FAILED,
                    audit::outcome::VALIDATION_FAILED,
                ),
                // Recorded like a backup that cannot be serialized: the export
                // failed although the store answered.
                StatusCode::INTERNAL_SERVER_ERROR => (
                    audit::failure_category::UNAVAILABLE,
                    audit::AuditOutcome::Failure,
                ),
                _ => (
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                ),
            };
            super::audit_backup_failure(
                state,
                actor,
                namespace,
                request_ctx,
                resource_filter,
                category,
                outcome,
            )
            .await;
            Ok(response)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn restore(
    state: &AdminState,
    actor: &AuditActor,
    db: &dyn DatabaseBackend,
    namespace: &str,
    payload: &RestorePayload,
    validated_api_specs: &[crate::config::types::ApiSpec],
    namespace_registry: Option<Option<String>>,
    if_match: &IfMatch,
    mode: &BatchConfigWriteMode,
    admission: &mut crud::NamespaceConfigAdmissionGuard,
) -> Response<Full<Bytes>> {
    let snapshot = match db
        .load_conditional_namespace_snapshot_for_write(namespace)
        .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => return restore_error(namespace, &error),
    };
    let expected = match snapshot.digest() {
        Ok(digest) => digest,
        Err(error) => return store_error(&error),
    };
    // Release the snapshot before the replacement transaction reads its own.
    drop(snapshot);
    let tag = match namespace_tag(state, namespace, &expected) {
        Ok(tag) => tag,
        Err(_) => return unavailable(),
    };
    if !if_match.matches(Some(&tag)) {
        return store_error(&anyhow::Error::new(NamespacePreconditionFailed));
    }
    if admission.hand_off_to_restore_transaction().await.is_err() {
        return unavailable();
    }
    let restore = ConditionalNamespaceRestore {
        graph: AtomicBatchGraph {
            namespace,
            consumers: &payload.consumers,
            upstreams: &payload.upstreams,
            proxies: &payload.proxies,
            plugin_configs: &payload.plugin_configs,
            admission_lease: Some(admission.lease_ref()),
        },
        expected,
        api_specs: validated_api_specs,
        gateway_trust_bundles: payload.gateway_trust_bundles.as_deref(),
        namespace_registry,
    };
    if let Err(error) = db.restore_namespace_conditionally(&restore, mode).await {
        return restore_error(namespace, &error);
    }
    let response = json!({"restored": {
        "proxies": payload.proxies.len(),
        "consumers": payload.consumers.len(),
        "plugin_configs": payload.plugin_configs.len(),
        "upstreams": payload.upstreams.len(),
        "api_specs": validated_api_specs.len(),
        "gateway_trust_bundles": payload.gateway_trust_bundles.as_ref().map_or(0, Vec::len),
    }});
    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            response["restored"].clone(),
        ),
    );
    if let Some(db) = &state.db
        && let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await
    {
        super::log_audit_enqueue_failure(&error);
    }
    json_response(StatusCode::OK, &response)
}
