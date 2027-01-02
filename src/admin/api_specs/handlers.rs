//! HTTP handlers for the `/api-specs` admin endpoints (Wave 3).
//!
//! Six endpoints:
//!   POST   /api-specs                     — submit new spec
//!   PUT    /api-specs/{id}                — replace existing spec
//!   GET    /api-specs                     — list (paginated)
//!   GET    /api-specs/{id}                — fetch one spec (with content negotiation)
//!   GET    /api-specs/by-proxy/{proxy_id} — lookup by proxy
//!   DELETE /api-specs/{id}                — delete

use crate::time_compat::UtcTimestamp;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::admin::api_specs::bounded_yaml::{parse_yaml_to_json_chunks, parse_yaml_to_json_reader};
use crate::admin::api_specs::extractor::{
    MAX_SOURCE_DOCUMENT_NODES, check_json_duplicate_member_limit_parity_for_test,
    parse_json_reader_bounded, parse_json_slice_bounded,
};
use crate::admin::api_specs::{
    ExtractError, ExtractedBundle, SpecFormat, extract_with_external_refs,
};
use crate::admin::audit::{self, AuditActor};
use crate::admin::crud::{AfterValidateError, validate_stream_port_candidate};
use crate::admin::spec_codec;
use crate::admin::{AdminRequestLimits, AdminState, log_audit_enqueue_failure};
use crate::config::db_backend::{
    ApiSpecListFilter, ApiSpecSortBy, DatabaseBackend, PROXY_ROUTE_CONFLICT_ERROR, SortOrder,
    is_mtls_dns_admission_unavailable, is_mtls_dns_identity_conflict,
    tcp_connection_throttle_attachment_conflict, validate_api_spec_proxy_plugin_association,
    validate_api_spec_restore_inputs,
};
use crate::config::types::{ApiSpec, PluginAssociation, PluginScope, Upstream};
use crate::util::body_limit::{BodyCollectError, collect_body_with_limits};

// ---------------------------------------------------------------------------
// Internal error type
// ---------------------------------------------------------------------------

/// Handler-local error type that maps cleanly to HTTP statuses.
///
/// All arms are converted to `Response<Full<Bytes>>` before leaving this
/// module; callers never see `ApiSpecError` directly.
#[derive(Debug)]
enum ApiSpecError {
    /// Body too large (413)
    PayloadTooLarge(usize),
    /// Body collection error (non-size)
    BodyCollect,
    /// Body did not finish arriving within the configured deadline (408).
    BodyTimeout(u64),
    /// Extraction/parse error (400)
    Extract(ExtractError),
    /// Generic 400 (invalid query params, etc.)
    BadRequest(String),
    /// Validation failures (422)
    ValidationFailures {
        spec_version: String,
        failures: Vec<ValidationFailure>,
    },
    /// Resource not found (404)
    NotFound,
    /// Unique constraint / conflict (409)
    Conflict(String),
    /// MongoDB doc size limit (413)
    MongoDocTooLarge,
    /// FK or business-logic violation (422)
    Unprocessable(String),
    /// Authoritative plugin-composition validation failure (422)
    PluginComposition(Vec<String>),
    /// No DB configured (503)
    NoDatabase,
    /// Backing database is transiently unreachable / pool unavailable (503)
    DatabaseUnavailable,
    /// Namespace admission is currently fenced (503)
    AdmissionUnavailable(String),
    /// Generic DB or internal error (500)
    Internal(String),
}

#[derive(Debug, serde::Serialize)]
struct ValidationFailure {
    resource_type: &'static str,
    id: String,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiSpecLateWriteRecovery {
    Retained,
    NotRetained,
}

// ---------------------------------------------------------------------------
// Helper: map anyhow::Error from DB calls to ApiSpecError
// ---------------------------------------------------------------------------

fn classify_db_error(e: anyhow::Error) -> ApiSpecError {
    if is_mtls_dns_admission_unavailable(&e) {
        return ApiSpecError::AdmissionUnavailable(
            "namespace config admission unavailable".to_string(),
        );
    }
    if is_mtls_dns_identity_conflict(&e) {
        return ApiSpecError::Conflict("mTLS DNS identity conflict".to_string());
    }
    if let Some(conflict) = tcp_connection_throttle_attachment_conflict(&e) {
        return ApiSpecError::PluginComposition(conflict.errors().to_vec());
    }
    if crate::config::db_loader::is_transient_database_error(&e) {
        return ApiSpecError::DatabaseUnavailable;
    }
    if e.chain().any(|cause| {
        cause
            .downcast_ref::<sqlx::Error>()
            .is_some_and(|err| matches!(err, sqlx::Error::RowNotFound))
    }) {
        return ApiSpecError::NotFound;
    }

    for cause in e.chain() {
        let classified = classify_db_error_str(&cause.to_string());
        if !matches!(classified, ApiSpecError::Internal(_)) {
            return classified;
        }
    }
    ApiSpecError::Internal("database operation failed".to_string())
}

fn classify_db_error_str(msg: &str) -> ApiSpecError {
    let lower = msg.to_lowercase();
    if msg.contains(PROXY_ROUTE_CONFLICT_ERROR)
        || lower.contains("unique constraint")
        || lower.contains("duplicate key")
        || lower.contains("duplicate entry")
    {
        ApiSpecError::Conflict("resource conflict".to_string())
    } else if msg.contains("MongoDB document limit") {
        ApiSpecError::MongoDocTooLarge
    } else if lower.contains("foreign key constraint")
        || lower.contains("foreign key")
        || lower.contains("references a")
    {
        ApiSpecError::Unprocessable("referential integrity violation".to_string())
    } else if is_row_missing_error_message(&lower) {
        ApiSpecError::NotFound
    } else {
        ApiSpecError::Internal("database operation failed".to_string())
    }
}

fn restore_snapshot_validation_failure(
    spec: &ApiSpec,
    resource_id: String,
    error: String,
) -> ApiSpecError {
    ApiSpecError::ValidationFailures {
        spec_version: spec.spec_version.clone(),
        failures: vec![ValidationFailure {
            resource_type: "restore_snapshot",
            id: resource_id,
            errors: vec![error],
        }],
    }
}

async fn run_api_spec_persistence_while_held<T, F, C>(
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    guard: crate::admin::crud::NamespaceConfigAdmissionGuard,
    future: F,
    compensation: C,
    compensate_after_intervening_write: bool,
) -> Result<T, ApiSpecError>
where
    F: Future<Output = Result<T, anyhow::Error>>,
    C: Future<Output = Result<ApiSpecLateWriteRecovery, anyhow::Error>>,
{
    match guard.run_to_completion_while_held(future).await {
        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Held(result)) => {
            result.map_err(classify_db_error)
        }
        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ }) => {
            crate::admin::warn_persistence_failure_redacted("api_spec_namespace_admission_lost");
            match result {
                Ok(result) => {
                    let lost_generation = guard.generation();
                    drop(guard);
                    let recovery_guard =
                        crate::admin::crud::lock_namespace_config_admission(db, namespace)
                            .await
                            .map_err(|_recovery_error| {
                                crate::admin::error_persistence_failure_redacted(
                                    "api_spec_namespace_admission_reacquire_after_late_write",
                                );
                                ApiSpecError::AdmissionUnavailable(
                                    "namespace config admission unavailable".to_string(),
                                )
                            })?;
                    if recovery_guard.immediately_succeeds_generation(lost_generation) {
                        return Ok(result);
                    }
                    if !compensate_after_intervening_write {
                        return Err(ApiSpecError::AdmissionUnavailable(
                            "namespace config admission unavailable".to_string(),
                        ));
                    }
                    match recovery_guard
                        .run_to_completion_while_held(compensation)
                        .await
                    {
                        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Held(Ok(
                            ApiSpecLateWriteRecovery::Retained,
                        ))) => return Ok(result),
                        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Held(Ok(
                            ApiSpecLateWriteRecovery::NotRetained,
                        ))) => {}
                        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Lost {
                            result: Ok(_),
                            error: _,
                        }) => {
                            crate::admin::error_persistence_failure_redacted(
                                "api_spec_late_write_compensation_admission_lost",
                            );
                        }
                        Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Held(Err(
                            _,
                        )))
                        | Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Lost {
                            result: Err(_),
                            ..
                        })
                        | Err(_) => {
                            crate::admin::error_persistence_failure_redacted(
                                "api_spec_late_write_compensation",
                            );
                        }
                    }
                    Err(ApiSpecError::AdmissionUnavailable(
                        "namespace config admission unavailable".to_string(),
                    ))
                }
                Err(error) => Err(classify_db_error(error)),
            }
        }
        Err(_error) => {
            crate::admin::warn_persistence_failure_redacted(
                "api_spec_namespace_admission_before_persist",
            );
            Err(ApiSpecError::AdmissionUnavailable(
                "namespace config admission unavailable".to_string(),
            ))
        }
    }
}

async fn stored_api_spec_bundle_matches(
    db: &dyn DatabaseBackend,
    bundle: &ExtractedBundle,
    spec: &ApiSpec,
) -> Result<bool, anyhow::Error> {
    let Some(current_spec) = db.get_api_spec_for_write(&spec.namespace, &spec.id).await? else {
        return Ok(false);
    };
    if current_spec.updated_at != spec.updated_at || current_spec.content_hash != spec.content_hash
    {
        return Ok(false);
    }
    let Some(current_proxy) = db
        .get_proxy_for_write(&spec.namespace, &bundle.proxy.id)
        .await?
    else {
        return Ok(false);
    };
    if current_proxy.updated_at != bundle.proxy.updated_at {
        return Ok(false);
    }
    if let Some(upstream) = bundle.upstream.as_ref() {
        let Some(current) = db.get_upstream(&spec.namespace, &upstream.id).await? else {
            return Ok(false);
        };
        if current.updated_at != upstream.updated_at {
            return Ok(false);
        }
    }
    for plugin in &bundle.plugins {
        let Some(current) = db.get_plugin_config(&spec.namespace, &plugin.id).await? else {
            return Ok(false);
        };
        if current.updated_at != plugin.updated_at {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn compensate_late_api_spec_create(
    db: Arc<dyn DatabaseBackend>,
    bundle: &ExtractedBundle,
    spec: &ApiSpec,
    state: &AdminState,
) -> Result<ApiSpecLateWriteRecovery, anyhow::Error> {
    if crate::admin::crud::current_transaction_log_schema_graph_is_valid(
        db.as_ref(),
        state,
        &spec.namespace,
        &bundle.plugins,
    )
    .await?
    {
        return if stored_api_spec_bundle_matches(db.as_ref(), bundle, spec).await? {
            Ok(ApiSpecLateWriteRecovery::Retained)
        } else {
            Ok(ApiSpecLateWriteRecovery::NotRetained)
        };
    }
    match crate::admin::crud::validate_transaction_log_schema_api_spec_deletion_candidate(
        db.as_ref(),
        state,
        &spec.namespace,
        spec,
    )
    .await
    {
        Ok(()) => {}
        Err(crate::admin::crud::AfterValidateError::BadRequest(errors))
        | Err(crate::admin::crud::AfterValidateError::Conflict(errors)) => anyhow::bail!(
            "late API-spec create compensation would leave an invalid transaction-log schema graph: {}",
            errors.join("; ")
        ),
        Err(crate::admin::crud::AfterValidateError::Db(error)) => return Err(error),
        Err(crate::admin::crud::AfterValidateError::Response(_)) => {
            anyhow::bail!("late API-spec create compensation validation returned an HTTP response")
        }
    }
    if !late_api_spec_create_compensation_safe(db.as_ref(), bundle, spec).await? {
        anyhow::bail!(
            "late API-spec create compensation found intervening resources attached to its proxy"
        );
    }
    if !db.delete_api_spec(&spec.namespace, &spec.id).await? {
        anyhow::bail!("late API-spec create compensation found no matching API spec");
    }
    Ok(ApiSpecLateWriteRecovery::NotRetained)
}

async fn late_api_spec_create_compensation_safe(
    db: &dyn DatabaseBackend,
    bundle: &ExtractedBundle,
    spec: &ApiSpec,
) -> Result<bool, anyhow::Error> {
    if !stored_api_spec_bundle_matches(db, bundle, spec).await? {
        return Ok(false);
    }
    let Some(current_proxy) = db
        .get_proxy_for_write(&spec.namespace, &bundle.proxy.id)
        .await?
    else {
        return Ok(false);
    };
    let expected_associations = bundle
        .proxy
        .plugins
        .iter()
        .map(|association| association.plugin_config_id.as_str())
        .collect::<HashSet<_>>();
    if current_proxy.plugins.len() != expected_associations.len()
        || current_proxy.plugins.iter().any(|association| {
            !expected_associations.contains(association.plugin_config_id.as_str())
        })
    {
        return Ok(false);
    }

    let expected_plugin_ids = bundle
        .plugins
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect::<HashSet<_>>();
    // Authoritative id-only read: a lagging replica must not wave through
    // compensation over an intervening scoped plugin (forge-ops #569).
    let scoped = db
        .list_proxy_scoped_plugin_config_ids(&spec.namespace, &bundle.proxy.id)
        .await?;
    Ok(scoped
        .iter()
        .all(|plugin_id| expected_plugin_ids.contains(plugin_id.as_str())))
}

async fn compensate_late_api_spec_replace(
    db: Arc<dyn DatabaseBackend>,
    written_bundle: &ExtractedBundle,
    written_spec: &ApiSpec,
    previous_bundle: ExtractedBundle,
    previous_spec: ApiSpec,
    state: &AdminState,
) -> Result<ApiSpecLateWriteRecovery, anyhow::Error> {
    if crate::admin::crud::current_transaction_log_schema_graph_is_valid(
        db.as_ref(),
        state,
        &written_spec.namespace,
        &written_bundle.plugins,
    )
    .await?
    {
        return if stored_api_spec_bundle_matches(db.as_ref(), written_bundle, written_spec).await? {
            Ok(ApiSpecLateWriteRecovery::Retained)
        } else {
            Ok(ApiSpecLateWriteRecovery::NotRetained)
        };
    }
    match crate::admin::crud::validate_transaction_log_schema_api_spec_replacement_candidate(
        db.as_ref(),
        state,
        &written_spec.namespace,
        written_spec,
        &previous_bundle.plugins,
    )
    .await
    {
        Ok(()) => {}
        Err(crate::admin::crud::AfterValidateError::BadRequest(errors))
        | Err(crate::admin::crud::AfterValidateError::Conflict(errors)) => anyhow::bail!(
            "late API-spec replacement compensation could not produce a valid transaction-log schema graph: {}",
            errors.join("; ")
        ),
        Err(crate::admin::crud::AfterValidateError::Db(error)) => return Err(error),
        Err(crate::admin::crud::AfterValidateError::Response(_)) => anyhow::bail!(
            "late API-spec replacement compensation validation returned an HTTP response"
        ),
    }
    if !stored_api_spec_bundle_matches(db.as_ref(), written_bundle, written_spec).await? {
        anyhow::bail!("late API-spec replacement no longer matches the written bundle");
    }
    db.replace_api_spec_bundle(&previous_bundle, &previous_spec)
        .await?;
    Ok(ApiSpecLateWriteRecovery::NotRetained)
}

async fn compensate_late_api_spec_delete(
    db: Arc<dyn DatabaseBackend>,
    previous_bundle: ExtractedBundle,
    previous_spec: ApiSpec,
    additional_upstreams: Vec<Upstream>,
    additional_plugins: Vec<crate::config::types::PluginConfig>,
    state: &AdminState,
) -> Result<ApiSpecLateWriteRecovery, anyhow::Error> {
    if crate::admin::crud::current_transaction_log_schema_graph_is_valid(
        db.as_ref(),
        state,
        &previous_spec.namespace,
        &[],
    )
    .await?
    {
        let remains_deleted = db
            .get_api_spec_conditional_meta(&previous_spec.namespace, &previous_spec.id)
            .await?
            .is_none()
            && db
                .get_proxy_for_write(&previous_spec.namespace, &previous_spec.proxy_id)
                .await?
                .is_none();
        return Ok(if remains_deleted {
            ApiSpecLateWriteRecovery::Retained
        } else {
            ApiSpecLateWriteRecovery::NotRetained
        });
    }
    if db
        .get_api_spec_conditional_meta(&previous_spec.namespace, &previous_spec.id)
        .await?
        .is_some()
        || db
            .get_proxy_for_write(&previous_spec.namespace, &previous_spec.proxy_id)
            .await?
            .is_some()
    {
        return Ok(ApiSpecLateWriteRecovery::NotRetained);
    }
    let mut restored_plugins = previous_bundle.plugins.clone();
    restored_plugins.extend(additional_plugins.iter().cloned());
    match crate::admin::crud::validate_transaction_log_schema_candidates(
        db.as_ref(),
        state,
        &previous_spec.namespace,
        &restored_plugins,
        None,
    )
    .await
    {
        Ok(()) => {}
        Err(crate::admin::crud::AfterValidateError::BadRequest(errors))
        | Err(crate::admin::crud::AfterValidateError::Conflict(errors)) => anyhow::bail!(
            "late API-spec delete compensation could not restore a valid transaction-log schema graph: {}",
            errors.join("; ")
        ),
        Err(crate::admin::crud::AfterValidateError::Db(error)) => return Err(error),
        Err(crate::admin::crud::AfterValidateError::Response(_)) => {
            anyhow::bail!("late API-spec delete compensation validation returned an HTTP response")
        }
    }
    let validation_http_client =
        crate::admin::plugin_validation_http_client(state).map_err(anyhow::Error::msg)?;
    db.restore_api_spec_bundle(
        &previous_bundle,
        &previous_spec,
        &additional_upstreams,
        &additional_plugins,
        &validation_http_client,
    )
    .await?;
    Ok(ApiSpecLateWriteRecovery::NotRetained)
}

fn is_row_missing_error_message(lower: &str) -> bool {
    lower.contains("row not found")
        || lower.contains("record not found")
        || lower.contains("document not found")
        || lower.contains("no rows returned")
        || lower.contains("no row returned")
}

// ---------------------------------------------------------------------------
// Helper: convert ApiSpecError → HTTP Response
// ---------------------------------------------------------------------------

fn error_response(err: ApiSpecError) -> Response<Full<Bytes>> {
    match err {
        ApiSpecError::PayloadTooLarge(max_mib) => json_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({"error": format!("Request body too large (max {} MiB)", max_mib)}),
        ),
        ApiSpecError::BodyCollect => json_resp(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Failed to read request body"}),
        ),
        ApiSpecError::BodyTimeout(seconds) => crate::admin::body_timeout_response(seconds),
        ApiSpecError::BadRequest(msg) => json_resp(StatusCode::BAD_REQUEST, &json!({"error": msg})),
        ApiSpecError::Extract(e) => {
            let code = extract_error_code(&e);
            // Parse-time errors (syntactically invalid or structurally missing
            // required fields) → 400 Bad Request.
            // Semantic-violation errors (valid structure but forbidden by
            // Ferrum policy) → 422 Unprocessable Entity, matching how the
            // ValidationFailures path behaves.
            let status = extract_error_status(&e);
            json_resp(
                status,
                &json!({
                    "error": "Spec parse failed",
                    "code": code,
                    "details": e.to_string()
                }),
            )
        }
        ApiSpecError::ValidationFailures {
            spec_version,
            failures,
        } => json_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({
                "error": "Spec validation failed",
                "spec_version": spec_version,
                "failures": failures
            }),
        ),
        ApiSpecError::NotFound => json_resp(
            StatusCode::NOT_FOUND,
            &json!({"error": "API spec not found"}),
        ),
        ApiSpecError::Conflict(_detail) => {
            crate::admin::warn_persistence_failure_redacted("api_spec_conflict");
            json_resp(
                StatusCode::CONFLICT,
                &json!({
                    "error": "Resource conflict — the operation collides with an existing row (likely a duplicate id, name, or unique constraint)"
                }),
            )
        }
        ApiSpecError::MongoDocTooLarge => json_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({"error": "Spec document exceeds MongoDB document size limit"}),
        ),
        ApiSpecError::Unprocessable(_detail) => {
            crate::admin::warn_persistence_failure_redacted("api_spec_unprocessable");
            json_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                &json!({
                    "error": "The submitted spec references a resource that does not exist or violates referential integrity"
                }),
            )
        }
        ApiSpecError::PluginComposition(errors) => json_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({
                "error": "Spec validation failed",
                "failures": [{
                    "resource_type": "plugin_composition",
                    "errors": errors,
                }]
            }),
        ),
        ApiSpecError::NoDatabase => json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No database configured"}),
        ),
        ApiSpecError::DatabaseUnavailable => {
            crate::admin::warn_persistence_failure_redacted("api_spec_database_unavailable");
            json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "Database temporarily unavailable"}),
            )
        }
        ApiSpecError::AdmissionUnavailable(_detail) => {
            crate::admin::warn_persistence_failure_redacted("api_spec_admission_unavailable");
            crate::admin::mtls_dns_admission_unavailable_response()
        }
        ApiSpecError::Internal(_msg) => {
            crate::admin::error_persistence_failure_redacted("api_spec_internal");
            json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Internal server error"}),
            )
        }
    }
}

/// Short discriminant string for `ExtractError` variants.
fn extract_error_code(e: &ExtractError) -> &'static str {
    match e {
        ExtractError::InvalidJson(_) => "InvalidJson",
        ExtractError::InvalidYaml(_) => "InvalidYaml",
        ExtractError::UnknownVersion => "UnknownVersion",
        ExtractError::MissingProxyExtension => "MissingProxyExtension",
        ExtractError::MalformedExtension { .. } => "MalformedExtension",
        ExtractError::ConsumerExtensionNotAllowed => "ConsumerExtensionNotAllowed",
        ExtractError::PluginInvalidScope { .. } => "PluginInvalidScope",
        ExtractError::PluginProxyIdMismatch { .. } => "PluginProxyIdMismatch",
        ExtractError::PluginContainsCredentials { .. } => "PluginContainsCredentials",
        ExtractError::ProxyUpstreamIdMismatch { .. } => "ProxyUpstreamIdMismatch",
        ExtractError::InvalidTagName { .. } => "InvalidTagName",
        ExtractError::UnsupportedExternalRef { .. } => "UnsupportedExternalRef",
        ExtractError::SchemaReference(_) => "SchemaReference",
        ExtractError::SchemaTooDeep { .. } => "SchemaTooDeep",
        ExtractError::SchemaReferenceCycle { .. } => "SchemaReferenceCycle",
        ExtractError::SchemaTooLarge { .. } => "SchemaTooLarge",
        ExtractError::UnsupportedOperationField { .. } => "UnsupportedOperationField",
    }
}

/// HTTP status code for an `ExtractError`.
///
/// Parse-time / structural errors → 400 Bad Request (the document is malformed
/// or missing required fields at the syntax level).
///
/// Semantic-violation errors → 422 Unprocessable Entity (the document is
/// syntactically valid but violates Ferrum policy rules, just like
/// `ValidationFailures` which already returns 422).
fn extract_error_status(e: &ExtractError) -> StatusCode {
    match e {
        // Parse-time / structural: 400
        ExtractError::InvalidJson(_)
        | ExtractError::InvalidYaml(_)
        | ExtractError::UnknownVersion
        | ExtractError::MissingProxyExtension
        | ExtractError::MalformedExtension { .. } => StatusCode::BAD_REQUEST,
        // Semantic violations: 422
        ExtractError::ConsumerExtensionNotAllowed
        | ExtractError::PluginInvalidScope { .. }
        | ExtractError::PluginProxyIdMismatch { .. }
        | ExtractError::PluginContainsCredentials { .. }
        | ExtractError::ProxyUpstreamIdMismatch { .. }
        | ExtractError::InvalidTagName { .. }
        | ExtractError::UnsupportedExternalRef { .. }
        | ExtractError::SchemaReference(_)
        | ExtractError::SchemaTooDeep { .. }
        | ExtractError::SchemaReferenceCycle { .. }
        | ExtractError::SchemaTooLarge { .. }
        | ExtractError::UnsupportedOperationField { .. } => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

// ---------------------------------------------------------------------------
// Helper: parse Content-Type → SpecFormat
// ---------------------------------------------------------------------------

/// Parse the `Content-Type` header into a `SpecFormat` hint.
///
/// Accepts:
///   - `application/json`               → `Some(Json)`
///   - `application/yaml`               → `Some(Yaml)`
///   - `application/x-yaml`             → `Some(Yaml)`
///   - `text/yaml`                      → `Some(Yaml)`
///   - `text/x-yaml`                    → `Some(Yaml)`
///   - anything else / missing          → `None` (autodetect)
pub(super) fn parse_content_type(headers: &hyper::HeaderMap) -> Option<SpecFormat> {
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Strip parameters (e.g. `application/json; charset=utf-8`)
    let mime = ct.split(';').next().unwrap_or("").trim();
    // RFC 7231 §3.1.1.1: media type tokens are case-insensitive.
    let mime_lower = mime.to_ascii_lowercase();
    match mime_lower.as_str() {
        "application/json" => Some(SpecFormat::Json),
        "application/yaml" | "application/x-yaml" | "text/yaml" | "text/x-yaml" => {
            Some(SpecFormat::Yaml)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Helper: Accept header negotiation for GET responses
// ---------------------------------------------------------------------------

/// Split an HTTP header value on `delim` only outside double-quoted strings,
/// honoring RFC 9110 §5.6.4 `\` quoted-pair escapes so quoted commas or
/// semicolons cannot inject spurious media ranges or parameters.
fn split_outside_quotes(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == delim {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Unquote an RFC 9110 §5.6.4 quoted-string parameter value, decoding `\`
/// quoted-pairs (e.g. `"utf\-8"` -> `"utf-8"`). Unquoted tokens are returned
/// verbatim.
fn unquote_http_param_value(val: &str) -> std::borrow::Cow<'_, str> {
    let Some(inner) = val
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return std::borrow::Cow::Borrowed(val);
    };
    if !inner.contains('\\') {
        return std::borrow::Cow::Borrowed(inner);
    }
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Return `true` when `param` is a non-constraining `charset=utf-8` media-type
/// parameter (case-insensitive, unquoted or quoted with RFC 9110 quoted-pair
/// decoding), matching RFC 8259 §11 and common HTTP clients sending
/// `Accept: application/json; charset=utf-8`.
fn is_utf8_charset_param(param: &str) -> bool {
    let Some((name, value)) = param.split_once('=') else {
        return false;
    };
    if !name.trim().eq_ignore_ascii_case("charset") {
        return false;
    }
    unquote_http_param_value(value.trim()).eq_ignore_ascii_case("utf-8")
}

/// Quality weight for a media range, parsed from `;q=N.NNN`, returning a value
/// in `[0, 1000]` (`1000` = `q=1.0`, default) for our unparameterized UTF-8
/// JSON/YAML representations (RFC 9110 §12.5.1).
///
/// Module-level so both `negotiate_accept` and `negotiate_accept_or_406` share
/// the same parser. Media-type parameters appear before `;q=` and narrow which
/// representations a media-range matches; because this server offers UTF-8
/// `application/json` and `application/yaml` without custom media parameters,
/// `charset=utf-8` is accepted as non-constraining while any other media
/// parameter before `;q=` (such as `profile=v2` in
/// `application/*;profile=v2;q=0`) does not match our offered representations
/// and returns `None` so the entry is ignored rather than falsely shadowing a
/// less-specific wildcard. Parameters after `;q=` are accept-ext and do not
/// constrain media matching.
fn parse_accept_media_range_params(params: &str) -> Option<u32> {
    for param in split_outside_quotes(params, ';') {
        let p = param.trim();
        if p.is_empty() {
            continue;
        }
        // RFC 9110 §12.4.2: `weight = OWS ";" OWS "q=" qvalue`.
        // Reject NaN/Inf so malformed `q=NaN` never silently casts to `0`.
        if let Some(rest) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
            if let Ok(f) = rest.parse::<f64>()
                && f.is_finite()
            {
                return Some((f * 1000.0).round().clamp(0.0, 1000.0) as u32);
            }
            return Some(1000);
        }
        if is_utf8_charset_param(p) {
            continue;
        }
        // Any other media-type parameter before `;q=` does not match our
        // offered representations.
        return None;
    }
    Some(1000) // default q=1.0
}

/// Resolve the response format from an `Accept` header vs the stored format.
///
/// Returns `Some(format)` when at least one representation is acceptable (or
/// when no relevant `Accept` media ranges were supplied, defaulting to
/// `stored`), and `None` when the client explicitly rejected every
/// representation we can serve (`q=0`), signaling `406 Not Acceptable`.
pub(super) fn negotiate_accept_or_406(
    headers: &hyper::HeaderMap,
    stored: SpecFormat,
) -> Option<SpecFormat> {
    let mut best_json: Option<u32> = None;
    let mut best_yaml: Option<u32> = None;
    let mut best_app_wildcard: Option<u32> = None;
    let mut best_any_wildcard: Option<u32> = None;
    let mut saw_any_non_empty = false;

    for raw in headers.get_all("accept") {
        let Ok(accept) = raw.to_str() else {
            continue;
        };
        let accept = accept.trim();
        if accept.is_empty() {
            continue;
        }
        saw_any_non_empty = true;

        for entry in split_outside_quotes(accept, ',') {
            // Split type/subtype from parameters.
            let mut parts = entry.splitn(2, ';');
            let media_type_raw = parts.next().unwrap_or("").trim();
            let params = parts.next().unwrap_or("");
            let Some(q) = parse_accept_media_range_params(params) else {
                continue;
            };

            // RFC 9110 §8.3.1: media type tokens (type/subtype) are
            // case-insensitive. Normalize before matching so that headers like
            // `Accept: Application/JSON` are recognized.
            let media_type = media_type_raw.to_ascii_lowercase();

            match media_type.as_str() {
                "*/*" if best_any_wildcard.is_none_or(|prev| q > prev) => {
                    best_any_wildcard = Some(q);
                }
                "application/*" if best_app_wildcard.is_none_or(|prev| q > prev) => {
                    best_app_wildcard = Some(q);
                }
                "application/json" if best_json.is_none_or(|prev| q > prev) => {
                    best_json = Some(q);
                }
                "application/yaml" | "application/x-yaml" | "text/yaml" | "text/x-yaml"
                    if best_yaml.is_none_or(|prev| q > prev) =>
                {
                    best_yaml = Some(q);
                }
                // Unknown media types, and lower-quality repeats of a listed
                // one, are ignored.
                _ => {}
            }
        }
    }

    if !saw_any_non_empty {
        return Some(stored);
    }

    let saw_relevant = best_json.is_some()
        || best_yaml.is_some()
        || best_app_wildcard.is_some()
        || best_any_wildcard.is_some();
    if !saw_relevant {
        // No relevant Accept entries (e.g. `Accept: text/plain`). Default to
        // the stored format.
        return Some(stored);
    }

    // RFC 9110 §12.5.1 specificity: exact type/subtype wins over type/*,
    // which wins over */* (including explicit q=0 at a more specific range).
    let wildcard_q = best_app_wildcard.or(best_any_wildcard).unwrap_or(0);
    let json_q = best_json.unwrap_or(wildcard_q);
    let yaml_q = best_yaml.unwrap_or(wildcard_q);

    if json_q == 0 && yaml_q == 0 {
        // Every representation the server can serve has been explicitly
        // rejected. RFC 7231: respond with 406 Not Acceptable.
        return None;
    }

    if json_q > yaml_q {
        Some(SpecFormat::Json)
    } else if yaml_q > json_q {
        Some(SpecFormat::Yaml)
    } else {
        // Equal qualities — prefer stored.
        Some(stored)
    }
}

/// Resolve the response format from an `Accept` header vs the stored format,
/// falling back to `stored` even when every relevant bucket is `q=0`.
#[cfg(test)]
pub(super) fn negotiate_accept(headers: &hyper::HeaderMap, stored: SpecFormat) -> SpecFormat {
    negotiate_accept_or_406(headers, stored).unwrap_or(stored)
}

#[cfg(test)]
mod negotiate_accept_tests {
    use super::*;

    fn headers_with_accept(accept: &str) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        h.insert(
            "accept",
            crate::util::http_headers::header_value_from_text(accept).unwrap(),
        );
        h
    }

    #[test]
    fn negotiate_accept_exact_json() {
        let h = headers_with_accept("application/json");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Json,
            "application/json must select JSON even when stored is YAML"
        );
    }

    #[test]
    fn negotiate_accept_exact_yaml() {
        let h = headers_with_accept("application/yaml");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Json),
            SpecFormat::Yaml,
            "application/yaml must select YAML even when stored is JSON"
        );
    }

    #[test]
    fn negotiate_accept_does_not_match_jsonpath_plus_json() {
        // "application/jsonpath+json" contains "application/json" as a
        // substring; the old `contains()` check would have matched it.
        let h = headers_with_accept("application/jsonpath+json");
        // Unknown media type → fall back to stored format.
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Yaml,
            "application/jsonpath+json must NOT trigger JSON negotiation"
        );
    }

    #[test]
    fn negotiate_accept_wildcard() {
        let h = headers_with_accept("*/*");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Yaml,
            "*/* must return stored format"
        );
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Json),
            SpecFormat::Json,
            "*/* must return stored format"
        );
    }

    #[test]
    fn negotiate_accept_quality_ordering() {
        // YAML at q=0.9, JSON at q=1.0 — JSON wins.
        let h = headers_with_accept("application/yaml;q=0.9, application/json;q=1.0");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Json,
            "highest-quality type must win"
        );
        // JSON at q=0.5, YAML at q=0.9 — YAML wins.
        let h2 = headers_with_accept("application/json;q=0.5, application/yaml;q=0.9");
        assert_eq!(
            negotiate_accept(&h2, SpecFormat::Json),
            SpecFormat::Yaml,
            "highest-quality type must win"
        );
    }

    /// RFC 7231 §3.1.1.1 says media type tokens are case-insensitive.
    /// Standards-compliant clients may send mixed-case tokens; we must
    /// normalize before matching.
    #[test]
    fn negotiate_accept_is_case_insensitive() {
        // Mixed-case JSON
        let h = headers_with_accept("Application/JSON");
        assert_eq!(negotiate_accept(&h, SpecFormat::Yaml), SpecFormat::Json);
        // Upper-case YAML variant
        let h = headers_with_accept("APPLICATION/X-YAML");
        assert_eq!(negotiate_accept(&h, SpecFormat::Json), SpecFormat::Yaml);
        // Mixed-case wildcard
        let h = headers_with_accept("Application/*");
        assert_eq!(negotiate_accept(&h, SpecFormat::Yaml), SpecFormat::Yaml);
        // Mixed-case quality parameter still parses
        let h = headers_with_accept("application/yaml;Q=0.5, Application/JSON;q=1.0");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Json,
            "case-insensitive parsing must coexist with quality ordering"
        );
    }

    #[test]
    fn negotiate_accept_missing_or_empty_returns_stored_format() {
        let empty = hyper::HeaderMap::new();
        assert_eq!(
            negotiate_accept(&empty, SpecFormat::Json),
            SpecFormat::Json,
            "missing Accept must return stored format"
        );
        let h = headers_with_accept("");
        assert_eq!(
            negotiate_accept(&h, SpecFormat::Yaml),
            SpecFormat::Yaml,
            "empty Accept must return stored format"
        );
    }

    /// `Accept: application/json;q=0` explicitly refuses JSON. With no other
    /// acceptable format mentioned, RFC 7231 says respond 406 — encoded by
    /// `negotiate_accept_or_406` returning `None`.
    #[test]
    fn negotiate_accept_or_406_explicit_q0_returns_none() {
        let h = headers_with_accept("application/json;q=0");
        assert_eq!(
            negotiate_accept_or_406(&h, SpecFormat::Json),
            None,
            "explicit q=0 on stored format with no fallback must yield None (→ 406)"
        );
        // `Accept: */*;q=0` rejects every representation.
        let h = headers_with_accept("*/*;q=0");
        assert_eq!(
            negotiate_accept_or_406(&h, SpecFormat::Yaml),
            None,
            "wildcard q=0 must yield None (→ 406)"
        );
    }

    /// q=0 on one format must NOT poison the other format's wildcard fallback.
    #[test]
    fn negotiate_accept_or_406_q0_one_format_serves_the_other() {
        let h = headers_with_accept("application/json;q=0, application/yaml;q=1");
        assert_eq!(
            negotiate_accept_or_406(&h, SpecFormat::Json),
            Some(SpecFormat::Yaml),
            "explicit q=0 on JSON must not block YAML"
        );
    }

    /// Empty / missing Accept and unknown-only Accept fall back to stored —
    /// this is RFC-permitted default behavior, not a 406 case.
    #[test]
    fn negotiate_accept_or_406_default_to_stored_when_no_relevant_entries() {
        let empty = hyper::HeaderMap::new();
        assert_eq!(
            negotiate_accept_or_406(&empty, SpecFormat::Yaml),
            Some(SpecFormat::Yaml),
            "missing Accept must default to stored"
        );
        let h = headers_with_accept("text/plain");
        assert_eq!(
            negotiate_accept_or_406(&h, SpecFormat::Json),
            Some(SpecFormat::Json),
            "Accept with only unrelated types must default to stored"
        );
    }

    #[test]
    fn negotiate_accept_or_406_honors_application_wildcard_specificity_over_star_star() {
        let h = headers_with_accept("application/*;q=0, */*;q=1");
        assert_eq!(
            negotiate_accept_or_406(&h, SpecFormat::Json),
            None,
            "more specific application/*;q=0 must override */*;q=1 and yield 406"
        );
        let h_override = headers_with_accept("application/json;q=0.5, application/*;q=0, */*;q=1");
        assert_eq!(
            negotiate_accept_or_406(&h_override, SpecFormat::Yaml),
            Some(SpecFormat::Json),
            "exact application/json must override application/*;q=0"
        );
        let h_param_mismatch = headers_with_accept("application/*;profile=v2;q=0, */*;q=1");
        assert_eq!(
            negotiate_accept_or_406(&h_param_mismatch, SpecFormat::Json),
            Some(SpecFormat::Json),
            "parameterized application/*;profile=v2;q=0 must not match unparameterized responses or override */*;q=1"
        );
        let h_accept_ext = headers_with_accept("application/json;q=0;ext=1, application/yaml;q=1");
        assert_eq!(
            negotiate_accept_or_406(&h_accept_ext, SpecFormat::Json),
            Some(SpecFormat::Yaml),
            "accept-ext after ;q= must not suppress matching of application/json;q=0"
        );
        let h_charset_json = headers_with_accept("application/json; charset=utf-8");
        assert_eq!(
            negotiate_accept_or_406(&h_charset_json, SpecFormat::Yaml),
            Some(SpecFormat::Json),
            "application/json; charset=utf-8 must still select JSON for a YAML-stored spec"
        );
        let h_charset_with_q0 =
            headers_with_accept("application/json; charset=utf-8, application/yaml;q=0");
        assert_eq!(
            negotiate_accept_or_406(&h_charset_with_q0, SpecFormat::Yaml),
            Some(SpecFormat::Json),
            "application/json; charset=utf-8 must not yield 406 when application/yaml is q=0"
        );
        let h_charset_quoted_pair =
            headers_with_accept(r#"application/json; charset="utf\-8", application/yaml;q=0"#);
        assert_eq!(
            negotiate_accept_or_406(&h_charset_quoted_pair, SpecFormat::Yaml),
            Some(SpecFormat::Json),
            "quoted-pair charset=\"utf\\-8\" must decode to utf-8 and select JSON"
        );
        // Put commas on BOTH sides of `application/json` inside quotes so a
        // naive `.split(',')` would isolate a bare `application/json` token at
        // q=1.0 and wrongly override `application/json;q=0`.
        let h_quoted_comma = headers_with_accept(
            r#"text/plain;foo="bar,application/json,baz", application/json;q=0, application/yaml;q=0"#,
        );
        assert_eq!(
            negotiate_accept_or_406(&h_quoted_comma, SpecFormat::Json),
            None,
            "comma inside quoted media parameter must not inject a spurious application/json range"
        );
        let h_quoted_escape =
            headers_with_accept(r#"text/plain;foo="a\"b,application/json,c", */*;q=0"#);
        assert_eq!(
            negotiate_accept_or_406(&h_quoted_escape, SpecFormat::Json),
            None,
            "escaped quote inside quoted parameter must not break comma splitting"
        );
    }
}

/// Content-Type string for a `SpecFormat`.
fn content_type_for_format(fmt: SpecFormat) -> &'static str {
    match fmt {
        SpecFormat::Json => "application/json",
        SpecFormat::Yaml => "application/yaml",
    }
}

/// Fixed-block bounded `Write` adapter that enforces both an explicit byte
/// `limit` (`500`) and an optional live per-connection
/// [`ResponseBodyBudgetReservation`] (`503`).
///
/// Every chunk is allocated with exact capacity `<= BUDGETED_BODY_CHUNK_BYTES`
/// (64 KiB) **only after** the cumulative allocated capacity across all chunks
/// is atomically reserved, so `Vec` geometric growth can never overshoot the
/// connection budget.
///
/// When the connection budget is exhausted mid-stream, the writer frees all
/// buffered chunks immediately and continues counting emitted bytes up to
/// `limit` in O(1) memory so a later permanent `> limit` or codec/serializer
/// failure still fails closed with `500` rather than being masked as `503`.
struct LimitedWriter<'a> {
    chunks: Vec<Vec<u8>>,
    total_len: usize,
    total_cap: usize,
    limit: usize,
    reservation: Option<&'a mut crate::admin::ResponseBodyBudgetReservation>,
    budget_exceeded: bool,
}

impl<'a> LimitedWriter<'a> {
    fn new(
        limit: usize,
        reservation: Option<&'a mut crate::admin::ResponseBodyBudgetReservation>,
    ) -> Self {
        Self {
            chunks: Vec::new(),
            total_len: 0,
            total_cap: 0,
            limit,
            reservation,
            budget_exceeded: false,
        }
    }

    /// Counting-only sink that allocates zero heap memory and fails with
    /// `InvalidData` if emitted output exceeds `limit`.
    fn counting_only(limit: usize) -> Self {
        Self {
            chunks: Vec::new(),
            total_len: 0,
            total_cap: 0,
            limit,
            reservation: None,
            budget_exceeded: true,
        }
    }

    fn allocated_capacity(&self) -> usize {
        self.total_cap
    }

    fn reserved_kib(&self) -> Option<usize> {
        self.reservation.as_ref().map(|r| r.reserved_kib())
    }

    fn release_for_budget_exhaustion(&mut self) {
        self.budget_exceeded = true;
        self.chunks.clear();
        self.chunks.shrink_to_fit();
        self.total_cap = 0;
    }

    /// Choose an exact capacity (`<= 64 KiB`) for the next independent chunk,
    /// escalating 4 -> 8 -> 16 -> 32 -> 64 KiB while respecting `remaining_limit`
    /// and the reservation's available-budget hint.
    fn next_chunk_capacity(&self, min_needed: usize) -> usize {
        let max_chunk = crate::admin::BUDGETED_BODY_CHUNK_BYTES;
        let remaining_limit = self.limit.saturating_sub(self.total_len);
        let escalated = if self.total_cap < 4 * 1024 {
            4 * 1024
        } else if self.total_cap < 16 * 1024 {
            8 * 1024
        } else if self.total_cap < 48 * 1024 {
            16 * 1024
        } else if self.total_cap < 112 * 1024 {
            32 * 1024
        } else {
            max_chunk
        };
        let mut target = escalated
            .max(min_needed)
            .min(max_chunk)
            .min(remaining_limit);
        if let Some(res) = self.reservation.as_ref() {
            let headroom = res
                .max_available_bytes_hint()
                .saturating_sub(self.total_cap);
            if headroom < target {
                target = headroom.max(min_needed).min(max_chunk).min(remaining_limit);
            }
        }
        target.max(min_needed)
    }

    fn allocate_chunk(&mut self, min_needed: usize) -> bool {
        let max_chunk = crate::admin::BUDGETED_BODY_CHUNK_BYTES;
        let min_needed = min_needed.min(max_chunk);
        let mut block_cap = self.next_chunk_capacity(min_needed);
        if let Some(res) = self.reservation.as_mut() {
            let Some(planned_cap) = self.total_cap.checked_add(block_cap) else {
                self.release_for_budget_exhaustion();
                return false;
            };
            if !res.try_grow_to_bytes(planned_cap) {
                if block_cap > min_needed {
                    block_cap = min_needed;
                    let Some(min_planned) = self.total_cap.checked_add(block_cap) else {
                        self.release_for_budget_exhaustion();
                        return false;
                    };
                    if !res.try_grow_to_bytes(min_planned) {
                        self.release_for_budget_exhaustion();
                        return false;
                    }
                } else {
                    self.release_for_budget_exhaustion();
                    return false;
                }
            }
        }
        let chunk = Vec::with_capacity(block_cap);
        let actual_cap = chunk.capacity();
        if actual_cap > block_cap
            && let Some(res) = self.reservation.as_mut()
            && !self
                .total_cap
                .checked_add(actual_cap)
                .is_some_and(|planned| res.try_grow_to_bytes(planned))
        {
            drop(chunk);
            self.release_for_budget_exhaustion();
            return false;
        }
        self.total_cap = self.total_cap.saturating_add(actual_cap);
        self.chunks.push(chunk);
        true
    }

    /// Consume the writer and return `(chunks, total_len, total_cap)`.
    /// When `shrink_tail` is true and the final `<= 64 KiB` chunk has unused
    /// capacity, shrink only that tail chunk if its brief reallocation peak
    /// fits within the active reservation.
    fn into_parts(mut self, shrink_tail: bool) -> (Vec<Vec<u8>>, usize, usize) {
        if let Some(last) = self.chunks.last_mut() {
            if last.is_empty() {
                let cap = last.capacity();
                self.chunks.pop();
                self.total_cap = self.total_cap.saturating_sub(cap);
            } else if shrink_tail && last.capacity() > last.len() {
                let old_cap = last.capacity();
                let tail_len = last.len();
                let can_shrink_within_budget = match self.reservation.as_mut() {
                    Some(res) => self
                        .total_cap
                        .checked_add(tail_len)
                        .is_some_and(|peak| res.try_grow_to_bytes(peak)),
                    None => true,
                };
                if can_shrink_within_budget {
                    last.shrink_to_fit();
                    let new_cap = last.capacity();
                    self.total_cap = self
                        .total_cap
                        .saturating_sub(old_cap)
                        .saturating_add(new_cap);
                }
            }
        }
        (self.chunks, self.total_len, self.total_cap)
    }
}

impl std::io::Write for LimitedWriter<'_> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let incoming = data.len();
        let new_len = self.total_len.saturating_add(incoming);
        if new_len > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "converted spec exceeds maximum size limit",
            ));
        }
        if incoming == 0 {
            return Ok(0);
        }
        if self.budget_exceeded {
            self.total_len = new_len;
            return Ok(incoming);
        }
        while !data.is_empty() {
            if let Some(last) = self.chunks.last_mut() {
                let spare = last.capacity().saturating_sub(last.len());
                if spare > 0 {
                    let take = data.len().min(spare);
                    last.extend_from_slice(&data[..take]);
                    self.total_len = self.total_len.saturating_add(take);
                    data = &data[take..];
                    continue;
                }
            }
            if !self.allocate_chunk(data.len()) {
                // `allocate_chunk` set `budget_exceeded = true` and released
                // all buffered chunks; keep counting remaining bytes in O(1)
                // memory so a later `> limit` failure still wins with 500.
                self.total_len = new_len;
                return Ok(incoming);
            }
        }
        Ok(incoming)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Zero-copy `std::io::Read` adapter over [`LimitedWriter`]'s chunked output so
/// `serde_json::from_reader` parses directly without flattening chunks.
struct ChunkedVecReader<'a> {
    chunks: &'a [Vec<u8>],
    chunk_idx: usize,
    offset: usize,
}

impl<'a> ChunkedVecReader<'a> {
    fn new(chunks: &'a [Vec<u8>]) -> Self {
        Self {
            chunks,
            chunk_idx: 0,
            offset: 0,
        }
    }
}

impl std::io::Read for ChunkedVecReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.chunk_idx < self.chunks.len() {
            let current = &self.chunks[self.chunk_idx];
            if self.offset < current.len() {
                let remaining = &current[self.offset..];
                let n = remaining.len().min(buf.len());
                buf[..n].copy_from_slice(&remaining[..n]);
                self.offset += n;
                if self.offset >= current.len() {
                    self.chunk_idx += 1;
                    self.offset = 0;
                }
                return Ok(n);
            }
            self.chunk_idx += 1;
            self.offset = 0;
        }
        Ok(0)
    }
}

fn flatten_chunks(chunks: Vec<Vec<u8>>, total_len: usize) -> Vec<u8> {
    if chunks.len() == 1 {
        return chunks.into_iter().next().unwrap_or_default();
    }
    let mut out = Vec::with_capacity(total_len);
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    out
}

enum ConvertFormatError {
    BudgetExceeded,
    Format(String),
}

/// Convert chunked spec bytes between formats under an explicit `max_bytes`
/// cap and optional live per-connection budget reservation.
///
/// Consumes `chunks` by value and releases the decompressed input chunks
/// before allocating any serialized output chunks so source and output buffers
/// never coexist against the connection's buffered-memory budget.
///
/// Returns `Err(ConvertFormatError::Format)` whenever the source document is
/// malformed or serialized output exceeds `max_bytes` (even if the connection
/// budget was also exhausted mid-stream), and
/// `Err(ConvertFormatError::BudgetExceeded)` only when valid output `<= max_bytes`
/// could not fit in the connection's remaining budget.
fn convert_format_capped_with_budget(
    chunks: Vec<Vec<u8>>,
    total_len: usize,
    from: SpecFormat,
    to: SpecFormat,
    max_bytes: usize,
    reservation: Option<&mut crate::admin::ResponseBodyBudgetReservation>,
) -> Result<(Vec<Vec<u8>>, usize, usize), ConvertFormatError> {
    if from == to {
        if total_len > max_bytes {
            return Err(ConvertFormatError::Format(
                "spec exceeds maximum size limit".to_string(),
            ));
        }
        let total_cap: usize = chunks.iter().map(Vec::capacity).sum();
        if let Some(res) = reservation
            && total_cap > 0
            && !res.try_grow_to_bytes(total_cap)
        {
            return Err(ConvertFormatError::BudgetExceeded);
        }
        return Ok((chunks, total_len, total_cap));
    }
    match (from, to) {
        (SpecFormat::Yaml, SpecFormat::Json) => {
            // Streams chunks directly into libyaml and drops each chunk as it
            // is consumed so input is released before output allocates.
            let jv = parse_yaml_to_json_chunks(chunks, MAX_SOURCE_DOCUMENT_NODES).map_err(|e| {
                ConvertFormatError::Format(format!(
                    "YAML parse error during conversion: {}",
                    e.message()
                ))
            })?;
            let mut writer = LimitedWriter::new(max_bytes, reservation);
            if let Err(e) = serde_json::to_writer(&mut writer, &jv) {
                return Err(ConvertFormatError::Format(format!(
                    "JSON serialization error: {e}"
                )));
            }
            drop(jv);
            if writer.budget_exceeded {
                return Err(ConvertFormatError::BudgetExceeded);
            }
            Ok(writer.into_parts(true))
        }
        (SpecFormat::Json, SpecFormat::Yaml) => {
            let jv = if chunks.len() == 1 {
                parse_json_slice_bounded(&chunks[0], MAX_SOURCE_DOCUMENT_NODES)
            } else {
                parse_json_reader_bounded(
                    std::io::BufReader::new(ChunkedVecReader::new(&chunks)),
                    MAX_SOURCE_DOCUMENT_NODES,
                )
            }
            .map_err(|e| {
                ConvertFormatError::Format(format!(
                    "JSON parse error during conversion: {}",
                    e.message()
                ))
            })?;
            // Release decompressed source chunks before allocating output.
            drop(chunks);
            let mut writer = LimitedWriter::new(max_bytes, reservation);
            if let Err(e) = serde_yaml::to_writer(&mut writer, &jv) {
                return Err(ConvertFormatError::Format(format!(
                    "YAML serialization error: {e}"
                )));
            }
            drop(jv);
            if writer.budget_exceeded {
                return Err(ConvertFormatError::BudgetExceeded);
            }
            Ok(writer.into_parts(true))
        }
        _ => Err(ConvertFormatError::Format(format!(
            "unsupported format conversion {:?} → {:?}",
            from, to
        ))),
    }
}

/// Validate a cross-format conversion directly from `compressed` using a
/// capped streaming gzip reader and a zero-allocation counting sink when
/// buffering the decompressed source exhausted the connection budget.
///
/// Returns `Ok(())` if the source parses cleanly and its converted output fits
/// within `max_bytes` (so the caller may return retryable `503`), or `Err(msg)`
/// if the stored document is permanently malformed or exceeds `max_bytes`
/// (preserving fail-closed `500`, including for `If-None-Match: *`).
fn validate_cross_format_after_source_budget_exhaustion(
    compressed: Vec<u8>,
    from: SpecFormat,
    to: SpecFormat,
    max_bytes: usize,
) -> Result<(), String> {
    let reader = spec_codec::CappedGzipReader::new(std::io::Cursor::new(compressed), max_bytes);
    match (from, to) {
        (SpecFormat::Yaml, SpecFormat::Json) => {
            let jv = parse_yaml_to_json_reader(reader, MAX_SOURCE_DOCUMENT_NODES)
                .map_err(|e| format!("YAML parse error during conversion: {}", e.message()))?;
            let mut sink = LimitedWriter::counting_only(max_bytes);
            serde_json::to_writer(&mut sink, &jv)
                .map_err(|e| format!("JSON serialization error: {e}"))
        }
        (SpecFormat::Json, SpecFormat::Yaml) => {
            let jv = parse_json_reader_bounded(
                std::io::BufReader::new(reader),
                MAX_SOURCE_DOCUMENT_NODES,
            )
            .map_err(|e| format!("JSON parse error during conversion: {}", e.message()))?;
            let mut sink = LimitedWriter::counting_only(max_bytes);
            serde_yaml::to_writer(&mut sink, &jv)
                .map_err(|e| format!("YAML serialization error: {e}"))
        }
        _ => Err(format!(
            "unsupported format conversion {:?} → {:?}",
            from, to
        )),
    }
}

fn convert_format_capped(
    body: &[u8],
    from: SpecFormat,
    to: SpecFormat,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    convert_format_capped_with_budget(vec![body.to_vec()], body.len(), from, to, max_bytes, None)
        .map(|(chunks, total_len, _)| flatten_chunks(chunks, total_len))
        .map_err(|err| match err {
            ConvertFormatError::BudgetExceeded => "connection response budget exceeded".to_string(),
            ConvertFormatError::Format(msg) => msg,
        })
}

/// Test helper verifying that streaming gzip decompression and cross-format
/// conversion both classify mid-stream connection-budget exhaustion as `503`
/// while preserving `500` when output exceeds `max_bytes`.
pub(crate) fn check_budgeted_decode_and_convert_for_test(
    raw_json: &[u8],
    max_bytes: usize,
    budget_capacity_kib: u32,
    already_held_bytes: usize,
) -> (Option<u16>, Option<u16>) {
    let budget = crate::admin::AdminConnResponseBudget::new(budget_capacity_kib);
    let _held = if already_held_bytes > 0 {
        budget.try_acquire_bytes(already_held_bytes)
    } else {
        None
    };

    let decompress_status = match spec_codec::compress_gzip(raw_json) {
        Ok(compressed) => {
            let mut res = budget.try_reserve_bytes(1024);
            let mut writer = LimitedWriter::new(max_bytes, res.as_mut());
            match spec_codec::decompress_gzip_capped_to_writer(&compressed, max_bytes, &mut writer)
            {
                Ok(()) if writer.budget_exceeded => Some(503),
                Ok(()) => None,
                Err(_) => Some(500),
            }
        }
        Err(_) => Some(500),
    };

    let convert_status = {
        let mut res = budget.try_reserve_bytes(1024);
        match convert_format_capped_with_budget(
            vec![raw_json.to_vec()],
            raw_json.len(),
            SpecFormat::Json,
            SpecFormat::Yaml,
            max_bytes,
            res.as_mut(),
        ) {
            Ok(_) => None,
            Err(ConvertFormatError::BudgetExceeded) => Some(503),
            Err(ConvertFormatError::Format(_)) => Some(500),
        }
    };

    (decompress_status, convert_status)
}

/// Test helper verifying that `LimitedWriter` never allocates capacity beyond
/// its reserved connection-budget permits across multiple successful writes,
/// keeps every chunk `<= BUDGETED_BODY_CHUNK_BYTES`, and releases excess
/// capacity cleanly when finished.
pub(crate) fn check_limited_writer_capacity_for_test() -> Result<(), &'static str> {
    use std::io::Write;

    const CAPACITY_KIB: u32 = 64;
    let budget = crate::admin::AdminConnResponseBudget::new(CAPACITY_KIB);
    let Some(mut res) = budget.try_reserve_bytes(1024) else {
        return Err("initial 1 KiB reservation failed");
    };
    let mut writer = LimitedWriter::new(CAPACITY_KIB as usize * 1024, Some(&mut res));
    let mut expected = Vec::new();
    for step in 0u8..16 {
        let block = vec![b'a'.wrapping_add(step); 1536];
        writer
            .write_all(&block)
            .map_err(|_| "LimitedWriter write unexpectedly failed")?;
        expected.extend_from_slice(&block);

        let actual_caps: usize = writer.chunks.iter().map(Vec::capacity).sum();
        if actual_caps != writer.allocated_capacity() {
            return Err("tracked total_cap diverged from actual Vec capacities");
        }
        if writer
            .chunks
            .iter()
            .any(|c| c.capacity() > crate::admin::BUDGETED_BODY_CHUNK_BYTES)
        {
            return Err("chunk capacity exceeded BUDGETED_BODY_CHUNK_BYTES");
        }
        let Some(reserved_kib) = writer.reserved_kib() else {
            return Err("missing active reservation");
        };
        if actual_caps > reserved_kib * 1024 {
            return Err("allocated chunk capacity exceeded reserved budget permits");
        }
        if budget.available_kib() != (CAPACITY_KIB as usize).saturating_sub(reserved_kib) {
            return Err("budget available_kib did not match reserved_kib");
        }
    }
    if writer.budget_exceeded {
        return Err("writer unexpectedly marked budget_exceeded");
    }
    let (chunks, total_len, total_cap) = writer.into_parts(true);
    if chunks.len() < 2 {
        return Err("expected multiple fixed-size chunks across 24 KiB write");
    }
    if total_len != expected.len() {
        return Err("total_len did not match written bytes");
    }
    let final_caps: usize = chunks.iter().map(Vec::capacity).sum();
    if final_caps != total_cap || final_caps > res.reserved_kib() * 1024 {
        return Err("final chunk capacities exceeded reserved permits");
    }
    let assembled = flatten_chunks(chunks, total_len);
    if assembled != expected {
        return Err("reassembled chunk bytes differed from written input");
    }
    let Some(permit) = res.adjust_to_bytes(total_cap) else {
        return Err("adjust_to_bytes failed for final capacity");
    };
    drop(permit);
    if budget.available_kib() != CAPACITY_KIB as usize {
        return Err("dropping final permit did not restore full connection budget");
    }
    Ok(())
}

#[cfg(test)]
fn convert_format(body: &[u8], from: SpecFormat, to: SpecFormat) -> Result<Vec<u8>, String> {
    convert_format_capped(body, from, to, usize::MAX)
}

pub(crate) fn convert_format_capped_for_test(
    body: &[u8],
    from: SpecFormat,
    to: SpecFormat,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    convert_format_capped(body, from, to, max_bytes)
}

// ---------------------------------------------------------------------------
// Helper: collect body with a size limit
// ---------------------------------------------------------------------------

/// Collect an API-spec request body under the same size **and** time bounds as
/// every other admin body (issue #2404). Spec bodies are among the largest the
/// admin plane accepts (default 25 MiB), which makes them an attractive target
/// for a trickle-fed body that never completes, so the deadline matters here
/// even more than on the 1 MiB routes. The deadline is derived from this
/// route's own cap via `AdminRequestLimits::body_read_timeout_for`, so a
/// 25 MiB spec is not held to the wall clock budgeted for a 1 MiB body.
async fn collect_body(
    req: Request<Incoming>,
    max_mib: usize,
    limits: AdminRequestLimits,
) -> Result<Vec<u8>, ApiSpecError> {
    let max_bytes = max_mib.saturating_mul(1024).saturating_mul(1024);
    let deadline = limits.body_read_timeout_for(max_bytes);
    match collect_body_with_limits(req.into_body(), max_bytes, deadline).await {
        Ok(bytes) => Ok(bytes),
        Err(BodyCollectError::TooLarge) => Err(ApiSpecError::PayloadTooLarge(max_mib)),
        Err(BodyCollectError::Timeout) => {
            let seconds = deadline.map(|d| d.as_secs()).unwrap_or_default();
            tracing::warn!(
                timeout_seconds = seconds,
                "api spec request body was not fully received before the deadline"
            );
            Err(ApiSpecError::BodyTimeout(seconds))
        }
        Err(BodyCollectError::Transport(e)) => {
            tracing::warn!(error = %e, "failed to read api spec request body");
            Err(ApiSpecError::BodyCollect)
        }
    }
}

// ---------------------------------------------------------------------------
// Helper: require DB
// ---------------------------------------------------------------------------

fn require_db(state: &AdminState) -> Result<&Arc<dyn DatabaseBackend>, ApiSpecError> {
    state.db.as_ref().ok_or(ApiSpecError::NoDatabase)
}

// ---------------------------------------------------------------------------
// ID assignment helpers (Fix 1 — PUT idempotency)
// ---------------------------------------------------------------------------

/// Assign IDs to bundle resources for the POST path.
///
/// For each resource (proxy, upstream, plugins) with an empty `id`, mints a
/// new UUID. Re-links cross-references so `plugin.proxy_id` and
/// `proxy.upstream_id` always reference the final IDs. Rebuilds the proxy
/// `plugins` association list to reference the final plugin IDs.
///
/// Also stamps server-side `created_at`/`updated_at` timestamps so any
/// operator-supplied timestamps in the spec document are ignored — the
/// polling cycle's incremental delta path uses `updated_at > since`, and
/// stale embedded timestamps would cause real config changes to be skipped.
fn assign_ids_for_post(bundle: &mut ExtractedBundle) {
    // Proxy
    if bundle.proxy.id.is_empty() {
        bundle.proxy.id = Uuid::new_v4().to_string();
    }

    // Upstream
    if let Some(ref mut u) = bundle.upstream
        && u.id.is_empty()
    {
        u.id = Uuid::new_v4().to_string();
    }

    // Plugins — assign IDs then re-link proxy_id
    for pc in &mut bundle.plugins {
        if pc.id.is_empty() {
            pc.id = Uuid::new_v4().to_string();
        }
        pc.proxy_id = Some(bundle.proxy.id.clone());
    }

    // Re-link proxy.upstream_id
    if let Some(ref u) = bundle.upstream
        && bundle.proxy.upstream_id.as_deref().unwrap_or("").is_empty()
    {
        bundle.proxy.upstream_id = Some(u.id.clone());
    }

    // Stamp server-side timestamps (Fix 1). Mirrors handle_write's convention:
    //   Create → set_created_at(now) + set_updated_at(now).
    // This overwrites any operator-embedded timestamps from the spec document.
    let now = UtcTimestamp::now();
    bundle.proxy.created_at = now;
    bundle.proxy.updated_at = now;
    if let Some(ref mut u) = bundle.upstream {
        u.created_at = now;
        u.updated_at = now;
    }
    for pc in &mut bundle.plugins {
        pc.created_at = now;
        pc.updated_at = now;
    }

    // Rebuild proxy.plugins association list with final plugin IDs.
    // Preserve any operator-written associations pointing to pre-existing
    // plugins (non-empty IDs that are NOT in bundle.plugins are left as-is).
    let spec_plugin_ids: Vec<String> = bundle.plugins.iter().map(|p| p.id.clone()).collect();
    // Remove stale associations that used the now-replaced empty IDs, then
    // add the final ones. The simplest safe approach: keep associations whose
    // plugin_config_id is non-empty and NOT an empty-string leftover, then
    // merge in the spec-extracted final IDs.
    let mut assocs: Vec<PluginAssociation> = bundle
        .proxy
        .plugins
        .drain(..)
        .filter(|a| {
            // Keep operator-written associations to pre-existing plugins
            // (non-empty IDs that are not in the spec-extracted list).
            !a.plugin_config_id.is_empty() && !spec_plugin_ids.contains(&a.plugin_config_id)
        })
        .collect();
    for id in &spec_plugin_ids {
        if !assocs.iter().any(|a| &a.plugin_config_id == id) {
            assocs.push(PluginAssociation {
                plugin_config_id: id.clone(),
            });
        }
    }
    bundle.proxy.plugins = assocs;
}

/// Assign IDs to bundle resources for the PUT path, reusing existing stored
/// IDs where the spec leaves IDs empty so re-submitting the same ID-less spec
/// is idempotent.
///
/// Matching strategy:
/// - `proxy.id`: always use `existing_proxy_id` (the same-proxy-id rule
///   enforces this anyway; if the spec sets a non-matching proxy.id
///   explicitly, the immutability check catches it later).
/// - `upstream.id`: if empty, reuse the existing upstream tagged with this
///   api_spec_id if present, else mint UUID.
/// - `plugin.id`: if empty, match by canonical `(plugin_name, config_json,
///   priority_override)` tuple against existing spec-owned plugins (Fix 5).
///   If two extracted plugins share the same plugin_name with DIFFERENT
///   configs, explicit IDs are required — returns a structured error.
///   If they share the same name AND identical canonical config, falls back
///   to FIFO ordering (deterministic index pairing). If no match found, mints
///   a new UUID.
/// - For non-empty extracted IDs, leave as-is — operator opted in.
///
/// Also stamps server-side timestamps (Fix 1): `updated_at = now` always;
/// `created_at` is preserved from the stored row on PUT, or set to `now` for
/// genuinely new resources introduced by this PUT.
///
/// After ID assignment, re-links: `proxy.upstream_id = upstream.id` (if
/// present); `plugin.proxy_id = proxy.id`; rebuilds `proxy.plugins`
/// association list to reference the final plugin IDs.
///
/// `existing_proxy` and `existing_spec_plugins` are the stored proxy row and
/// spec-owned plugins the PUT handler already loaded for the replacement
/// bundle; they are passed in so one PUT reads each only once (issue #7209).
fn assign_ids_for_put(
    bundle: &mut ExtractedBundle,
    existing_spec: &ApiSpec,
    existing_spec_upstream: Option<&Upstream>,
    existing_proxy: Option<&crate::config::types::Proxy>,
    existing_spec_plugins: &[crate::config::types::PluginConfig],
    spec_version: &str,
) -> Result<(), ApiSpecError> {
    // If proxy.id is empty (operator did not supply one), fill it in from
    // the existing spec so the resource hash + immutability check work correctly.
    // If the operator supplied a non-empty proxy.id, leave it; the immutability
    // check downstream will reject it if it differs from existing_spec.proxy_id.
    if bundle.proxy.id.is_empty() {
        bundle.proxy.id = existing_spec.proxy_id.clone();
    }

    // Upstream ID: reuse the existing spec-owned upstream if empty. Do not use
    // the current proxy.upstream_id here; direct admin CRUD can drift that
    // pointer to a hand-managed upstream while preserving proxy.api_spec_id.
    if let Some(ref mut u) = bundle.upstream
        && u.id.is_empty()
    {
        let reuse_id = existing_spec_upstream
            .map(|u| u.id.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        u.id = reuse_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    }

    // Existing spec-owned plugins for canonical-tuple matching (Fix 5).
    let mut existing_plugins: Vec<&crate::config::types::PluginConfig> =
        existing_spec_plugins.iter().collect();
    if let Some(existing_proxy) = existing_proxy {
        let assoc_order: std::collections::HashMap<String, usize> = existing_proxy
            .plugins
            .iter()
            .enumerate()
            .map(|(idx, assoc)| (assoc.plugin_config_id.clone(), idx))
            .collect();
        existing_plugins.sort_by(|a, b| {
            assoc_order
                .get(&a.id)
                .copied()
                .unwrap_or(usize::MAX)
                .cmp(&assoc_order.get(&b.id).copied().unwrap_or(usize::MAX))
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    // Build a map from canonical key → FIFO queue of existing plugins only when
    // at least one incoming plugin omits an explicit ID and needs canonical
    // matching. Skipping this when all incoming plugins carry explicit IDs
    // avoids cloning/sorting large generated plugin configs on PUT.
    let mut canonical_to_existing: std::collections::HashMap<
        (String, String, Option<u16>),
        std::collections::VecDeque<&crate::config::types::PluginConfig>,
    > = std::collections::HashMap::new();
    if bundle.plugins.iter().any(|pc| pc.id.is_empty()) {
        for ep in existing_plugins.iter().copied() {
            let key = plugin_canonical_key(ep)?;
            canonical_to_existing.entry(key).or_default().push_back(ep);
        }
    }

    // Snapshot proxy_id before the mutable plugin loop to avoid split borrows.
    let proxy_id_snap = bundle.proxy.id.clone();

    // Assign plugin IDs in two passes (Fix 5 canonical matching, refined to
    // tolerate one unmatched duplicate per name — see PR review at HEAD
    // cf7ebc9).
    //
    // Pass 1: try to canonically match each empty-id plugin to a stored
    // spec-owned plugin. Buffer the assignments. Track which names have
    // multiple UNMATCHED entries — those are the genuinely ambiguous cases.
    //
    // Pass 2: walk the buffered assignments; for unmatched entries, mint a
    // UUID when the name has only one unmatched entry (an unambiguous "new
    // instance" addition), or reject when the same name has multiple
    // unmatched entries with different configs (the original Fix 5 case —
    // operator must use explicit IDs to disambiguate).
    let mut assigned_ids: Vec<Option<String>> = Vec::with_capacity(bundle.plugins.len());
    let mut unmatched_configs_per_name: std::collections::HashMap<
        String,
        std::collections::HashSet<String>,
    > = std::collections::HashMap::new();

    for pc in &bundle.plugins {
        if !pc.id.is_empty() {
            assigned_ids.push(Some(pc.id.clone()));
            continue;
        }
        let key = plugin_canonical_key(pc)?;
        if let Some(q) = canonical_to_existing.get_mut(&key)
            && let Some(matched) = q.pop_front()
        {
            assigned_ids.push(Some(matched.id.clone()));
            continue;
        }
        // Unmatched — record the canonical config for ambiguity detection.
        assigned_ids.push(None);
        unmatched_configs_per_name
            .entry(pc.plugin_name.clone())
            .or_default()
            .insert(key.1.clone());
    }

    for (pc, slot) in bundle.plugins.iter_mut().zip(assigned_ids.iter()) {
        pc.proxy_id = Some(proxy_id_snap.clone());
        match slot {
            Some(id) => {
                pc.id = id.clone();
            }
            None => {
                // Reject only when multiple unmatched entries for the same
                // name have DIFFERENT canonical configs — those are genuinely
                // ambiguous. Multiple unmatched entries with identical configs
                // (e.g. adding two instances of the same plugin) are safe to
                // mint fresh UUIDs for since they are interchangeable.
                let distinct = unmatched_configs_per_name
                    .get(&pc.plugin_name)
                    .map_or(0, |s| s.len());
                if distinct > 1 {
                    return Err(ApiSpecError::ValidationFailures {
                        spec_version: spec_version.to_string(),
                        failures: vec![ValidationFailure {
                            resource_type: "plugin",
                            id: proxy_id_snap.clone(),
                            errors: vec![format!(
                                "duplicate plugin_name '{}' on PUT with no canonical match \
                                 requires explicit ids to disambiguate; set a non-empty 'id' \
                                 on each instance whose config differs from any stored entry",
                                pc.plugin_name
                            )],
                        }],
                    });
                }
                pc.id = Uuid::new_v4().to_string();
            }
        }
    }

    // Re-link proxy.upstream_id.
    if let Some(ref u) = bundle.upstream
        && bundle.proxy.upstream_id.as_deref().unwrap_or("").is_empty()
    {
        bundle.proxy.upstream_id = Some(u.id.clone());
    }

    // Stamp server-side timestamps (Fix 1). Mirrors handle_write's convention:
    //   Update → set_updated_at(now), preserve created_at from stored row.
    let now = UtcTimestamp::now();

    // Proxy: preserve stored created_at, refresh updated_at.
    bundle.proxy.updated_at = now;
    bundle.proxy.created_at = existing_proxy.map(|p| p.created_at).unwrap_or(now);

    // Upstream: preserve existing created_at if the same ID is being reused.
    if let Some(ref mut u) = bundle.upstream {
        u.updated_at = now;
        // If the upstream ID matches what was previously stored, preserve its
        // created_at. Otherwise (new upstream) use now.
        if let Some(stored_upstream) = existing_spec_upstream.filter(|stored| stored.id == u.id) {
            u.created_at = stored_upstream.created_at;
        } else {
            u.created_at = now;
        }
    }

    // Plugins: for each plugin, if we reused an existing stored ID, preserve
    // that plugin's created_at. For genuinely new plugins, use now.
    let existing_plugin_map: std::collections::HashMap<&str, &crate::config::types::PluginConfig> =
        existing_plugins
            .iter()
            .map(|ep| (ep.id.as_str(), *ep))
            .collect();
    for pc in &mut bundle.plugins {
        pc.updated_at = now;
        pc.created_at = existing_plugin_map
            .get(pc.id.as_str())
            .map(|ep| ep.created_at)
            .unwrap_or(now);
    }

    // Rebuild proxy.plugins association list with final plugin IDs.
    let spec_plugin_ids: Vec<String> = bundle.plugins.iter().map(|p| p.id.clone()).collect();
    let mut assocs: Vec<PluginAssociation> = bundle
        .proxy
        .plugins
        .drain(..)
        .filter(|a| {
            !a.plugin_config_id.is_empty() && !spec_plugin_ids.contains(&a.plugin_config_id)
        })
        .collect();
    for id in &spec_plugin_ids {
        if !assocs.iter().any(|a| &a.plugin_config_id == id) {
            assocs.push(PluginAssociation {
                plugin_config_id: id.clone(),
            });
        }
    }
    bundle.proxy.plugins = assocs;

    Ok(())
}

async fn load_single_spec_owned_upstream(
    db: &Arc<dyn DatabaseBackend>,
    namespace: &str,
    spec_id: &str,
) -> Result<Option<Upstream>, ApiSpecError> {
    let upstreams = db
        .list_spec_owned_upstreams(namespace, spec_id)
        .await
        .map_err(classify_db_error)?;
    match upstreams.len() {
        0 => Ok(None),
        1 => Ok(upstreams.into_iter().next()),
        n => Err(ApiSpecError::Internal(format!(
            "api_spec '{}' owns {} upstreams; expected at most one",
            spec_id, n
        ))),
    }
}

/// Maximum recursion depth for [`sort_json_keys`].
///
/// Matches [`crate::config::types::MAX_OPENAPI_VALIDATOR_CONFIG_DEPTH`] (64)
/// so valid generated `openapi_validator` / `mcp_gateway` configs nested up to
/// 64 levels deep can be replaced via `PUT /api-specs/{id}` without failing
/// canonical key sorting with 500, while still preventing unbounded stack
/// growth.
const MAX_SORT_JSON_DEPTH: usize = crate::config::types::MAX_OPENAPI_VALIDATOR_CONFIG_DEPTH;

/// Compute the canonical matching key for a plugin during PUT id-assignment.
///
/// The key is `(plugin_name, sorted-keys config JSON, priority_override)`.
/// Sorting JSON object keys via a `BTreeMap` round-trip ensures two configs
/// with the same key-value pairs but different insertion order compare equal,
/// which is necessary for idempotent re-submission of specs produced by
/// different tooling.
///
/// Returns `Err` if the config is nested more than [`MAX_SORT_JSON_DEPTH`]
/// levels or if JSON serialisation fails (neither should happen in practice;
/// both are treated as internal errors by the caller so the PUT returns 500
/// rather than silently assigning wrong IDs).
fn plugin_canonical_key(
    pc: &crate::config::types::PluginConfig,
) -> Result<(String, String, Option<u16>), ApiSpecError> {
    let canonical_config = sort_json_keys(&pc.config, MAX_SORT_JSON_DEPTH).map_err(|e| {
        ApiSpecError::Internal(format!(
            "plugin '{}': failed to compute canonical key: {}",
            pc.plugin_name, e
        ))
    })?;
    let config_str = serde_json::to_string(&canonical_config).map_err(|e| {
        ApiSpecError::Internal(format!(
            "plugin '{}': failed to serialise canonical config: {}",
            pc.plugin_name, e
        ))
    })?;
    // Fold the per-instance execution trigger into the canonical config
    // component. Two otherwise identical spec-owned plugins that run under
    // different triggers are different policies and must not dedup together.
    let config_str = match pc.trigger.as_ref() {
        Some(trigger) => {
            let trigger_str = serde_json::to_string(trigger).map_err(|e| {
                ApiSpecError::Internal(format!(
                    "plugin '{}': failed to serialise canonical trigger: {}",
                    pc.plugin_name, e
                ))
            })?;
            format!("{config_str}\u{1e}{trigger_str}")
        }
        None => config_str,
    };
    Ok((pc.plugin_name.clone(), config_str, pc.priority_override))
}

/// Recursively sort all JSON object keys so that canonical comparison is
/// key-order-independent. Arrays are left in their original order (order
/// matters for arrays). Uses a `BTreeMap` round-trip for objects.
///
/// `depth_remaining` is decremented on each recursive call. Returns `Err` when
/// it reaches zero rather than continuing to recurse (stack-overflow defence).
fn sort_json_keys(
    v: &serde_json::Value,
    depth_remaining: usize,
) -> Result<serde_json::Value, &'static str> {
    match v {
        serde_json::Value::Object(map) => {
            if depth_remaining == 0 {
                return Err("config nested too deeply (>64 levels) for canonical hash");
            }
            let mut sorted = serde_json::Map::with_capacity(map.len());
            for (k, val) in map.iter().collect::<std::collections::BTreeMap<_, _>>() {
                sorted.insert(k.clone(), sort_json_keys(val, depth_remaining - 1)?);
            }
            Ok(serde_json::Value::Object(sorted))
        }
        serde_json::Value::Array(arr) => {
            if depth_remaining == 0 {
                return Err("config nested too deeply (>64 levels) for canonical hash");
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(sort_json_keys(item, depth_remaining - 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

// ---------------------------------------------------------------------------
// Shared validate logic (POST and PUT share the validation pipeline)
// ---------------------------------------------------------------------------

struct ValidatedBundle {
    bundle: ExtractedBundle,
    metadata: crate::admin::api_specs::SpecMetadata,
}

/// Context for the PUT path: existing resource IDs and the stored proxy row.
///
/// Passed as a single value to [`validate_bundle`] so the function stays under
/// the 7-argument clippy limit while keeping all PUT-specific fields together.
struct PutContext<'a> {
    /// Stored API spec whose owned resources are being replaced.
    spec: &'a ApiSpec,
    /// Proxy plugin associations explicitly declared by the stored API spec,
    /// recovered once off the Tokio worker under the write codec semaphore.
    previous_declared_assoc_ids: &'a std::collections::HashSet<String>,
    /// ID of the proxy being replaced (excluded from uniqueness checks).
    proxy_id: &'a str,
    /// ID of the upstream currently owned by the spec (excluded from name checks).
    upstream_id: Option<&'a str>,
    /// Stored proxy row; used to detect port / transport changes for the OS probe.
    proxy: Option<&'a crate::config::types::Proxy>,
}

/// Validate an already-extracted and ID-assigned bundle.
///
/// `put_ctx` — `Some` on the PUT path; carries the existing resource IDs so
/// uniqueness checks exclude the resource being replaced, and the stored proxy
/// row so the OS port-availability probe fires only when needed. `None` on POST.
async fn validate_bundle(
    mut bundle: ExtractedBundle,
    metadata: crate::admin::api_specs::SpecMetadata,
    namespace: &str,
    db: &dyn DatabaseBackend,
    state: &AdminState,
    put_ctx: Option<PutContext<'_>>,
) -> Result<ValidatedBundle, ApiSpecError> {
    let existing_proxy_id: Option<&str> = put_ctx.as_ref().map(|c| c.proxy_id);
    let existing_upstream_id: Option<&str> = put_ctx.as_ref().and_then(|c| c.upstream_id);
    let existing_proxy: Option<&crate::config::types::Proxy> =
        put_ctx.as_ref().and_then(|c| c.proxy);
    // ID assignment (minting UUIDs for empty IDs) is the caller's responsibility
    // (assign_ids_for_post / assign_ids_for_put) and happens BEFORE this
    // function is called. By the time we arrive here, all resource IDs are
    // non-empty. Malformed non-empty ids surface as ExtractError::MalformedExtension
    // → 400, consistent with other parse errors.

    // --- Normalize + validate bundle resources ---

    use crate::admin::crud::ValidationCtx;
    let vctx = ValidationCtx::from_state(state);
    let mut failures: Vec<ValidationFailure> = Vec::new();

    // Upstream
    if let Some(ref mut upstream) = bundle.upstream {
        upstream.normalize_fields();
        // Spec import is an operator-provided admin write, so reject mesh-projected
        // fields too (the rejection is scoped to operator paths; the mesh
        // slice-apply path does not run it).
        let mut upstream_errors = Vec::new();
        if upstream.api_spec_id.is_some() {
            upstream_errors.push(
                "api_spec_id is server-managed and must be omitted from x-ferrum-upstream"
                    .to_string(),
            );
        }
        if let Err(e) = upstream.validate_fields() {
            upstream_errors.extend(e);
        }
        if let Err(e) = upstream.validate_operator_provided_fields() {
            upstream_errors.extend(e);
        }
        // Screen literal-IP targets against the egress policy, same as direct
        // upstream admin writes and the file/db loaders.
        if let Err(e) = upstream.validate_backend_egress_ips(&state.backend_allow_ips) {
            upstream_errors.extend(e);
        }
        if !upstream_errors.is_empty() {
            failures.push(ValidationFailure {
                resource_type: "upstream",
                id: upstream.id.clone(),
                errors: upstream_errors,
            });
        }
    }

    // Proxy
    {
        bundle.proxy.normalize_fields();
        let proxy = &bundle.proxy;

        let mut proxy_errors: Vec<String> = Vec::new();

        if proxy.api_spec_id.is_some() {
            proxy_errors.push(
                "api_spec_id is server-managed and must be omitted from x-ferrum-proxy".to_string(),
            );
        }

        // validate_fields covers scheme, port, listen_path regex, etc.
        if let Err(e) = proxy.validate_fields() {
            proxy_errors.extend(e);
        }
        // Screen literal-IP backend_host / dns_override against the egress
        // policy, same as direct proxy admin writes and the file/db loaders.
        if let Err(e) = proxy.validate_backend_egress_ips(&state.backend_allow_ips) {
            proxy_errors.extend(e);
        }
        // Host entry validation
        for host in &proxy.hosts {
            if let Err(msg) = crate::config::types::validate_host_entry(host) {
                proxy_errors.push(format!("Invalid proxy hosts: {msg}"));
            }
        }
        // Stream proxy must have listen_port
        if proxy.dispatch_kind.is_stream() {
            match proxy.listen_port {
                None => proxy_errors.push(format!(
                    "Stream proxy (scheme {}) must have a listen_port",
                    proxy.scheme_display()
                )),
                Some(0) => proxy_errors.push("listen_port 0 must be >= 1".to_string()),
                Some(_) => {}
            }
        } else if proxy.listen_port == Some(0) {
            proxy_errors.push("listen_port 0 must be >= 1".to_string());
        }

        if !proxy_errors.is_empty() {
            failures.push(ValidationFailure {
                resource_type: "proxy",
                id: proxy.id.clone(),
                errors: proxy_errors,
            });
        }
    }

    // Plugins
    let known_plugins = crate::plugins::available_plugins();
    // The same validation client direct admin plugin writes use, so a node
    // that serves traffic applies its node-local plugin checks (load_testing
    // `gateway_port`) here too, while a control plane checks shape only.
    // Built once; a construction failure (only possible without a
    // `ProxyState`, from the process compression policy) is reported on each
    // enabled plugin, as the per-plugin client this replaced reported it.
    let plugin_http_client = crate::admin::plugin_validation_http_client(state);
    for plugin in &bundle.plugins {
        let mut plugin_errors: Vec<String> = Vec::new();

        if plugin.api_spec_id.is_some() {
            plugin_errors.push(
                "api_spec_id is server-managed and must be omitted from x-ferrum-plugins"
                    .to_string(),
            );
        }

        // Generic PluginConfig field constraints (Fix 3): priority_override
        // range, config JSON size, nesting depth.  Direct admin runs
        // validate_fields() on every PluginConfig before persistence; we
        // must do the same here.
        if let Err(errs) = plugin.validate_fields() {
            plugin_errors.extend(errs);
        }

        // Plugin names remain validated even while disabled. Construction and
        // plugin-specific config validation are deferred until enabled, which
        // lets operators stage configs whose runtime prerequisites are not yet
        // provisioned without admitting unknown plugin types.
        if !known_plugins.contains(&plugin.plugin_name.as_str()) {
            plugin_errors.push(format!(
                "Unknown plugin name '{}'. Available plugins: {:?}",
                plugin.plugin_name, known_plugins
            ));
        } else if let Some(error) =
            crate::plugins::kafka_logging::disabled_config_native_key_refusal(
                &plugin.plugin_name,
                &plugin.config,
            )
        {
            // Refused even while disabled (issue #6539).
            plugin_errors.push(error);
        } else if let Err(error) = crate::fips::policy::check_plugin_config(plugin) {
            plugin_errors.push(format!("FIPS policy: {error}"));
        } else if plugin.enabled {
            let validation =
                if crate::plugins::transaction_log_schema::participates_in_config_graph(plugin) {
                    // Full construction must run only after the prospective
                    // namespace's schema definitions have been staged below.
                    // Keep policy-only admission active in this preliminary pass.
                    crate::plugins::validate_plugin_config_policy_only(
                        &plugin.plugin_name,
                        &plugin.config,
                        &state.backend_allow_ips,
                    )
                } else {
                    match &plugin_http_client {
                        Ok(http_client) => {
                            let plugin_name = plugin.plugin_name.clone();
                            let config = plugin.config.clone();
                            let backend_allow_ips = state.backend_allow_ips.clone();
                            let http_client = http_client.clone();
                            crate::admin::pattern_admission::run_plugin_validation(move || {
                                crate::plugins::validate_plugin_config_with_policy_and_client(
                                    &plugin_name,
                                    &config,
                                    &backend_allow_ips,
                                    http_client,
                                )
                            })
                            .await
                            .and_then(|validation| validation)
                        }
                        Err(error) => Err(error.clone()),
                    }
                };
            match validation {
                Err(error) => plugin_errors.push(error),
                // A managed JWKS reference (`managed://jwks/<id>#jwks`) must
                // name an existing, usable record in this node's managed TLS
                // store, exactly as a direct `POST /plugins/config`,
                // `POST /batch`, or `POST /restore` requires (issue #7277).
                Ok(()) => plugin_errors
                    .extend(crate::admin::managed_jwks_source_admission_errors(plugin).await),
            }
        }

        if !plugin_errors.is_empty() {
            failures.push(ValidationFailure {
                resource_type: "plugin",
                id: plugin.id.clone(),
                errors: plugin_errors,
            });
        }
    }

    // Duplicate plugin IDs after handler-side ID assignment. The extractor
    // rejects duplicate non-empty IDs in the submitted spec, but PUT can still
    // produce duplicates when one empty-id plugin reuses an existing stored ID
    // and another submitted plugin explicitly names that same ID.
    {
        let mut seen_plugin_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut dupe_plugin_ids: Vec<String> = Vec::new();
        for plugin in &bundle.plugins {
            if !plugin.id.is_empty()
                && !seen_plugin_ids.insert(plugin.id.as_str())
                && !dupe_plugin_ids.iter().any(|id| id == &plugin.id)
            {
                dupe_plugin_ids.push(plugin.id.clone());
            }
        }
        if !dupe_plugin_ids.is_empty() {
            failures.push(ValidationFailure {
                resource_type: "plugin",
                id: bundle.proxy.id.clone(),
                errors: dupe_plugin_ids
                    .iter()
                    .map(|id| format!("duplicate plugin id '{id}' after API spec ID assignment"))
                    .collect(),
            });
        }
    }

    // Duplicate proxy plugin associations (Fix 4): detect operator-written
    // duplicate plugin_config_id entries in bundle.proxy.plugins.  SQL's
    // proxy_plugins(proxy_id, plugin_config_id) PK would conflict on insert;
    // MongoDB would persist duplicates and runtime validate_plugin_references
    // would reject.
    {
        let mut seen_assoc_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut dupe_assoc_ids: Vec<String> = Vec::new();
        for assoc in &bundle.proxy.plugins {
            if !seen_assoc_ids.insert(assoc.plugin_config_id.as_str()) {
                dupe_assoc_ids.push(assoc.plugin_config_id.clone());
            }
        }
        if !dupe_assoc_ids.is_empty() {
            failures.push(ValidationFailure {
                resource_type: "proxy_plugin_association",
                id: bundle.proxy.id.clone(),
                errors: dupe_assoc_ids
                    .iter()
                    .map(|id| format!("duplicate plugin_config_id '{id}' in proxy.plugins"))
                    .collect(),
            });
        }
    }

    // Proxy plugin associations (Fix 2) — validate any operator-written
    // associations in x-ferrum-proxy.plugins that reference pre-existing
    // plugins (spec-extracted plugins are in bundle.plugins and are always
    // OK; associations pointing to non-existent or wrong-proxy plugins are
    // rejected here rather than silently admitted and only caught at
    // load_full_config time).
    {
        // Filter to associations NOT covered by bundle.plugins (operator-written only).
        let new_plugin_ids: std::collections::HashSet<&str> =
            bundle.plugins.iter().map(|p| p.id.as_str()).collect();
        let extra_associations: Vec<&PluginAssociation> = bundle
            .proxy
            .plugins
            .iter()
            .filter(|a| !new_plugin_ids.contains(a.plugin_config_id.as_str()))
            .collect();

        if !extra_associations.is_empty() {
            let proxy_id = bundle.proxy.id.clone();
            let mut assoc_errors: Vec<String> = Vec::new();

            for assoc in &extra_associations {
                let pid = &assoc.plugin_config_id;
                match db.get_plugin_config(namespace, pid).await {
                    Ok(Some(existing)) => {
                        use crate::config::types::PluginScope;
                        match existing.scope {
                            PluginScope::Global => {
                                // Mirrors the system-wide invariant enforced by
                                // GatewayConfig::validate_plugin_references and SQL
                                // validate_proxy_plugin_associations: proxy
                                // associations may only reference proxy-scoped or
                                // proxy_group-scoped plugin configs. Global plugins
                                // apply implicitly via the plugin_cache and must
                                // remain unassociated.
                                assoc_errors.push(format!(
                                    "plugin_config_id '{}' has scope=global; global plugins must remain unassociated",
                                    pid
                                ));
                            }
                            PluginScope::ProxyGroup => {
                                // Any proxy may reference a ProxyGroup plugin.
                            }
                            PluginScope::Proxy => {
                                if existing.proxy_id.as_deref() != Some(proxy_id.as_str()) {
                                    assoc_errors.push(format!(
                                        "plugin_config_id '{}' belongs to proxy '{}', not '{}'",
                                        pid,
                                        existing.proxy_id.as_deref().unwrap_or("<none>"),
                                        proxy_id
                                    ));
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        assoc_errors.push(format!("plugin_config_id '{}' does not exist", pid));
                    }
                    Err(e) => return Err(classify_db_error(e)),
                }
            }

            if !assoc_errors.is_empty() {
                failures.push(ValidationFailure {
                    resource_type: "proxy_plugin_association",
                    id: proxy_id,
                    errors: assoc_errors,
                });
            }
        }
    }

    // DB cross-checks (only when no structural failures found — avoids spurious FK errors)
    if failures.is_empty() {
        let proxy = &bundle.proxy;

        // Mirrors Proxy::after_validate in crud.rs: when the proxy references an
        // upstream by ID, verify the upstream actually exists.  If the bundle
        // includes its own upstream (x-ferrum-upstream) whose ID matches, we
        // accept it without a DB round-trip (it's about to be inserted).
        // Otherwise load the upstream row and reject missing, cross-namespace,
        // or spec-owned upstreams. Referencing a spec-owned upstream without
        // including it in this bundle is unsafe: PUT/DELETE lifecycle cleanup
        // owns those rows by api_spec_id and can remove them.
        if let Some(ref upstream_id) = proxy.upstream_id {
            let bundled_id_matches = bundle
                .upstream
                .as_ref()
                .map(|u| u.id.as_str() == upstream_id.as_str())
                .unwrap_or(false);
            if bundled_id_matches {
                if let Some(subset_name) = proxy.upstream_subset.as_deref() {
                    let subset_exists = bundle
                        .upstream
                        .as_ref()
                        .and_then(|u| u.subsets.as_ref())
                        .is_some_and(|subsets| subsets.iter().any(|s| s.name == subset_name));
                    if !subset_exists {
                        failures.push(ValidationFailure {
                            resource_type: "proxy",
                            id: proxy.id.clone(),
                            errors: vec![format!(
                                "upstream_subset '{}' is not defined on upstream_id '{}'",
                                subset_name, upstream_id
                            )],
                        });
                    }
                }
            } else {
                // Namespace-predicated lookup: an upstream in another
                // namespace reports as missing (cross-namespace references
                // are equally forbidden either way).
                match db.get_upstream(namespace, upstream_id).await {
                    Ok(Some(existing)) if existing.api_spec_id.is_some() => {
                        failures.push(ValidationFailure {
                            resource_type: "proxy",
                            id: proxy.id.clone(),
                            errors: vec![format!(
                                "upstream_id '{}' is owned by api_spec '{}' and cannot be referenced as an external upstream; include x-ferrum-upstream with this id in the spec instead",
                                upstream_id,
                                existing.api_spec_id.as_deref().unwrap_or("<unknown>")
                            )],
                        });
                    }
                    Ok(Some(existing)) => {
                        if let Some(subset_name) = proxy.upstream_subset.as_deref() {
                            let subset_exists = existing.subsets.as_ref().is_some_and(|subsets| {
                                subsets.iter().any(|s| s.name == subset_name)
                            });
                            if !subset_exists {
                                failures.push(ValidationFailure {
                                    resource_type: "proxy",
                                    id: proxy.id.clone(),
                                    errors: vec![format!(
                                        "upstream_subset '{}' is not defined on upstream_id '{}'",
                                        subset_name, upstream_id
                                    )],
                                });
                            }
                        }
                    }
                    Ok(None) => failures.push(ValidationFailure {
                        resource_type: "proxy",
                        id: proxy.id.clone(),
                        errors: vec![format!(
                            "upstream_id '{upstream_id}' does not exist in namespace '{namespace}'"
                        )],
                    }),
                    Err(e) => return Err(classify_db_error(e)),
                }
            }
        }

        // HTTP-family route on a process-global proxy frontend it can never be
        // served on (issue #5922). Mirrors Proxy::after_validate in crud.rs.
        if vctx.mode != "cp"
            && let Some(error) = crate::admin::crud::process_global_frontend_conflict(state, proxy)
        {
            failures.push(ValidationFailure {
                resource_type: "proxy",
                id: proxy.id.clone(),
                errors: vec![error],
            });
        }

        if proxy.dispatch_kind.is_stream() {
            // Stream-family: validate the exact post-replacement listener group,
            // reserved-port conflict, and OS-level port availability. Mirrors
            // Proxy::after_validate in crud.rs.
            if let Some(port) = proxy.listen_port {
                // Multiple rows may deliberately share one port when the
                // resulting group is a TLS SNI listener or an L4
                // stream_match listener. Apply the canonical group validator
                // instead of an unconditional uniqueness check.
                let stream_port_validation =
                    validate_stream_port_candidate(db, namespace, proxy).await;
                let shares_existing_stream_port = match stream_port_validation {
                    Ok(shares) => shares,
                    Err(AfterValidateError::BadRequest(errors))
                    | Err(AfterValidateError::Conflict(errors)) => {
                        failures.push(ValidationFailure {
                            resource_type: "proxy",
                            id: proxy.id.clone(),
                            errors,
                        });
                        false
                    }
                    Err(AfterValidateError::Db(error)) => {
                        return Err(classify_db_error(error));
                    }
                    Err(AfterValidateError::Response(_)) => {
                        return Err(ApiSpecError::Internal(
                            "stream-listener candidate validation returned an unexpected response"
                                .to_string(),
                        ));
                    }
                };

                // Reserved gateway ports check (skip in CP mode — CP can't know each
                // DP's reserved ports; matches the Proxy::after_validate guard).
                if vctx.mode != "cp" && vctx.reserved_ports.contains(&port) {
                    failures.push(ValidationFailure {
                        resource_type: "proxy",
                        id: proxy.id.clone(),
                        errors: vec![format!(
                            "listen_port {port} conflicts with a gateway reserved port \
                             (proxy/admin/gRPC listener)"
                        )],
                    });
                }

                // --- Fix 2: OS-level port availability probe ---
                // Mirrors the Proxy::after_validate check in crud.rs.
                // Skip in CP mode — CP can't know each DP's OS bind state.
                // Skip on PUT when neither the port nor the transport changed.
                if vctx.mode != "cp" && failures.is_empty() {
                    let port_changed = existing_proxy.and_then(|p| p.listen_port) != Some(port);
                    let transport_changed = existing_proxy
                        .map(|p| p.dispatch_kind.is_udp() != proxy.dispatch_kind.is_udp())
                        .unwrap_or(false);
                    // Another fleet binds an unserved namespace's listeners
                    // on other hosts, so this host's sockets say nothing about
                    // them (issue #7716; same rule as Proxy::after_validate).
                    let should_probe =
                        (existing_proxy.is_none() || port_changed || transport_changed)
                            && !shares_existing_stream_port
                            && crate::admin::namespace_served_by_local_data_plane(state, namespace);
                    if should_probe
                        && let Err(error) = crate::admin::crud::check_port_available(
                            port,
                            vctx.stream_bind_address,
                            proxy.dispatch_kind.is_udp(),
                        )
                        .await
                    {
                        failures.push(ValidationFailure {
                            resource_type: "proxy",
                            id: proxy.id.clone(),
                            errors: vec![format!(
                                "listen_port {port} is not available on the host: {error}"
                            )],
                        });
                    }
                }
            }
        } else {
            // HTTP-family: validate listen_path + hosts uniqueness.
            // Exclude self when replacing (PUT path passes existing proxy id).
            match db
                .check_listen_path_unique(
                    namespace,
                    proxy.listen_port,
                    proxy.listen_path.as_deref(),
                    &proxy.hosts,
                    existing_proxy_id,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => failures.push(ValidationFailure {
                    resource_type: "proxy",
                    id: proxy.id.clone(),
                    errors: vec![
                        "A proxy with overlapping hosts and listen_path already exists".to_string(),
                    ],
                }),
                Err(e) => return Err(classify_db_error(e)),
            }
        }

        if let Some(name) = proxy.name.as_deref() {
            match db
                .check_proxy_name_unique(namespace, name, existing_proxy_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => failures.push(ValidationFailure {
                    resource_type: "proxy",
                    id: proxy.id.clone(),
                    errors: vec![format!("Proxy name '{}' already exists", name)],
                }),
                Err(e) => return Err(classify_db_error(e)),
            }
        }

        if let Some(ref upstream) = bundle.upstream
            && let Some(ref name) = upstream.name
        {
            // On PUT, exclude the spec's current upstream so a spec that
            // keeps the same upstream name doesn't collide with itself.
            match db
                .check_upstream_name_unique(namespace, name, existing_upstream_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => failures.push(ValidationFailure {
                    resource_type: "upstream",
                    id: upstream.id.clone(),
                    errors: vec![format!("An upstream with name '{}' already exists", name)],
                }),
                Err(e) => return Err(classify_db_error(e)),
            }
        }
    }

    if failures.is_empty() {
        let validation_result = if let Some(put_ctx) = put_ctx.as_ref() {
            crate::admin::crud::validate_plugin_graph_api_spec_replacement_candidate(
                db,
                state,
                namespace,
                put_ctx.spec,
                put_ctx.previous_declared_assoc_ids,
                &bundle.proxy,
                &bundle.plugins,
            )
            .await
        } else {
            crate::admin::crud::validate_plugin_graph_candidates(
                db,
                state,
                namespace,
                std::slice::from_ref(&bundle.proxy),
                &bundle.plugins,
                None,
            )
            .await
        };
        match validation_result {
            Ok(()) => {}
            Err(crate::admin::crud::AfterValidateError::BadRequest(errors)) => {
                failures.push(ValidationFailure {
                    resource_type: "plugin_composition",
                    id: bundle.proxy.id.clone(),
                    errors,
                });
            }
            Err(crate::admin::crud::AfterValidateError::Conflict(errors)) => {
                return Err(ApiSpecError::Conflict(errors.join("; ")));
            }
            Err(crate::admin::crud::AfterValidateError::Db(error)) => {
                return Err(classify_db_error(error));
            }
            Err(crate::admin::crud::AfterValidateError::Response(_)) => {
                return Err(ApiSpecError::Internal(
                    "Plugin-graph candidate validation returned an unexpected response".to_string(),
                ));
            }
        }
    }

    if failures.is_empty() {
        let validation_result = if let Some(put_ctx) = put_ctx.as_ref() {
            crate::admin::crud::validate_transaction_log_schema_api_spec_replacement_candidate(
                db,
                state,
                namespace,
                put_ctx.spec,
                &bundle.plugins,
            )
            .await
        } else if bundle
            .plugins
            .iter()
            .any(crate::plugins::transaction_log_schema::is_enabled_config_graph_participant)
        {
            crate::admin::crud::validate_transaction_log_schema_candidates(
                db,
                state,
                namespace,
                &bundle.plugins,
                None,
            )
            .await
        } else {
            Ok(())
        };
        match validation_result {
            Ok(()) => {}
            Err(
                crate::admin::crud::AfterValidateError::BadRequest(errors)
                | crate::admin::crud::AfterValidateError::Conflict(errors),
            ) => {
                failures.push(ValidationFailure {
                    resource_type: "plugin_graph",
                    id: bundle.proxy.id.clone(),
                    errors,
                });
            }
            Err(crate::admin::crud::AfterValidateError::Db(error)) => {
                return Err(classify_db_error(error));
            }
            Err(crate::admin::crud::AfterValidateError::Response(_)) => {
                return Err(ApiSpecError::Internal(
                    "Transaction-log schema candidate validation returned an unexpected response"
                        .to_string(),
                ));
            }
        }
    }

    if !failures.is_empty() {
        return Err(ApiSpecError::ValidationFailures {
            spec_version: metadata.version.clone(),
            failures,
        });
    }

    Ok(ValidatedBundle { bundle, metadata })
}

fn map_snapshot_gzip_error(e: ExtractError) -> ApiSpecError {
    match e {
        e @ ExtractError::SchemaTooLarge { .. } => ApiSpecError::Extract(e),
        other => ApiSpecError::Internal(format!("external_ref_snapshot compress failed: {other}")),
    }
}

/// Build an `ApiSpec` row from body bytes, metadata, and bundle.
fn build_spec_row(
    id: String,
    proxy_id: String,
    namespace: String,
    body: &[u8],
    metadata: &crate::admin::api_specs::SpecMetadata,
    bundle: &crate::admin::api_specs::ExtractedBundle,
) -> Result<ApiSpec, ApiSpecError> {
    build_spec_row_with_snapshot_limits(
        id,
        proxy_id,
        namespace,
        body,
        metadata,
        bundle,
        crate::admin::api_specs::external_refs::MAX_EXTERNAL_REF_SNAPSHOT_DECOMPRESSED_BYTES,
        crate::admin::api_specs::external_refs::MAX_EXTERNAL_REF_SNAPSHOT_COMPRESSED_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_spec_row_with_snapshot_limits(
    id: String,
    proxy_id: String,
    namespace: String,
    body: &[u8],
    metadata: &crate::admin::api_specs::SpecMetadata,
    bundle: &crate::admin::api_specs::ExtractedBundle,
    max_snapshot_decompressed: usize,
    max_snapshot_compressed: usize,
) -> Result<ApiSpec, ApiSpecError> {
    let spec_content = spec_codec::compress_gzip(body)
        .map_err(|e| ApiSpecError::Internal(format!("gzip compress failed: {e}")))?;
    let content_hash = spec_codec::sha256_hex(body);
    let resource_hash = crate::config::store_policy::store_canonical_resource_hash(bundle)
        .map_err(|e| ApiSpecError::Internal(format!("resource hash failed: {e}")))?;
    let (external_ref_snapshot, external_ref_digest) = match &metadata.external_ref_snapshot {
        Some(snapshot) => {
            let bytes = snapshot
                .gzip_bytes_with_limits(max_snapshot_decompressed, max_snapshot_compressed)
                .map_err(map_snapshot_gzip_error)?;
            (Some(bytes), Some(snapshot.snapshot_digest.clone()))
        }
        None => (None, None),
    };
    let now = UtcTimestamp::now();
    Ok(ApiSpec {
        id,
        namespace,
        proxy_id,
        spec_version: metadata.version.clone(),
        spec_format: metadata.format,
        spec_content,
        content_encoding: "gzip".to_string(),
        uncompressed_size: body.len() as u64,
        content_hash,
        title: metadata.title.clone(),
        info_version: metadata.info_version.clone(),
        description: metadata.description.clone(),
        contact_name: metadata.contact_name.clone(),
        contact_email: metadata.contact_email.clone(),
        license_name: metadata.license_name.clone(),
        license_identifier: metadata.license_identifier.clone(),
        tags: metadata.tags.clone(),
        server_urls: metadata.server_urls.clone(),
        operation_count: metadata.operation_count,
        resource_hash,
        external_ref_snapshot,
        external_ref_digest,
        created_at: now,
        updated_at: now,
    })
}

/// Offload gzip compression, SHA-256, and canonical bundle hashing onto the
/// blocking pool so large spec uploads (up to 25 MiB) never stall Tokio worker
/// threads.
async fn build_spec_row_async(
    id: String,
    proxy_id: String,
    namespace: String,
    body: Vec<u8>,
    metadata: crate::admin::api_specs::SpecMetadata,
    bundle: crate::admin::api_specs::ExtractedBundle,
) -> Result<(ApiSpec, crate::admin::api_specs::ExtractedBundle), ApiSpecError> {
    let permit = Arc::clone(&crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS)
        .acquire_owned()
        .await
        .map_err(|_| {
            ApiSpecError::AdmissionUnavailable("spec codec admission unavailable".to_string())
        })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let spec = build_spec_row(id, proxy_id, namespace, &body, &metadata, &bundle)?;
        Ok((spec, bundle))
    })
    .await
    .map_err(|_| ApiSpecError::Internal("spec row build worker failed".to_string()))?
}

// ---------------------------------------------------------------------------
// Helper: build spec-fetch response with ETag + content negotiation
// ---------------------------------------------------------------------------

fn spec_representation_etag(
    content_hash: &str,
    stored_format: SpecFormat,
    target_format: SpecFormat,
) -> String {
    let fmt_suffix = match target_format {
        SpecFormat::Json => "json",
        SpecFormat::Yaml => "yaml",
    };
    let stored_suffix = match stored_format {
        SpecFormat::Json => "json",
        SpecFormat::Yaml => "yaml",
    };
    // Verbatim stored-format responses keep the canonical `"<hash>-<fmt>"` tag;
    // converted representations include the stored format and conversion tag so
    // resubmitting identical bytes under a different Content-Type cannot yield
    // a false 304 when conversion changes the serialized bytes.
    if target_format == stored_format {
        format!("\"{content_hash}-{fmt_suffix}\"")
    } else {
        format!("\"{content_hash}-{fmt_suffix}-from-{stored_suffix}-v1\"")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfNoneMatchOutcome {
    NoMatch,
    MatchedExactTag,
    MatchedWildcard,
}

fn evaluate_if_none_match(request_headers: &hyper::HeaderMap, etag: &str) -> IfNoneMatchOutcome {
    let mut matched_wildcard = false;
    for inm in request_headers
        .get_all("if-none-match")
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        let trimmed = inm.trim();
        if trimmed == "*" {
            matched_wildcard = true;
            continue;
        }
        for entry in trimmed.split(',') {
            let entry = entry.trim();
            let tag = entry.strip_prefix("W/").unwrap_or(entry);
            if tag == etag {
                return IfNoneMatchOutcome::MatchedExactTag;
            }
        }
    }
    if matched_wildcard {
        IfNoneMatchOutcome::MatchedWildcard
    } else {
        IfNoneMatchOutcome::NoMatch
    }
}

fn can_fast_path_not_modified(
    outcome: IfNoneMatchOutcome,
    stored_format: SpecFormat,
    target_format: SpecFormat,
    uncompressed_size: u64,
    max_decompress_bytes: usize,
) -> bool {
    match outcome {
        IfNoneMatchOutcome::NoMatch => false,
        IfNoneMatchOutcome::MatchedExactTag => true,
        // `If-None-Match: *` may only short-circuit before decoding when the
        // selected representation is verbatim and within the decompression cap;
        // cross-format conversions (or oversized rows) must validate that the
        // converted output fits under `max_decompress_bytes` so `GET` with `*`
        // never returns `304` for a representation that would return `500`.
        IfNoneMatchOutcome::MatchedWildcard => {
            target_format == stored_format && uncompressed_size <= max_decompress_bytes as u64
        }
    }
}

fn not_modified_response(etag: &str) -> Response<Full<Bytes>> {
    crate::admin::with_admin_security_headers(Response::builder())
        .status(StatusCode::NOT_MODIFIED)
        .header("ETag", etag)
        .header("Vary", "Accept")
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| crate::admin::admin_builder_failure_response())
}

enum SpecReadPreflight {
    Respond(Response<Full<Bytes>>),
    Proceed(Option<crate::admin::ResponseBodyBudgetReservation>),
}

fn not_acceptable_spec_response() -> Response<Full<Bytes>> {
    json_resp(
        StatusCode::NOT_ACCEPTABLE,
        &json!({
            "error": "No supported representation has a positive effective quality for the requested Accept header"
        }),
    )
}

fn preflight_spec_read_from_meta(
    meta: &crate::config::db_backend::ApiSpecConditionalMeta,
    request_headers: &hyper::HeaderMap,
    check_if_none_match: bool,
    max_decompress_bytes: usize,
    response_budget: Option<&crate::admin::AdminConnResponseBudget>,
) -> SpecReadPreflight {
    let Some(target_fmt) = negotiate_accept_or_406(request_headers, meta.spec_format) else {
        return SpecReadPreflight::Respond(not_acceptable_spec_response());
    };
    if check_if_none_match {
        let etag = spec_representation_etag(&meta.content_hash, meta.spec_format, target_fmt);
        let outcome = evaluate_if_none_match(request_headers, &etag);
        if can_fast_path_not_modified(
            outcome,
            meta.spec_format,
            target_fmt,
            meta.uncompressed_size,
            max_decompress_bytes,
        ) {
            return SpecReadPreflight::Respond(not_modified_response(&etag));
        }
    }
    // Fail closed with 500 before checking connection budget if the stored row
    // already exceeds the decompression ceiling, so neither unconditional GET
    // nor `If-None-Match: *` ever returns a misleading retryable `503` for a
    // permanently oversized stored document.
    if meta.uncompressed_size > max_decompress_bytes as u64 {
        return SpecReadPreflight::Respond(json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": "spec content corrupt or oversized"}),
        ));
    }
    let Some(budget) = response_budget else {
        return SpecReadPreflight::Proceed(None);
    };
    // Atomically reserve the expected response size BEFORE acquiring one of the
    // four global read codec slots so concurrent requests on this connection
    // cannot race past the check against the same capacity.
    let expected_bytes = if meta.uncompressed_size > 0 {
        match usize::try_from(meta.uncompressed_size) {
            Ok(bytes) => bytes,
            Err(_) => {
                return SpecReadPreflight::Respond(json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "spec content corrupt or oversized"}),
                ));
            }
        }
    } else {
        1
    };
    match budget.try_reserve_bytes(expected_bytes) {
        Some(reservation) => SpecReadPreflight::Proceed(Some(reservation)),
        None => SpecReadPreflight::Respond(spec_response_budget_unavailable_response()),
    }
}

fn spec_response_budget_unavailable_response() -> Response<Full<Bytes>> {
    crate::admin::with_admin_security_headers(Response::builder())
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("Content-Type", "application/json")
        .header("Retry-After", "1")
        .body(Full::new(Bytes::from(
            r#"{"error":"Too many buffered spec responses in flight on this connection"}"#,
        )))
        .unwrap_or_else(|_| crate::admin::admin_builder_failure_response())
}

/// Build a spec-content response with content negotiation, ETag handling,
/// bounded decompression/conversion, and per-connection response budgeting.
///
/// `max_decompress_bytes` is the upper bound on decompressed and converted
/// output bytes, guarding against corrupt or adversarially inflated DB rows.
/// Callers should pass `max_spec_decompress_bytes(admin_spec_max_body_size_mib)`.
async fn spec_content_response_async(
    spec: ApiSpec,
    request_headers: &hyper::HeaderMap,
    max_decompress_bytes: usize,
    read_permit: tokio::sync::OwnedSemaphorePermit,
    mut budget_reservation: Option<crate::admin::ResponseBodyBudgetReservation>,
) -> Response<Full<Bytes>> {
    // Content negotiation FIRST — the ETag must be representation-specific so
    // a cached YAML ETag does not produce a false 304 when the client requests
    // JSON (or vice-versa).
    let target_fmt = match negotiate_accept_or_406(request_headers, spec.spec_format) {
        Some(fmt) => fmt,
        None => return not_acceptable_spec_response(),
    };

    let etag = spec_representation_etag(&spec.content_hash, spec.spec_format, target_fmt);

    // If-None-Match check (RFC 9110 §13.1.2: comma-separated list across all
    // header lines, W/ prefix). Wildcard `*` on cross-format conversions (or
    // oversized rows) defers `304` until bounded decode/conversion succeeds.
    let inm_outcome = evaluate_if_none_match(request_headers, &etag);
    if can_fast_path_not_modified(
        inm_outcome,
        spec.spec_format,
        target_fmt,
        spec.uncompressed_size,
        max_decompress_bytes,
    ) {
        return not_modified_response(&etag);
    }

    // Re-check size cap and grow the connection budget reservation BEFORE
    // decoding in case a concurrent `PUT /api-specs/{id}` replaced a small
    // spec with a larger one between metadata preflight and content fetch.
    if spec.uncompressed_size > max_decompress_bytes as u64 {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": "spec content corrupt or oversized"}),
        );
    }
    if let Some(reservation) = budget_reservation.as_mut()
        && spec.uncompressed_size > 0
        && !usize::try_from(spec.uncompressed_size)
            .ok()
            .is_some_and(|bytes| reservation.try_grow_to_bytes(bytes))
    {
        return spec_response_budget_unavailable_response();
    }

    // Offload gzip decompression + optional YAML/JSON conversion to the
    // blocking pool while holding both the pre-acquired read codec permit AND
    // the connection budget reservation so an HTTP/2 stream reset mid-decode
    // cannot release the connection budget while the blocking decode is still
    // running. The codec permit is released as soon as the codec phase finishes
    // (never held across network transmission), while the budget reservation is
    // returned and adjusted to the exact response length for `GuardedAdminBody`.
    enum SpecDecodeError {
        BudgetExceeded,
        Internal(String),
    }

    let spec_id = spec.id;
    let stored_format = spec.spec_format;
    let compressed = spec.spec_content;
    let same_format = target_fmt == stored_format;
    let converted = tokio::task::spawn_blocking(move || {
        let _permit = read_permit;
        let format_conversion_error = |e: String| {
            tracing::error!(
                "format conversion ({:?} → {:?}) failed for spec {}: {}",
                stored_format,
                target_fmt,
                spec_id,
                e
            );
            let stored_fmt_str = content_type_for_format(stored_format);
            let accepted_fmt_str = content_type_for_format(target_fmt);
            SpecDecodeError::Internal(format!(
                "Cannot convert stored {} to requested {}; \
                 the stored document may be malformed or exceeds the size limit — \
                 try retrieving in the original format ({}) instead",
                stored_fmt_str, accepted_fmt_str, stored_fmt_str
            ))
        };
        let decompressed = {
            let mut writer = LimitedWriter::new(max_decompress_bytes, budget_reservation.as_mut());
            match spec_codec::decompress_gzip_capped_to_writer(
                &compressed,
                max_decompress_bytes,
                &mut writer,
            ) {
                Ok(()) if writer.budget_exceeded => {
                    if same_format {
                        Err(SpecDecodeError::BudgetExceeded)
                    } else {
                        // Source buffering exhausted the connection budget on a
                        // cross-format read. Validate parsing and converted
                        // output size via a capped streaming reader + counting
                        // sink so malformed source or >cap output still fails
                        // closed with 500 (including for `If-None-Match: *`).
                        match validate_cross_format_after_source_budget_exhaustion(
                            compressed,
                            stored_format,
                            target_fmt,
                            max_decompress_bytes,
                        ) {
                            Ok(()) => Err(SpecDecodeError::BudgetExceeded),
                            Err(e) => Err(format_conversion_error(e)),
                        }
                    }
                }
                Ok(()) => Ok(writer.into_parts(same_format)),
                Err(e) => {
                    tracing::error!(
                        "decompress_gzip_capped_to_writer failed for spec {} (cap={} bytes): {}",
                        spec_id,
                        max_decompress_bytes,
                        e
                    );
                    Err(SpecDecodeError::Internal(
                        "spec content corrupt or oversized".to_string(),
                    ))
                }
            }
        };
        let result = decompressed.and_then(|(chunks, total_len, total_cap)| {
            if same_format {
                Ok((
                    chunks,
                    total_len,
                    total_cap,
                    content_type_for_format(stored_format),
                ))
            } else {
                convert_format_capped_with_budget(
                    chunks,
                    total_len,
                    stored_format,
                    target_fmt,
                    max_decompress_bytes,
                    budget_reservation.as_mut(),
                )
                .map(|(out_chunks, out_len, out_cap)| {
                    (
                        out_chunks,
                        out_len,
                        out_cap,
                        content_type_for_format(target_fmt),
                    )
                })
                .map_err(|err| match err {
                    ConvertFormatError::BudgetExceeded => SpecDecodeError::BudgetExceeded,
                    ConvertFormatError::Format(e) => format_conversion_error(e),
                })
            }
        });
        (result, budget_reservation)
    })
    .await;

    // Bind `budget_reservation` BEFORE `chunks` so reverse-order drops always
    // free buffered response chunks before returning capacity permits to the
    // connection semaphore.
    let (budget_reservation, chunks, len, total_cap, ct) = match converted {
        Ok((Ok((chunks, len, total_cap, ct)), reservation)) => {
            (reservation, chunks, len, total_cap, ct)
        }
        Ok((Err(SpecDecodeError::BudgetExceeded), _reservation)) => {
            return spec_response_budget_unavailable_response();
        }
        Ok((Err(SpecDecodeError::Internal(message)), _reservation)) => {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": message}),
            );
        }
        Err(_) => {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "spec decompression worker failed"}),
            );
        }
    };

    if inm_outcome == IfNoneMatchOutcome::MatchedWildcard {
        drop(chunks);
        drop(budget_reservation);
        return not_modified_response(&etag);
    }

    if let Some(mut reservation) = budget_reservation {
        let accounted_bytes = total_cap.max(len);
        if !reservation.try_grow_to_bytes(accounted_bytes) {
            drop(chunks);
            drop(reservation);
            return spec_response_budget_unavailable_response();
        }
        let Some(permit) = reservation.adjust_to_bytes(accounted_bytes) else {
            drop(chunks);
            return spec_response_budget_unavailable_response();
        };
        match crate::admin::with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", ct)
            .header("Content-Length", len.to_string())
            .header("ETag", &etag)
            .header("Vary", "Accept")
            .body(Full::new(Bytes::new()))
        {
            Ok(mut response) => {
                response
                    .extensions_mut()
                    .insert(crate::admin::BudgetedResponseBody::from_chunks(
                        chunks, permit,
                    ));
                return response;
            }
            Err(_) => {
                drop(chunks);
                drop(permit);
                return crate::admin::admin_builder_failure_response();
            }
        }
    }

    let body_bytes = flatten_chunks(chunks, len);
    crate::admin::with_admin_security_headers(Response::builder())
        .status(StatusCode::OK)
        .header("Content-Type", ct)
        .header("Content-Length", len.to_string())
        .header("ETag", &etag)
        .header("Vary", "Accept")
        .body(Full::new(Bytes::from(body_bytes)))
        .unwrap_or_else(|_| crate::admin::admin_builder_failure_response())
}

/// End-to-end test helper exercising [`spec_content_response_async`] with both
/// `max_decompress_bytes` and per-connection budget active simultaneously,
/// verifying:
/// - understated-size gzip decode hitting BOTH budget and cap fails closed with `500`,
/// - understated-size gzip decode hitting only budget returns `503` + `Retry-After: 1`,
/// - cross-format `If-None-Match: *` hitting BOTH budget and cap returns `500`,
/// - cross-format `If-None-Match: *` hitting only budget returns `503` + `Retry-After: 1`,
/// - cross-format `If-None-Match: *` fitting both returns `304` and releases budget,
/// - multi-chunk `> 64 KiB` YAML->JSON conversion streams valid `<= 64 KiB` chunks
///   through `BudgetedResponseBody` and releases budget on drop, and
/// - `Accept: application/json;q=0` returns `406` with aligned error wording while
///   `Accept: application/json;q=0, application/yaml;q=0.5` succeeds with `200`.
pub(crate) async fn exercise_spec_content_response_limits_for_test() -> Result<(), &'static str> {
    use http_body_util::BodyExt;

    let make_spec =
        |raw: &[u8], fmt: SpecFormat, reported_size: u64| -> Result<ApiSpec, &'static str> {
            let compressed = spec_codec::compress_gzip(raw).map_err(|_| "gzip compress failed")?;
            let now = UtcTimestamp::now();
            Ok(ApiSpec {
                id: "spec-limit-test".to_string(),
                namespace: "ferrum".to_string(),
                proxy_id: "proxy-limit-test".to_string(),
                spec_version: "3.1.0".to_string(),
                spec_format: fmt,
                spec_content: compressed,
                content_encoding: "gzip".to_string(),
                uncompressed_size: reported_size,
                content_hash: spec_codec::sha256_hex(raw),
                title: Some("Limit Test".to_string()),
                info_version: Some("1.0.0".to_string()),
                description: None,
                contact_name: None,
                contact_email: None,
                license_name: None,
                license_identifier: None,
                tags: Vec::new(),
                server_urls: Vec::new(),
                operation_count: 0,
                resource_hash: String::new(),
                external_ref_snapshot: None,
                external_ref_digest: None,
                created_at: now,
                updated_at: now,
            })
        };

    let make_headers = |accept: &str, inm: Option<&str>| -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        if let Ok(v) = crate::util::http_headers::header_value_from_text(accept) {
            h.insert(hyper::header::ACCEPT, v);
        }
        if let Some(inm) = inm
            && let Ok(v) = crate::util::http_headers::header_value_from_text(inm)
        {
            h.insert(hyper::header::IF_NONE_MATCH, v);
        }
        h
    };

    let local_slots = Arc::new(Semaphore::new(4));

    // Scenarios A & B: ~20 KiB JSON with understated DB size metadata (1 KiB)
    // and only 4 KiB remaining connection budget.
    let large_json = format!(
        r#"{{"openapi":"3.1.0","info":{{"title":"{}","version":"1.0.0"}},"paths":{{}}}}"#,
        "a".repeat(20 * 1024)
    );
    {
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(large_json.as_bytes(), SpecFormat::Json, 1024)?,
            &make_headers("application/json", None),
            12 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err("understated gzip decode exceeding both budget and cap must return 500");
        }
    }
    {
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(large_json.as_bytes(), SpecFormat::Json, 1024)?,
            &make_headers("application/json", None),
            64 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
            return Err("understated gzip decode within cap exceeding budget must return 503");
        }
        if resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            != Some("1")
        {
            return Err("503 response missing Retry-After: 1");
        }
    }

    // Scenarios C, D, E: ~8.1 KiB JSON that expands to ~16.1 KiB YAML under
    // cross-format `If-None-Match: *`.
    let arr = format!("[{}]", vec!["0"; 4000].join(","));
    let expanding_json = format!(
        r#"{{"openapi":"3.1.0","info":{{"title":"t","version":"1.0.0"}},"paths":{{}},"x-data":{arr}}}"#
    );
    let expanding_len = expanding_json.len() as u64;
    {
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(54 * 1024)
            .ok_or("failed to hold 54 KiB")?;
        let res = budget
            .try_reserve_bytes(expanding_json.len())
            .ok_or("failed to reserve expanding JSON input")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(expanding_json.as_bytes(), SpecFormat::Json, expanding_len)?,
            &make_headers("application/yaml", Some("*")),
            12 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err(
                "cross-format If-None-Match: * exceeding both budget and cap must return 500",
            );
        }
    }
    {
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(54 * 1024)
            .ok_or("failed to hold 54 KiB")?;
        let res = budget
            .try_reserve_bytes(expanding_json.len())
            .ok_or("failed to reserve expanding JSON input")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(expanding_json.as_bytes(), SpecFormat::Json, expanding_len)?,
            &make_headers("application/yaml", Some("*")),
            32 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
            return Err(
                "cross-format If-None-Match: * exceeding budget within cap must return 503",
            );
        }
        if resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            != Some("1")
        {
            return Err("cross-format 503 response missing Retry-After: 1");
        }
    }
    {
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let res = budget
            .try_reserve_bytes(expanding_json.len())
            .ok_or("failed to reserve expanding JSON input")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(expanding_json.as_bytes(), SpecFormat::Json, expanding_len)?,
            &make_headers("application/yaml", Some("*")),
            32 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::NOT_MODIFIED {
            return Err("cross-format If-None-Match: * fitting budget and cap must return 304");
        }
        if budget.available_kib() != 64 {
            return Err("304 response must release full connection budget");
        }
    }

    // Scenario C2: Source-buffer exhaustion during gzip decode on cross-format
    // `If-None-Match: *` must still detect malformed source or >cap converted
    // output (`500`) via streaming validation rather than masking them as `503`.
    {
        let malformed_json = format!(r#"{{"openapi":"3.1.0","broken":"{}"#, "z".repeat(20 * 1024));
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(malformed_json.as_bytes(), SpecFormat::Json, 1024)?,
            &make_headers("application/yaml", Some("*")),
            64 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err("source-buffer exhaustion on malformed cross-format spec must return 500");
        }
    }
    {
        // ~10.1 KiB valid JSON expanding to ~20.1 KiB YAML, with understated
        // metadata (1 KiB) so source decode itself exhausts the 4 KiB budget.
        let arr5k = format!("[{}]", vec!["0"; 5000].join(","));
        let source_exhaust_json = format!(
            r#"{{"openapi":"3.1.0","info":{{"title":"t","version":"1.0.0"}},"paths":{{}},"x-data":{arr5k}}}"#
        );
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_500 = spec_content_response_async(
            make_spec(source_exhaust_json.as_bytes(), SpecFormat::Json, 1024)?,
            &make_headers("application/yaml", Some("*")),
            16 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp_500.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err(
                "source-buffer exhaustion with oversized converted output must still return 500",
            );
        }

        let res_503 = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB for 503 check")?;
        let permit_503 = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_503 = spec_content_response_async(
            make_spec(source_exhaust_json.as_bytes(), SpecFormat::Json, 1024)?,
            &make_headers("application/yaml", Some("*")),
            64 * 1024,
            permit_503,
            Some(res_503),
        )
        .await;
        if resp_503.status() != StatusCode::SERVICE_UNAVAILABLE {
            return Err("source-buffer exhaustion with valid in-cap conversion must return 503");
        }
        if resp_503
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            != Some("1")
        {
            return Err("source-exhaustion 503 response missing Retry-After: 1");
        }
    }
    // Scenario C2 (YAML->JSON): exercise `parse_yaml_to_json_reader` over
    // `CappedGzipReader` when source buffering exhausts the connection budget.
    {
        let malformed_yaml = format!(
            "openapi: \"3.1.0\"\nbroken: [unterminated\n# {}\n",
            "z".repeat(20 * 1024)
        );
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(malformed_yaml.as_bytes(), SpecFormat::Yaml, 1024)?,
            &make_headers("application/json", Some("*")),
            64 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err("source-buffer exhaustion on malformed YAML->JSON spec must return 500");
        }
    }
    {
        // ~9.6 KiB valid YAML whose backslashes double in JSON (~18.6 KiB),
        // with understated metadata (1 KiB) so source decode exhausts the 4 KiB
        // connection budget before conversion runs.
        let mut expanding_yaml = String::from(
            "openapi: \"3.1.0\"\ninfo:\n  title: \"y2j\"\n  version: \"1.0.0\"\npaths: {}\nx-esc: |\n",
        );
        let bs_line = format!("  {}\n", "\\".repeat(78));
        for _ in 0..120 {
            expanding_yaml.push_str(&bs_line);
        }
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let _held = budget
            .try_acquire_bytes(60 * 1024)
            .ok_or("failed to hold 60 KiB")?;
        let res_500 = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB for YAML->JSON 500 check")?;
        let permit_500 = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_500 = spec_content_response_async(
            make_spec(expanding_yaml.as_bytes(), SpecFormat::Yaml, 1024)?,
            &make_headers("application/json", Some("*")),
            12 * 1024,
            permit_500,
            Some(res_500),
        )
        .await;
        if resp_500.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err(
                "YAML->JSON source-buffer exhaustion with oversized output must return 500",
            );
        }

        let res_503 = budget
            .try_reserve_bytes(1024)
            .ok_or("failed to reserve 1 KiB for YAML->JSON 503 check")?;
        let permit_503 = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_503 = spec_content_response_async(
            make_spec(expanding_yaml.as_bytes(), SpecFormat::Yaml, 1024)?,
            &make_headers("application/json", Some("*")),
            64 * 1024,
            permit_503,
            Some(res_503),
        )
        .await;
        if resp_503.status() != StatusCode::SERVICE_UNAVAILABLE {
            return Err(
                "YAML->JSON source-buffer exhaustion with valid in-cap output must return 503",
            );
        }
        if resp_503
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            != Some("1")
        {
            return Err("YAML->JSON source-exhaustion 503 response missing Retry-After: 1");
        }
    }

    // Node-bounded JSON deserialization rejects wide documents mid-parse
    // identically across both slice and reader entry points.
    {
        let sample = br#"[0,1,2,3,4]"#;
        if parse_json_slice_bounded(sample, 4).is_ok()
            || parse_json_reader_bounded(std::io::Cursor::new(sample), 4).is_ok()
        {
            return Err("bounded JSON parser failed to reject document exceeding max_nodes");
        }
        if parse_json_slice_bounded(sample, 6).is_err()
            || parse_json_reader_bounded(std::io::Cursor::new(sample), 6).is_err()
        {
            return Err("bounded JSON parser rejected valid document within max_nodes");
        }
        if parse_json_slice_bounded(br#"{} trailing"#, 10).is_ok()
            || parse_json_reader_bounded(std::io::Cursor::new(br#"{} trailing"#), 10).is_ok()
        {
            return Err("bounded JSON parser failed to reject trailing tokens");
        }
        check_json_duplicate_member_limit_parity_for_test()?;
        crate::admin::api_specs::external_refs::check_external_json_duplicate_member_limit_for_test(
        )?;

        // End-to-end `build_spec_row` mapping: when an extracted spec's
        // external-ref snapshot exceeds its compressed gzip cap during row
        // construction, `build_spec_row_with_snapshot_limits` must preserve
        // `ExtractError::SchemaTooLarge` so `error_response` returns HTTP 422
        // with `code: "SchemaTooLarge"` rather than HTTP 500.
        let ext_spec_body = br#"{
            "openapi": "3.1.0",
            "info": {"title": "ext-cap-test", "version": "1.0.0"},
            "x-ferrum-proxy": {"id": "ext-cap-proxy", "backend_host": "api.example.com", "backend_port": 443},
            "x-ferrum-external-refs": {
                "enabled": true,
                "document_base": "https://schemas.example.com/root.json",
                "allowed_origins": ["https://schemas.example.com"]
            },
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "common.json#/components/schemas/Item"}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}}
                    }
                }
            }
        }"#;
        let process_policy = crate::admin::api_specs::ExternalRefProcessPolicy {
            enabled: true,
            allowed_origins: vec!["https://schemas.example.com:443".to_string()],
            ..crate::admin::api_specs::ExternalRefProcessPolicy::default()
        };
        let mut loader = crate::admin::api_specs::MapExternalDocumentLoader::default();
        loader.docs.insert(
            "https://schemas.example.com/common.json".to_string(),
            br#"{"components":{"schemas":{"Item":{"type":"object","properties":{"id":{"type":"string"}}}}}}"#.to_vec(),
        );
        let (ext_bundle, ext_metadata) = extract_with_external_refs(
            ext_spec_body,
            Some(SpecFormat::Json),
            "default",
            &process_policy,
            &loader,
        )
        .map_err(|_| "failed to extract external-ref spec fixture for build_spec_row cap test")?;
        let build_err = build_spec_row_with_snapshot_limits(
            "ext-cap-spec".to_string(),
            ext_bundle.proxy.id.clone(),
            "default".to_string(),
            ext_spec_body,
            &ext_metadata,
            &ext_bundle,
            crate::admin::api_specs::external_refs::MAX_EXTERNAL_REF_SNAPSHOT_DECOMPRESSED_BYTES,
            16,
        )
        .err()
        .ok_or("build_spec_row_with_snapshot_limits unexpectedly succeeded under 16-byte compressed cap")?;
        let resp_422 = error_response(build_err);
        if resp_422.status() != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(
                "build_spec_row compressed snapshot SchemaTooLarge did not map to HTTP 422",
            );
        }
        let body_422 = resp_422
            .into_body()
            .collect()
            .await
            .map_err(|_| "failed collecting 422 SchemaTooLarge body")?
            .to_bytes();
        let parsed_422: Value = serde_json::from_slice(&body_422)
            .map_err(|_| "422 SchemaTooLarge body was not valid JSON")?;
        if parsed_422.get("code").and_then(Value::as_str) != Some("SchemaTooLarge") {
            return Err("422 response body did not carry code=SchemaTooLarge");
        }
    }

    // Scenario F: multi-chunk (> 64 KiB) YAML->JSON conversion streams through
    // `parse_yaml_to_json_chunks` and `BudgetedResponseBody`, preserving the
    // full unique scalar payload across every chunk boundary.
    {
        let mut big_yaml = String::from(
            "openapi: \"3.1.0\"\ninfo:\n  title: \"chunked-yaml\"\n  version: \"1.0.0\"\npaths: {}\nx-pad: |\n",
        );
        let mut expected_pad = String::new();
        for i in 0..1200usize {
            let line = format!("line-{i:04}-{}\n", "b".repeat(54));
            big_yaml.push_str("  ");
            big_yaml.push_str(&line);
            expected_pad.push_str(&line);
        }
        let budget = crate::admin::AdminConnResponseBudget::new(256);
        let res = budget
            .try_reserve_bytes(big_yaml.len())
            .ok_or("failed to reserve big YAML")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            make_spec(big_yaml.as_bytes(), SpecFormat::Yaml, big_yaml.len() as u64)?,
            &make_headers("application/json", None),
            256 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::OK {
            return Err("multi-chunk YAML->JSON conversion must succeed with 200");
        }
        let budgeted = resp
            .extensions()
            .get::<crate::admin::BudgetedResponseBody>()
            .ok_or("budgeted 200 response missing BudgetedResponseBody extension")?;
        if budgeted.chunks().len() < 2 {
            return Err("expected >= 2 independent chunks for >64 KiB JSON response");
        }
        if budgeted
            .chunks()
            .iter()
            .any(|c| c.len() > crate::admin::BUDGETED_BODY_CHUNK_BYTES)
        {
            return Err("BudgetedResponseBody chunk exceeded BUDGETED_BODY_CHUNK_BYTES");
        }
        let expected_cl = budgeted.total_len().to_string();
        if resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            != Some(expected_cl.as_str())
        {
            return Err("Content-Length did not match BudgetedResponseBody total_len");
        }
        let mut assembled = Vec::with_capacity(budgeted.total_len());
        for chunk in budgeted.chunks() {
            assembled.extend_from_slice(chunk);
        }
        let parsed: Value = serde_json::from_slice(&assembled)
            .map_err(|_| "multi-chunk YAML->JSON output was not valid JSON")?;
        if parsed
            .get("info")
            .and_then(|i| i.get("title"))
            .and_then(Value::as_str)
            != Some("chunked-yaml")
        {
            return Err("multi-chunk YAML->JSON output had unexpected title");
        }
        if parsed.get("x-pad").and_then(Value::as_str) != Some(expected_pad.as_str()) {
            return Err("multi-chunk YAML->JSON scalar diverged across chunk boundaries");
        }
        drop(resp);
        if budget.available_kib() != 256 {
            return Err("dropping budgeted 200 response did not release full budget");
        }
    }

    // Scenario G: `Accept: application/json;q=0` returns 406 with accurate
    // wording, while adding a positively weighted YAML range succeeds.
    {
        let small_json =
            br#"{"openapi":"3.1.0","info":{"title":"q0","version":"1.0.0"},"paths":{}}"#;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_406 = spec_content_response_async(
            make_spec(small_json, SpecFormat::Json, small_json.len() as u64)?,
            &make_headers("application/json;q=0", None),
            64 * 1024,
            permit,
            None,
        )
        .await;
        if resp_406.status() != StatusCode::NOT_ACCEPTABLE {
            return Err("Accept: application/json;q=0 must return 406");
        }
        let body_406 = resp_406
            .into_body()
            .collect()
            .await
            .map_err(|_| "failed collecting 406 body")?
            .to_bytes();
        let body_str = std::str::from_utf8(&body_406).map_err(|_| "406 body not utf8")?;
        if !body_str.contains(
            "No supported representation has a positive effective quality for the requested Accept header",
        ) {
            return Err("406 error text did not match aligned specification wording");
        }

        let permit_200 = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp_200 = spec_content_response_async(
            make_spec(small_json, SpecFormat::Json, small_json.len() as u64)?,
            &make_headers("application/json;q=0, application/yaml;q=0.5", None),
            64 * 1024,
            permit_200,
            None,
        )
        .await;
        if resp_200.status() != StatusCode::OK {
            return Err("Accept with q=0 JSON and positive YAML must succeed with 200");
        }
        if resp_200
            .headers()
            .get("Content-Type")
            .and_then(|v| v.to_str().ok())
            != Some("application/yaml")
        {
            return Err("positive YAML match did not return application/yaml");
        }
    }

    // Scenario H: If Response::builder() fails (e.g. corrupt stored content_hash
    // containing CRLF producing an invalid ETag header), return the fallback 500
    // WITHOUT attaching `BudgetedResponseBody` and release the connection budget.
    {
        let small_json =
            br#"{"openapi":"3.1.0","info":{"title":"bad-etag","version":"1.0.0"},"paths":{}}"#;
        let mut corrupt_spec = make_spec(small_json, SpecFormat::Json, small_json.len() as u64)?;
        corrupt_spec.content_hash = "corrupt\r\nhash".to_string();
        let budget = crate::admin::AdminConnResponseBudget::new(64);
        let res = budget
            .try_reserve_bytes(small_json.len())
            .ok_or("failed to reserve small JSON")?;
        let permit = Arc::clone(&local_slots)
            .try_acquire_owned()
            .map_err(|_| "failed to acquire test codec permit")?;
        let resp = spec_content_response_async(
            corrupt_spec,
            &make_headers("application/json", None),
            64 * 1024,
            permit,
            Some(res),
        )
        .await;
        if resp.status() != StatusCode::INTERNAL_SERVER_ERROR {
            return Err("invalid ETag builder error must return 500");
        }
        if resp
            .extensions()
            .get::<crate::admin::BudgetedResponseBody>()
            .is_some()
        {
            return Err("builder-fallback 500 must not carry BudgetedResponseBody");
        }
        if budget.available_kib() != 64 {
            return Err("builder-fallback 500 must release full connection budget");
        }
    }

    Ok(())
}

/// Test helper verifying that `If-None-Match: *` does not short-circuit `304`
/// for cross-format conversions (preserving `500` parity when conversion fails
/// or exceeds the output cap) while preflight reserves or rejects budget
/// atomically before codec admission.
pub(crate) fn check_spec_read_preflight_for_test(
    stored_format: SpecFormat,
    uncompressed_size: u64,
    max_decompress_bytes: usize,
    accept: &str,
    if_none_match: Option<&str>,
    budget_capacity_kib: u32,
    already_held_bytes: usize,
) -> (Option<u16>, usize) {
    let meta = crate::config::db_backend::ApiSpecConditionalMeta {
        spec_format: stored_format,
        content_hash: "deadbeef".to_string(),
        uncompressed_size,
    };
    let mut headers = hyper::HeaderMap::new();
    if let Ok(val) = crate::util::http_headers::header_value_from_text(accept) {
        headers.insert(hyper::header::ACCEPT, val);
    }
    let check_inm = if let Some(inm) = if_none_match {
        if let Ok(val) = crate::util::http_headers::header_value_from_text(inm) {
            headers.insert(hyper::header::IF_NONE_MATCH, val);
        }
        true
    } else {
        false
    };
    let budget = crate::admin::AdminConnResponseBudget::new(budget_capacity_kib);
    let _held = if already_held_bytes > 0 {
        budget.try_acquire_bytes(already_held_bytes)
    } else {
        None
    };
    match preflight_spec_read_from_meta(
        &meta,
        &headers,
        check_inm,
        max_decompress_bytes,
        Some(&budget),
    ) {
        SpecReadPreflight::Respond(resp) => (Some(resp.status().as_u16()), budget.available_kib()),
        SpecReadPreflight::Proceed(_res) => (None, budget.available_kib()),
    }
}

// ---------------------------------------------------------------------------
// Helper: parse list filter from query string (Wave 5)
// ---------------------------------------------------------------------------

/// Build the stable API-spec pagination error without exposing parser internals.
fn invalid_pagination(field: &str, error: crate::admin::PaginationValueError) -> ApiSpecError {
    ApiSpecError::BadRequest(format!("{field} {}", error.reason()))
}

/// Parse `GET /api-specs` query parameters into an [`ApiSpecListFilter`].
///
/// Unknown parameters are silently ignored. Returns `Err` (400) for invalid
/// `sort_by` values (rejected to prevent accidental SQL-like injection), for
/// SQL `LIKE` wildcards in text filters, and for malformed `limit`/`offset`.
///
/// This endpoint keeps a stricter pagination scheme than the shared
/// [`crate::admin::PaginationParams`] used elsewhere — default 50, maximum 200,
/// and a `u32` offset — but shares its rejection contract: malformed values are
/// never silently coerced into a default.
fn parse_list_filter(uri: &hyper::Uri) -> Result<ApiSpecListFilter, ApiSpecError> {
    const DEFAULT_LIMIT: u32 = 50;
    const MAX_LIMIT: u32 = 200;

    let mut filter = ApiSpecListFilter {
        limit: DEFAULT_LIMIT,
        ..Default::default()
    };

    let Some(query) = uri.query() else {
        return Ok(filter);
    };

    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let raw_key = parts.next().unwrap_or("");
        let raw_val = parts.next().unwrap_or("");
        // URL-decode both names and values, NAME FIRST. Decoding only values
        // lets encoded pagination names bypass this endpoint's narrower `u32`
        // offset bound (e.g. `?%6fffset=` aliasing `offset`), so names are
        // decoded too. A *name* that does not decode (a malformed `%` escape,
        // or bytes that are not valid UTF-8) cannot alias any recognized ASCII
        // filter name, so it is an unknown parameter and is ignored like every
        // other unknown key.
        let Ok(key) = percent_decode(raw_key) else {
            continue;
        };

        // Whether the name is recognized is decided BEFORE its value is
        // decoded, and the value of an ignored name is never decoded at all.
        // Otherwise a parameter that is ignored anyway (`?%80=%80`, or any
        // third-party `?unknown=%80`) would still fail the request on its
        // value. A malformed escape or invalid UTF-8 in the value of a
        // *recognized* name stays a strict 400: decoding it is what stops
        // percent-encoded bytes from bypassing the character-validation checks
        // below (e.g. the `title_contains` LIKE-wildcard rejection).
        //
        // Keep this list in sync with the recognized arms of the match below;
        // a name missing here is silently ignored.
        if !matches!(
            key.as_str(),
            "limit"
                | "offset"
                | "proxy_id"
                | "spec_version"
                | "title_contains"
                | "updated_since"
                | "has_tag"
                | "sort_by"
                | "order"
        ) {
            continue;
        }
        let val = percent_decode(raw_val)?;

        match key.as_str() {
            // `/api-specs` keeps its own stricter bounds (default 50, max 200)
            // and its `{items, next_offset}` envelope, but malformed input is
            // rejected with 400 exactly as `parse_pagination` does for every
            // other list route — never silently coerced to a default.
            "limit" => {
                let parsed = crate::admin::parse_unsigned_pagination_value(&val)
                    .map_err(|error| invalid_pagination("limit", error))?;
                // `0` keeps the documented "server default" meaning; values
                // above the maximum are capped.
                filter.limit = if parsed == 0 {
                    DEFAULT_LIMIT
                } else {
                    u32::try_from(parsed.min(u64::from(MAX_LIMIT))).map_err(|_| {
                        invalid_pagination("limit", crate::admin::PaginationValueError::Overflow)
                    })?
                };
            }
            "offset" => {
                let parsed = crate::admin::parse_unsigned_pagination_value(&val)
                    .map_err(|error| invalid_pagination("offset", error))?;
                filter.offset = u32::try_from(parsed).map_err(|_| {
                    invalid_pagination("offset", crate::admin::PaginationValueError::Overflow)
                })?;
            }
            "proxy_id" if !val.is_empty() => {
                filter.proxy_id = Some(val);
            }
            "spec_version" if !val.is_empty() => {
                // Same LIKE wildcard defence as title_contains — the SQL
                // list_api_specs builds `spec_version LIKE ?` with a suffix
                // wildcard and no ESCAPE clause.
                for ch in ['%', '_', '\\'] {
                    if val.contains(ch) {
                        return Err(ApiSpecError::BadRequest(format!(
                            "spec_version must not contain SQL LIKE wildcard or escape \
                             characters ('{}' is forbidden); use plain text only",
                            ch
                        )));
                    }
                }
                filter.spec_version_prefix = Some(val);
            }
            "title_contains" if !val.is_empty() => {
                // SAFETY-CRITICAL CROSS-FILE INVARIANT:
                // The SQL list_api_specs implementation in src/config/db_loader.rs
                // builds `LOWER(title) LIKE ?` with a `%…%` wrapper and NO ESCAPE
                // clause.  Characters that are LIKE wildcards (`%`, `_`) or the
                // escape character (`\`) would turn into wildcards or escape tokens,
                // producing false positives (e.g. `_` matches any single character).
                // We reject those characters here rather than escaping them so the
                // invariant is easy to audit: "the LIKE pattern is safe because input
                // can never contain wildcards".  Update db_loader.rs if you change
                // this check.
                for ch in ['%', '_', '\\'] {
                    if val.contains(ch) {
                        return Err(ApiSpecError::BadRequest(format!(
                            "title_contains must not contain SQL LIKE wildcard or escape \
                             characters ('{}' is forbidden); use plain text only",
                            ch
                        )));
                    }
                }
                filter.title_contains = Some(val);
            }
            "updated_since" if !val.is_empty() => {
                // Accept ISO-8601 / RFC-3339 format, exactly as chrono's strict
                // parser did (issue #7419); an instant outside UtcTimestamp's
                // range is rejected like any invalid value.
                let dt = crate::time_compat::parse_rfc3339_chrono(&val)
                    .and_then(|parsed| parsed.to_utc_timestamp())
                    .map_err(|_| {
                        ApiSpecError::BadRequest(format!(
                            "invalid updated_since value '{}'; expected RFC3339 timestamp",
                            val
                        ))
                    })?;
                filter.updated_since = Some(dt);
            }
            "has_tag" if !val.is_empty() => {
                // SAFETY-CRITICAL CROSS-FILE INVARIANT (mirrors the ingest-time
                // rejection in src/admin/api_specs/extractor.rs and the
                // SAFETY-CRITICAL comment near the SQL `has_tag` LIKE branch in
                // src/config/db_loader.rs::list_api_specs):
                //
                // The SQL `has_tag` filter embeds the user-supplied tag into a
                // bare `LIKE` pattern with no `ESCAPE` clause. We reject the
                // tag NAMES at extraction time so the stored data is wildcard-
                // free, but we ALSO have to validate the QUERY parameter here
                // — otherwise a client sending `?has_tag=%25` (URL-decoded `%`)
                // or `?has_tag=_` would inject a SQL LIKE wildcard at query
                // time and turn the advertised exact-membership filter into a
                // multi-row pattern match.
                //
                // Apply the identical character whitelist used by
                // `api_spec_tag_forbidden_char` / `ExtractError::InvalidTagName`.
                if let Some(c) =
                    crate::admin::api_specs::extractor::api_spec_tag_forbidden_char(&val)
                {
                    return Err(ApiSpecError::BadRequest(format!(
                        "has_tag value contains forbidden character '{}'; tag names \
                         cannot contain '\"', '%', '_', or '\\\\'",
                        c
                    )));
                }
                filter.has_tag = Some(val);
            }
            "sort_by" if !val.is_empty() => {
                filter.sort_by = match val.as_str() {
                    "updated_at" => ApiSpecSortBy::UpdatedAt,
                    "title" => ApiSpecSortBy::Title,
                    "operation_count" => ApiSpecSortBy::OperationCount,
                    "created_at" => ApiSpecSortBy::CreatedAt,
                    other => {
                        return Err(ApiSpecError::BadRequest(format!(
                            "invalid sort_by value '{}'; allowed: updated_at, title, operation_count, created_at",
                            other
                        )));
                    }
                };
            }
            "order" if !val.is_empty() => {
                filter.order = match val.as_str() {
                    "asc" => SortOrder::Asc,
                    "desc" => SortOrder::Desc,
                    other => {
                        return Err(ApiSpecError::BadRequest(format!(
                            "invalid order value '{}'; allowed: asc, desc",
                            other
                        )));
                    }
                };
            }
            _ => {}
        }
    }

    Ok(filter)
}

pub(crate) fn max_spec_decompress_bytes(max_mib: usize) -> usize {
    max_mib
        .saturating_mul(2)
        .saturating_mul(1024)
        .saturating_mul(1024)
}

/// Simple percent-decode for query parameter values.
///
/// Only decodes `%XX` sequences; `+` is NOT decoded as space (RFC 3986 query
/// semantics).
///
/// Returns `Err` when a `%` is not followed by two hex digits (`%`, `%Z`,
/// `%ZZ`, a trailing `%2`) or when the decoded byte sequence is not valid
/// UTF-8. Callers should surface this as a 400 response — malformed
/// percent-encoding must not be passed through as literal text, and invalid
/// UTF-8 could otherwise bypass character-validation checks (e.g.
/// `title_contains` wildcard rejection) by encoding the forbidden bytes.
fn percent_decode(s: &str) -> Result<String, ApiSpecError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex_digit = |offset: usize| {
                bytes
                    .get(i + offset)
                    .and_then(|b| char::from(*b).to_digit(16))
            };
            let (Some(h), Some(l)) = (hex_digit(1), hex_digit(2)) else {
                return Err(ApiSpecError::BadRequest(
                    "invalid percent-encoding in query parameter: `%` must be followed by two hex digits"
                        .to_string(),
                ));
            };
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| {
        ApiSpecError::BadRequest(
            "invalid percent-encoding in query parameter: byte sequence is not valid UTF-8"
                .to_string(),
        )
    })
}

fn json_resp(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    super::super::json_response(status, body)
}

// ---------------------------------------------------------------------------
// POST /api-specs
// ---------------------------------------------------------------------------

/// Concurrent API-spec extractions admitted process-wide.
///
/// Import-time reference expansion is the single most expensive thing an
/// authenticated admin request can ask this process to do: it is CPU-bound and
/// materializes attacker-influenced structure. The extractor caps what *one*
/// import may materialize; this caps how many such imports run at once, so the
/// process-wide peak is a small constant multiple of that per-import ceiling
/// rather than a multiple of however many admin requests are in flight
/// (GHSA-8jc7-c52g-85xr).
///
/// This is deliberately a queue, not a rejection gate: waiting preserves the
/// documented status-code contract for `/api-specs`, and the number of waiters
/// is already bounded upstream by the admin connection limiter
/// (`AdminConnLimiter`, global + per-IP) together with the advertised admin
/// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS`. Admission is FIFO, so one
/// namespace submitting large specs cannot starve another.
const MAX_CONCURRENT_SPEC_EXTRACTIONS: usize = 4;

static SPEC_EXTRACTION_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_SPEC_EXTRACTIONS)));

/// Run spec extraction under the bounded-admission gate.
async fn extract_admitted(
    body: &[u8],
    declared_format: Option<SpecFormat>,
    namespace: &str,
    state: &AdminState,
) -> Result<(ExtractedBundle, crate::admin::api_specs::SpecMetadata), ApiSpecError> {
    // INVARIANT: `SPEC_EXTRACTION_SLOTS` is a process-lifetime static that is
    // never closed, so `acquire` cannot fail here. Fail closed rather than
    // running an unadmitted extraction if that ever changes.
    let permit = Arc::clone(&SPEC_EXTRACTION_SLOTS)
        .acquire_owned()
        .await
        .map_err(|_| {
            ApiSpecError::AdmissionUnavailable("spec extraction admission unavailable".to_string())
        })?;
    let body = body.to_vec();
    let namespace = namespace.to_string();
    let policy = Arc::clone(&state.external_ref_policy);
    let loader = Arc::clone(&state.external_ref_loader);
    // Move the semaphore permit into the worker so cancellation of the request
    // future cannot release capacity while its non-cancellable blocking task is
    // still running. The HTTP loader uses this Tokio runtime's handle there.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        extract_with_external_refs(
            &body,
            declared_format,
            &namespace,
            policy.as_ref(),
            loader.as_ref(),
        )
    })
    .await
    .map_err(|_| ApiSpecError::Internal("spec extraction worker failed".to_string()))?
    .map_err(ApiSpecError::Extract)
}

pub async fn handle_post_api_spec(
    req: Request<Incoming>,
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let apply_mode = match crate::admin::parse_live_apply_mode_query(req.uri().query()) {
        Ok(mode) => mode,
        Err(message) => {
            return Ok(json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({"error": message}),
            ));
        }
    };
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    let provisioner = match crate::admin::provisioning::provisioner(req.headers()) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({"error": error}),
            ));
        }
    };
    let declared_format = parse_content_type(req.headers());
    let max_mib = state.admin_spec_max_body_size_mib;

    let body = match collect_body(req, max_mib, state.admin_request_limits).await {
        Ok(b) => b,
        Err(e) => return Ok(error_response(e)),
    };

    // Extract resources from the spec body.
    let (mut bundle, metadata) =
        match extract_admitted(&body, declared_format, namespace, state).await {
            Ok(v) => v,
            Err(e) => return Ok(error_response(e)),
        };

    stamp_bundle_labels(&mut bundle, provisioner.as_deref());

    // Assign IDs for POST: mint UUIDs for every empty ID, re-link references.
    assign_ids_for_post(&mut bundle);

    // Keep the authoritative namespace snapshot used by plugin-graph admission
    // stable through bundle persistence. This is shared with direct CRUD,
    // batch, restore, and API-spec PUT/DELETE mutations.
    let _namespace_config_admission_guard =
        match crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(_error) => {
                crate::admin::warn_persistence_failure_redacted(
                    "api_spec_namespace_admission_acquire",
                );
                return Ok(error_response(ApiSpecError::AdmissionUnavailable(
                    "namespace config admission unavailable".to_string(),
                )));
            }
        };

    // A spec already stored for this proxy is a 409 "already exists", not a
    // resource-validation failure: check it before `validate_bundle`, whose
    // listen-path overlap check would otherwise match the spec's own stored
    // proxy and answer 422 (issue #7712). The namespace admission guard is
    // held, so no concurrent create can land between this check and persist.
    match db
        .get_api_spec_conditional_meta_by_proxy(namespace, &bundle.proxy.id)
        .await
    {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Ok(json_resp(
                StatusCode::CONFLICT,
                &json!({
                    "error": "API spec conflict: a spec already exists for this proxy; replace \
                              it with PUT /api-specs/{id} (find it with GET \
                              /api-specs/by-proxy/{proxy_id})"
                }),
            ));
        }
        Err(error) => return Ok(error_response(classify_db_error(error))),
    }

    // Validate: field checks + DB cross-checks (listen_path uniqueness, etc.)
    let ValidatedBundle { bundle, metadata } = match validate_bundle(
        bundle,
        metadata,
        namespace,
        db.as_ref(),
        state,
        None, // POST: no existing resource context
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return Ok(error_response(e)),
    };

    let spec_id = Uuid::new_v4().to_string();
    let proxy_id = bundle.proxy.id.clone();

    let (spec, bundle) = match build_spec_row_async(
        spec_id.clone(),
        proxy_id.clone(),
        namespace.to_string(),
        body,
        metadata,
        bundle,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => return Ok(error_response(e)),
    };

    let settlement_db = db.clone();
    let persistence_db = db.clone();
    let compensation_db = db.clone();
    let settlement_namespace = namespace.to_string();
    let resp_content_hash = spec.content_hash.clone();
    let resp_spec_version = spec.spec_version.clone();
    // The task owns the only copy of the incoming graph. Persistence and
    // late-write compensation borrow it, so the compressed document is not
    // duplicated for a recovery path that almost never runs (issue #8279).
    let persistence_bundle = bundle;
    let persistence_spec = spec;
    let settlement_state = state.clone();
    let audit_db = db.clone();
    let audit_enabled = state.admin_audit_enabled;
    let audit_actor = actor.clone();
    // This settlement captures the complete extracted bundle and compensation
    // graph. Keep its future frame on the heap before the task-local audit
    // wrapper moves it, so small-stack test/worker threads cannot overflow.
    let persistence = audit::spawn_with_request_slot(Box::pin(async move {
        let result = run_api_spec_persistence_while_held(
            settlement_db,
            &settlement_namespace,
            _namespace_config_admission_guard,
            persistence_db.submit_api_spec_bundle(&persistence_bundle, &persistence_spec),
            compensate_late_api_spec_create(
                compensation_db,
                &persistence_bundle,
                &persistence_spec,
                &settlement_state,
            ),
            true,
        )
        .await;
        if result.is_ok() {
            let event = audit::AuditEvent::new(
                &audit_actor,
                "create",
                "api_spec",
                &persistence_spec.id,
                &persistence_spec.namespace,
                audit::create_diff(json!({
                    "id": persistence_spec.id,
                    "proxy_id": persistence_spec.proxy_id,
                    "content_hash": persistence_spec.content_hash,
                    "spec_version": persistence_spec.spec_version,
                })),
            );
            if let Err(error) = audit::record(audit_enabled, audit_db, event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        result
    }))
    .await
    .unwrap_or_else(|error| {
        Err(ApiSpecError::Internal(format!(
            "API-spec create persistence task failed: {error}"
        )))
    });
    if let Err(error) = persistence {
        return Ok(error_response(error));
    }

    let resp_body = json!({
        "id": spec_id,
        "proxy_id": proxy_id,
        "content_hash": resp_content_hash,
        "spec_version": resp_spec_version,
    });

    // Build the body + standard headers via the shared `json_resp` helper, then
    // inject the `Location` header. This keeps body-serialisation and header
    // policy consistent with every other JSON response in this module.
    let mut resp = json_resp(StatusCode::CREATED, &resp_body);
    if let Ok(hv) =
        crate::util::http_headers::header_value_from_text(&format!("/api-specs/{}", spec_id))
    {
        resp.headers_mut().insert("Location", hv);
    }
    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            resp,
            apply_mode,
        )
        .await)
}

// ---------------------------------------------------------------------------
// PUT /api-specs/{id}
// ---------------------------------------------------------------------------

pub async fn handle_put_api_spec(
    req: Request<Incoming>,
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let deployment_original = match crate::admin::deployment_mutations::parse_request(
        req.uri().query(),
        req.headers(),
        false,
    ) {
        Ok(value) => value,
        Err(message) => return Ok(crate::admin::deployment_mutations::refusal(message)),
    };
    if deployment_original.is_some()
        && actor.allowed_namespaces.is_present()
        && let Some(response) =
            crate::admin::enforce_namespace_claim(actor, namespace, req.uri().path())
    {
        return Ok(response);
    }
    let apply_mode = match crate::admin::parse_live_apply_mode_query(req.uri().query()) {
        Ok(mode) => mode,
        Err(message) => {
            return Ok(json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({"error": message}),
            ));
        }
    };
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    // Preserve the endpoint's early not-found behavior before collecting a
    // potentially large body. The spec is re-read under the namespace
    // admission guard below before any prospective validation uses it.
    if deployment_original.is_none() {
        match db.get_api_spec_conditional_meta(namespace, id).await {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
            Err(e) => return Ok(error_response(classify_db_error(e))),
        }
    }

    let provisioner = match crate::admin::provisioning::provisioner(req.headers()) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({"error": error}),
            ));
        }
    };
    let declared_format = parse_content_type(req.headers());
    let max_mib = state.admin_spec_max_body_size_mib;

    let body = match collect_body(req, max_mib, state.admin_request_limits).await {
        Ok(b) => b,
        Err(e) => return Ok(error_response(e)),
    };

    // Extract resources from the spec body.
    let (mut bundle, metadata) =
        match extract_admitted(&body, declared_format, namespace, state).await {
            Ok(v) => v,
            Err(e) => return Ok(error_response(e)),
        };

    // Serialize every graph-relevant read below through replacement
    // persistence. Re-read the spec after acquiring the guard so a concurrent
    // API-spec delete cannot leave validation based on a stale owner row.
    let _namespace_config_admission_guard =
        match crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(_error) => {
                crate::admin::warn_persistence_failure_redacted(
                    "api_spec_namespace_admission_acquire",
                );
                return Ok(error_response(ApiSpecError::AdmissionUnavailable(
                    "namespace config admission unavailable".to_string(),
                )));
            }
        };
    let deployment_expected = if let Some(original) = &deployment_original {
        match crate::admin::deployment_mutations::expected(state, db.as_ref(), namespace, original)
            .await
        {
            Ok(value) => Some(value),
            Err(response) => return Ok(response),
        }
    } else {
        None
    };
    let existing_spec = match db.get_api_spec_for_write(namespace, id).await {
        Ok(Some(spec)) => spec,
        Ok(None) if deployment_expected.is_some() => {
            return Ok(crate::admin::deployment_mutations::store_error(
                &crate::config::deployment_mutation::DeploymentGraphInvalid.into(),
            ));
        }
        Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
        Err(e) if deployment_expected.is_some() => {
            return Ok(crate::admin::deployment_mutations::read_error(&e));
        }
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };

    let existing_spec_upstream =
        match load_single_spec_owned_upstream(db, namespace, &existing_spec.id).await {
            Ok(upstream) => upstream,
            Err(e) => return Ok(error_response(e)),
        };
    let existing_spec_plugins = match db
        .list_spec_owned_plugin_configs(namespace, &existing_spec.id)
        .await
    {
        Ok(plugins) => plugins,
        Err(error) => return Ok(error_response(classify_db_error(error))),
    };

    // Fetch the existing proxy row once so we can:
    //   1. Reuse stored IDs/created_at in `assign_ids_for_put`.
    //   2. Exclude the spec's own upstream from the name-uniqueness check
    //      (PUT with unchanged name must not self-collide).
    //   3. Detect listen_port / transport changes for the port-probe
    //      skip-on-unchanged logic (Fix 2).
    // Use the *stored* upstream_id — NOT the bundle's post-assignment
    // upstream.id, which can be operator-changed.
    let existing_proxy_row: Option<crate::config::types::Proxy> = match db
        .get_proxy_for_write(namespace, &existing_spec.proxy_id)
        .await
    {
        Ok(p) => p,
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };

    // Assign IDs for PUT: reuse existing stored IDs for empty-id resources so
    // re-submitting the same ID-less spec is idempotent (Fix 1). This must
    // happen BEFORE the proxy-id immutability check and hash comparison.
    if let Err(e) = assign_ids_for_put(
        &mut bundle,
        &existing_spec,
        existing_spec_upstream.as_ref(),
        existing_proxy_row.as_ref(),
        &existing_spec_plugins,
        &metadata.version,
    ) {
        return Ok(error_response(e));
    }

    // Enforce that the new spec targets the same proxy as the existing spec.
    // PUT cannot change which proxy a spec belongs to.
    if bundle.proxy.id != existing_spec.proxy_id {
        return Ok(error_response(ApiSpecError::ValidationFailures {
            spec_version: metadata.version.clone(),
            failures: vec![ValidationFailure {
                resource_type: "proxy",
                id: bundle.proxy.id.clone(),
                errors: vec![format!(
                    "PUT cannot change proxy_id; existing spec is for proxy '{}'",
                    existing_spec.proxy_id
                )],
            }],
        }));
    }

    let previous_bundle = match existing_proxy_row.as_ref() {
        Some(proxy) => ExtractedBundle {
            proxy: proxy.clone(),
            upstream: existing_spec_upstream.clone(),
            plugins: existing_spec_plugins,
        },
        None if deployment_expected.is_some() => {
            return Ok(crate::admin::deployment_mutations::store_error(
                &crate::config::deployment_mutation::DeploymentGraphInvalid.into(),
            ));
        }
        None => {
            return Ok(error_response(ApiSpecError::Internal(format!(
                "API spec '{}' references missing proxy '{}'",
                existing_spec.id, existing_spec.proxy_id
            ))));
        }
    };
    // Replacement must not reattribute existing resources to the editor. Carry
    // missing labels from the same resource identity before stamping new rows.
    preserve_bundle_labels(&mut bundle, &previous_bundle, provisioner.as_deref());
    let existing_upstream_id: Option<&str> = existing_spec_upstream.as_ref().map(|u| u.id.as_str());

    let previous_declared_assoc_ids =
        match crate::admin::api_specs::declared_proxy_plugin_association_ids_from_stored_spec_async(
            existing_spec.clone(),
            Some(crate::admin::api_specs::stored_spec_assoc_decompress_cap_bytes(max_mib)),
        )
        .await
        {
            Ok(ids) => ids,
            Err(error) => return Ok(error_response(ApiSpecError::Internal(error))),
        };

    let ValidatedBundle { bundle, metadata } = match validate_bundle(
        bundle,
        metadata,
        namespace,
        db.as_ref(),
        state,
        Some(PutContext {
            spec: &existing_spec,
            previous_declared_assoc_ids: &previous_declared_assoc_ids,
            proxy_id: &existing_spec.proxy_id,
            upstream_id: existing_upstream_id,
            proxy: existing_proxy_row.as_ref(),
        }),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return Ok(error_response(e)),
    };

    let proxy_id = bundle.proxy.id.clone();

    let (mut spec, bundle) = match build_spec_row_async(
        id.to_string(),
        proxy_id.clone(),
        namespace.to_string(),
        body,
        metadata,
        bundle,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => return Ok(error_response(e)),
    };
    // Preserve original created_at
    spec.created_at = existing_spec.created_at;

    if let Some(expected) = deployment_expected {
        if !crate::admin::deployment_mutations::admit_mutation_audit(
            state,
            actor,
            namespace,
            id,
            "deployment_replace",
        )
        .await
        {
            return Ok(crate::admin::deployment_mutations::unavailable(
                "not_started",
            ));
        }
        return Ok(
            match audit::spawn_with_request_slot(crate::admin::deployment_mutations::finish_boxed(
                state.clone(),
                actor.clone(),
                db.clone(),
                namespace.to_string(),
                id.to_string(),
                _namespace_config_admission_guard,
                _write_permit,
                expected,
                Some((bundle, spec)),
            ))
            .await
            {
                Ok(response) => response,
                Err(_) => crate::admin::deployment_mutations::unavailable("unknown"),
            },
        );
    }

    let resp_content_hash = spec.content_hash.clone();
    let resp_spec_version = spec.spec_version.clone();
    let settlement_db = db.clone();
    let persistence_db = db.clone();
    let compensation_db = db.clone();
    let settlement_namespace = namespace.to_string();
    // One owned copy of the incoming graph, borrowed by both persistence and
    // compensation; the previous graph stays a separate snapshot (issue #8279).
    let persistence_bundle = bundle;
    let persistence_spec = spec;
    let audit_prev_id = existing_spec.id.clone();
    let audit_prev_proxy_id = existing_spec.proxy_id.clone();
    let audit_prev_content_hash = existing_spec.content_hash.clone();
    let audit_prev_version = existing_spec.spec_version.clone();
    let compensation_previous_spec = existing_spec;
    let settlement_state = state.clone();
    let audit_db = db.clone();
    let audit_enabled = state.admin_audit_enabled;
    let audit_actor = actor.clone();
    let persistence = audit::spawn_with_request_slot(Box::pin(async move {
        let result = run_api_spec_persistence_while_held(
            settlement_db,
            &settlement_namespace,
            _namespace_config_admission_guard,
            persistence_db.replace_api_spec_bundle(&persistence_bundle, &persistence_spec),
            compensate_late_api_spec_replace(
                compensation_db,
                &persistence_bundle,
                &persistence_spec,
                previous_bundle,
                compensation_previous_spec,
                &settlement_state,
            ),
            true,
        )
        .await;
        if result.is_ok() {
            let event = audit::AuditEvent::new(
                &audit_actor,
                "update",
                "api_spec",
                &persistence_spec.id,
                &persistence_spec.namespace,
                audit::update_diff(
                    json!({
                        "id": audit_prev_id,
                        "proxy_id": audit_prev_proxy_id,
                        "content_hash": audit_prev_content_hash,
                        "spec_version": audit_prev_version,
                    }),
                    json!({
                        "id": persistence_spec.id,
                        "proxy_id": persistence_spec.proxy_id,
                        "content_hash": persistence_spec.content_hash,
                        "spec_version": persistence_spec.spec_version,
                    }),
                ),
            );
            if let Err(error) = audit::record(audit_enabled, audit_db, event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        result
    }))
    .await
    .unwrap_or_else(|error| {
        Err(ApiSpecError::Internal(format!(
            "API-spec replace persistence task failed: {error}"
        )))
    });
    if let Err(error) = persistence {
        return Ok(error_response(error));
    }

    let resp_body = json!({
        "id": id,
        "proxy_id": proxy_id,
        "content_hash": resp_content_hash,
        "spec_version": resp_spec_version,
    });

    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            json_resp(StatusCode::OK, &resp_body),
            apply_mode,
        )
        .await)
}

// ---------------------------------------------------------------------------
// GET /api-specs/{id}
// ---------------------------------------------------------------------------

pub async fn handle_get_api_spec(
    req: Request<Incoming>,
    state: &AdminState,
    namespace: &str,
    id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    let has_if_none_match = req.headers().contains_key(hyper::header::IF_NONE_MATCH);
    let response_budget = req
        .extensions()
        .get::<crate::admin::AdminConnResponseBudget>()
        .cloned();
    let max_decompress = max_spec_decompress_bytes(state.admin_spec_max_body_size_mib);

    // Preflight lightweight metadata (`spec_format`, `content_hash`,
    // `uncompressed_size`) BEFORE acquiring one of the four process-wide read
    // codec slots or loading the compressed blob:
    // - Short-circuits `404`, `406`, `304` (exact ETag or verbatim `*` within
    //   cap), and `500` (stored row above decompression cap) even when the
    //   connection budget is currently full.
    // - Atomically reserves only this spec's `uncompressed_size` from the
    //   connection budget so concurrent small spec reads over one HTTP/2
    //   connection proceed in parallel while reads exceeding remaining budget
    //   fail fast with `503` without occupying global codec slots.
    let budget_reservation = if has_if_none_match || response_budget.is_some() {
        let meta = match db.get_api_spec_conditional_meta(namespace, id).await {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
            Err(e) => return Ok(error_response(classify_db_error(e))),
        };
        match preflight_spec_read_from_meta(
            &meta,
            req.headers(),
            has_if_none_match,
            max_decompress,
            response_budget.as_ref(),
        ) {
            SpecReadPreflight::Respond(response) => return Ok(response),
            SpecReadPreflight::Proceed(reservation) => reservation,
        }
    } else {
        None
    };

    // Acquire read codec capacity BEFORE loading the full compressed spec blob
    // from the database so bursts of concurrent reads cannot hold unbounded
    // multi-MiB rows in memory while queued.
    let Ok(read_permit) = Arc::clone(&crate::admin::api_specs::SPEC_READ_CODEC_SLOTS)
        .acquire_owned()
        .await
    else {
        return Ok(json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "Spec codec admission unavailable"}),
        ));
    };

    let spec = match db.get_api_spec_content(namespace, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };

    Ok(spec_content_response_async(
        spec,
        req.headers(),
        max_decompress,
        read_permit,
        budget_reservation,
    )
    .await)
}

// ---------------------------------------------------------------------------
// GET /api-specs/by-proxy/{proxy_id}
// ---------------------------------------------------------------------------

pub async fn handle_get_api_spec_by_proxy(
    req: Request<Incoming>,
    state: &AdminState,
    namespace: &str,
    proxy_id: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    let has_if_none_match = req.headers().contains_key(hyper::header::IF_NONE_MATCH);
    let response_budget = req
        .extensions()
        .get::<crate::admin::AdminConnResponseBudget>()
        .cloned();
    let max_decompress = max_spec_decompress_bytes(state.admin_spec_max_body_size_mib);

    let budget_reservation = if has_if_none_match || response_budget.is_some() {
        let meta = match db
            .get_api_spec_conditional_meta_by_proxy(namespace, proxy_id)
            .await
        {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
            Err(e) => return Ok(error_response(classify_db_error(e))),
        };
        match preflight_spec_read_from_meta(
            &meta,
            req.headers(),
            has_if_none_match,
            max_decompress,
            response_budget.as_ref(),
        ) {
            SpecReadPreflight::Respond(response) => return Ok(response),
            SpecReadPreflight::Proceed(reservation) => reservation,
        }
    } else {
        None
    };

    let Ok(read_permit) = Arc::clone(&crate::admin::api_specs::SPEC_READ_CODEC_SLOTS)
        .acquire_owned()
        .await
    else {
        return Ok(json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "Spec codec admission unavailable"}),
        ));
    };

    let spec = match db.get_api_spec_content_by_proxy(namespace, proxy_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };

    Ok(spec_content_response_async(
        spec,
        req.headers(),
        max_decompress,
        read_permit,
        budget_reservation,
    )
    .await)
}

// ---------------------------------------------------------------------------
// GET /api-specs (list)
// ---------------------------------------------------------------------------

pub async fn handle_list_api_specs(
    req: Request<Incoming>,
    state: &AdminState,
    namespace: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    let filter = match parse_list_filter(req.uri()) {
        Ok(f) => f,
        Err(e) => return Ok(error_response(e)),
    };

    let paginated = match db.list_api_specs(namespace, &filter).await {
        Ok(p) => p,
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };

    // Build summary items — intentionally OMIT spec_content / external snapshot
    // bytes (heavy private blobs) and resource_hash (internal implementation
    // detail, not for client display). The non-secret snapshot integrity digest
    // is part of the public summary contract.
    let items: Vec<Value> = paginated
        .items
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "proxy_id": s.proxy_id,
                "spec_version": s.spec_version,
                "spec_format": s.spec_format,
                "title": s.title,
                "info_version": s.info_version,
                "description": s.description,
                "contact_name": s.contact_name,
                "contact_email": s.contact_email,
                "license_name": s.license_name,
                "license_identifier": s.license_identifier,
                "tags": s.tags,
                "server_urls": s.server_urls,
                "operation_count": s.operation_count,
                "uncompressed_size": s.uncompressed_size,
                "content_hash": s.content_hash,
                "external_ref_digest": s.external_ref_digest,
                "created_at": s.created_at,
                "updated_at": s.updated_at,
            })
        })
        .collect();

    let next_offset =
        crate::admin::advancing_u32_offset(filter.offset, items.len(), paginated.total);

    let body = json!({
        "items": items,
        "limit": filter.limit,
        "offset": filter.offset,
        "next_offset": next_offset,
        "total": paginated.total,
    });

    Ok(json_resp(StatusCode::OK, &body))
}

// ---------------------------------------------------------------------------
// DELETE /api-specs/{id}
// ---------------------------------------------------------------------------

pub async fn handle_delete_api_spec(
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    id: &str,
    apply_mode: crate::config::runtime_config_apply::LiveApplyMode,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    let db = match require_db(state) {
        Ok(db) => db,
        Err(e) => return Ok(error_response(e)),
    };

    let _namespace_config_admission_guard =
        match crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(_error) => {
                crate::admin::warn_persistence_failure_redacted(
                    "api_spec_namespace_admission_acquire",
                );
                return Ok(error_response(ApiSpecError::AdmissionUnavailable(
                    "namespace config admission unavailable".to_string(),
                )));
            }
        };

    let existing = match db.get_api_spec_for_write(namespace, id).await {
        Ok(Some(spec)) => spec,
        Ok(None) => return Ok(error_response(ApiSpecError::NotFound)),
        Err(e) => return Ok(error_response(classify_db_error(e))),
    };
    let existing_proxy = match db.get_proxy_for_write(namespace, &existing.proxy_id).await {
        Ok(Some(proxy)) => proxy,
        Ok(None) => {
            return Ok(error_response(ApiSpecError::Internal(format!(
                "API spec '{}' references missing proxy '{}'",
                existing.id, existing.proxy_id
            ))));
        }
        Err(error) => return Ok(error_response(classify_db_error(error))),
    };
    let existing_upstream = match load_single_spec_owned_upstream(db, namespace, id).await {
        Ok(upstream) => upstream,
        Err(error) => return Ok(error_response(error)),
    };
    let additional_upstreams = match existing_proxy.upstream_id.as_deref().filter(|upstream_id| {
        existing_upstream
            .as_ref()
            .map(|upstream| upstream.id.as_str())
            != Some(*upstream_id)
    }) {
        Some(upstream_id) => match db.get_upstream(namespace, upstream_id).await {
            Ok(Some(upstream)) if upstream.api_spec_id.is_none() => vec![upstream],
            Ok(Some(upstream)) => {
                let error = format!(
                    "API spec '{}' cannot snapshot current upstream '{}': it is owned by API spec '{}'",
                    existing.id,
                    upstream.id,
                    upstream.api_spec_id.as_deref().unwrap_or("<unknown>")
                );
                return Ok(error_response(restore_snapshot_validation_failure(
                    &existing,
                    upstream.id,
                    error,
                )));
            }
            Ok(None) => {
                return Ok(error_response(ApiSpecError::ValidationFailures {
                    spec_version: existing.spec_version.clone(),
                    failures: vec![ValidationFailure {
                        resource_type: "upstream_graph",
                        id: existing.proxy_id.clone(),
                        errors: vec![format!("proxy references missing upstream '{upstream_id}'")],
                    }],
                }));
            }
            Err(error) => return Ok(error_response(classify_db_error(error))),
        },
        None => Vec::new(),
    };
    let existing_plugins = match db.list_spec_owned_plugin_configs(namespace, id).await {
        Ok(plugins) => plugins,
        Err(error) => return Ok(error_response(classify_db_error(error))),
    };
    let deletion_snapshot = match db.load_namespace_snapshot(namespace).await {
        Ok(snapshot) => snapshot,
        Err(error) => return Ok(error_response(classify_db_error(error))),
    };
    let owned_plugin_ids: HashSet<&str> = existing_plugins
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect();
    let proxy_plugin_ids: HashSet<&str> = existing_proxy
        .plugins
        .iter()
        .map(|association| association.plugin_config_id.as_str())
        .collect();
    let other_proxy_plugin_ids: HashSet<&str> = deletion_snapshot
        .proxies
        .iter()
        .filter(|proxy| proxy.id != existing.proxy_id)
        .flat_map(|proxy| proxy.plugins.iter())
        .map(|association| association.plugin_config_id.as_str())
        .collect();
    for plugin in deletion_snapshot.plugin_configs.iter().filter(|plugin| {
        owned_plugin_ids.contains(plugin.id.as_str())
            || plugin.proxy_id.as_deref() == Some(existing.proxy_id.as_str())
    }) {
        let Some(other_proxy) = deletion_snapshot
            .proxies
            .iter()
            .filter(|proxy| proxy.id != existing.proxy_id)
            .find(|proxy| {
                proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin.id)
            })
        else {
            continue;
        };
        let error = format!(
            "API spec '{}' cannot delete proxy '{}': cascade plugin '{}' is also associated with proxy '{}', whose association is not part of the restore snapshot",
            existing.id, existing.proxy_id, plugin.id, other_proxy.id
        );
        return Ok(error_response(restore_snapshot_validation_failure(
            &existing,
            plugin.id.clone(),
            error,
        )));
    }
    let additional_plugin_ids = deletion_snapshot
        .plugin_configs
        .iter()
        .filter(|plugin| !owned_plugin_ids.contains(plugin.id.as_str()))
        .filter(|plugin| {
            plugin.proxy_id.as_deref() == Some(existing.proxy_id.as_str())
                || (plugin.scope == PluginScope::ProxyGroup
                    && proxy_plugin_ids.contains(plugin.id.as_str())
                    && !other_proxy_plugin_ids.contains(plugin.id.as_str()))
        })
        .map(|plugin| plugin.id.clone())
        .collect::<Vec<_>>();
    let additional_plugin_id_set: HashSet<&str> =
        additional_plugin_ids.iter().map(String::as_str).collect();
    // One authoritative read covers the plugins to restore and the remaining
    // associations; both loops below still check them in their own order.
    let mut lookup_ids: BTreeSet<&str> = additional_plugin_id_set.iter().copied().collect();
    lookup_ids.extend(proxy_plugin_ids.difference(&owned_plugin_ids).copied());
    let mut current_plugins =
        match crate::admin::crud::load_plugin_configs_by_id(db.as_ref(), namespace, lookup_ids)
            .await
        {
            Ok(plugins) => plugins,
            Err(error) => return Ok(error_response(classify_db_error(error))),
        };
    let mut additional_plugins = Vec::with_capacity(additional_plugin_ids.len());
    for plugin_id in &additional_plugin_ids {
        match current_plugins.remove(plugin_id) {
            Some(plugin) if plugin.api_spec_id.is_none() => additional_plugins.push(plugin),
            Some(plugin) => {
                let error = format!(
                    "API spec '{}' cannot delete proxy '{}': plugin '{}' is owned by API spec '{}'",
                    existing.id,
                    existing.proxy_id,
                    plugin.id,
                    plugin.api_spec_id.as_deref().unwrap_or("<unknown>")
                );
                return Ok(error_response(restore_snapshot_validation_failure(
                    &existing, plugin.id, error,
                )));
            }
            None => {
                return Ok(error_response(ApiSpecError::Internal(format!(
                    "API spec '{}' delete snapshot lost plugin '{}' before persistence",
                    existing.id, plugin_id
                ))));
            }
        }
    }
    for association in &existing_proxy.plugins {
        let plugin_id = association.plugin_config_id.as_str();
        if owned_plugin_ids.contains(plugin_id) || additional_plugin_id_set.contains(plugin_id) {
            continue;
        }
        match current_plugins.get(plugin_id) {
            Some(plugin) if plugin.api_spec_id.is_none() => {
                if let Err(error) =
                    validate_api_spec_proxy_plugin_association(plugin, &existing.proxy_id)
                {
                    return Ok(error_response(restore_snapshot_validation_failure(
                        &existing,
                        plugin.id.clone(),
                        error.to_string(),
                    )));
                }
            }
            Some(plugin) => {
                let error = format!(
                    "API spec '{}' cannot delete proxy '{}': associated plugin '{}' is owned by API spec '{}'",
                    existing.id,
                    existing.proxy_id,
                    plugin.id,
                    plugin.api_spec_id.as_deref().unwrap_or("<unknown>")
                );
                return Ok(error_response(restore_snapshot_validation_failure(
                    &existing,
                    plugin.id.clone(),
                    error,
                )));
            }
            None => {
                return Ok(error_response(ApiSpecError::ValidationFailures {
                    spec_version: existing.spec_version.clone(),
                    failures: vec![ValidationFailure {
                        resource_type: "plugin_graph",
                        id: existing.proxy_id.clone(),
                        errors: vec![format!(
                            "proxy association references missing plugin '{plugin_id}'"
                        )],
                    }],
                }));
            }
        }
    }
    let previous_bundle = ExtractedBundle {
        proxy: existing_proxy,
        upstream: existing_upstream,
        plugins: existing_plugins,
    };
    if let Err(error) = validate_api_spec_restore_inputs(
        &previous_bundle,
        &existing,
        &additional_upstreams,
        &additional_plugins,
        true,
    ) {
        return Ok(error_response(ApiSpecError::ValidationFailures {
            spec_version: existing.spec_version.clone(),
            failures: vec![ValidationFailure {
                resource_type: "restore_snapshot",
                id: existing.proxy_id.clone(),
                errors: vec![error.to_string()],
            }],
        }));
    }

    match crate::admin::crud::validate_plugin_graph_proxy_deletion_candidate(
        db.as_ref(),
        state,
        namespace,
        &existing.proxy_id,
    )
    .await
    {
        Ok(()) => {}
        Err(
            crate::admin::crud::AfterValidateError::BadRequest(errors)
            | crate::admin::crud::AfterValidateError::Conflict(errors),
        ) => {
            return Ok(error_response(ApiSpecError::ValidationFailures {
                spec_version: existing.spec_version.clone(),
                failures: vec![ValidationFailure {
                    resource_type: "plugin_composition",
                    id: existing.proxy_id.clone(),
                    errors,
                }],
            }));
        }
        Err(crate::admin::crud::AfterValidateError::Db(error)) => {
            return Ok(error_response(classify_db_error(error)));
        }
        Err(crate::admin::crud::AfterValidateError::Response(response)) => {
            return Ok(*response);
        }
    }

    match crate::admin::crud::validate_transaction_log_schema_api_spec_deletion_candidate(
        db.as_ref(),
        state,
        namespace,
        &existing,
    )
    .await
    {
        Ok(()) => {}
        Err(
            crate::admin::crud::AfterValidateError::BadRequest(errors)
            | crate::admin::crud::AfterValidateError::Conflict(errors),
        ) => {
            return Ok(error_response(ApiSpecError::ValidationFailures {
                spec_version: existing.spec_version.clone(),
                failures: vec![ValidationFailure {
                    resource_type: "plugin_graph",
                    id: existing.proxy_id.clone(),
                    errors,
                }],
            }));
        }
        Err(crate::admin::crud::AfterValidateError::Db(error)) => {
            return Ok(error_response(classify_db_error(error)));
        }
        Err(crate::admin::crud::AfterValidateError::Response(response)) => {
            return Ok(*response);
        }
    }

    let settlement_db = db.clone();
    let persistence_db = db.clone();
    let compensation_db = db.clone();
    let settlement_namespace = namespace.to_string();
    let persistence_id = id.to_string();
    let compensation_spec = existing.clone();
    let settlement_state = state.clone();
    let audit_db = db.clone();
    let audit_enabled = state.admin_audit_enabled;
    let audit_actor = actor.clone();
    let audit_spec = existing.clone();
    let persistence = match audit::spawn_with_request_slot(Box::pin(async move {
        let result = run_api_spec_persistence_while_held(
            settlement_db,
            &settlement_namespace,
            _namespace_config_admission_guard,
            persistence_db.delete_api_spec(&settlement_namespace, &persistence_id),
            compensate_late_api_spec_delete(
                compensation_db,
                previous_bundle,
                compensation_spec,
                additional_upstreams,
                additional_plugins,
                &settlement_state,
            ),
            true,
        )
        .await;
        if matches!(&result, Ok(true)) {
            let event = audit::AuditEvent::new(
                &audit_actor,
                "delete",
                "api_spec",
                &audit_spec.id,
                &audit_spec.namespace,
                audit::delete_diff(json!({
                    "id": audit_spec.id,
                    "proxy_id": audit_spec.proxy_id,
                    "content_hash": audit_spec.content_hash,
                    "spec_version": audit_spec.spec_version,
                })),
            );
            if let Err(error) = audit::record(audit_enabled, audit_db, event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        result
    }))
    .await
    .unwrap_or_else(|error| {
        Err(ApiSpecError::Internal(format!(
            "API-spec delete persistence task failed: {error}"
        )))
    }) {
        Ok(result) => result,
        Err(error) => return Ok(error_response(error)),
    };
    if persistence {
        let response = crate::admin::with_admin_security_headers(Response::builder())
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| crate::admin::admin_builder_failure_response());
        Ok(state
            .complete_live_config_mutation_after_commit_boxed(
                namespace,
                _write_permit,
                response,
                apply_mode,
            )
            .await)
    } else {
        Ok(error_response(ApiSpecError::NotFound))
    }
}

// ---------------------------------------------------------------------------
// Provisioning metadata and tests
// ---------------------------------------------------------------------------

fn stamp_bundle_labels(bundle: &mut ExtractedBundle, provisioner: Option<&str>) {
    crate::admin::provisioning::stamp(&mut bundle.proxy.labels, provisioner);
    if let Some(upstream) = &mut bundle.upstream {
        crate::admin::provisioning::stamp(&mut upstream.labels, provisioner);
    }
    for plugin in &mut bundle.plugins {
        crate::admin::provisioning::stamp(&mut plugin.labels, provisioner);
    }
}

fn preserve_bundle_labels(
    bundle: &mut ExtractedBundle,
    previous: &ExtractedBundle,
    provisioner: Option<&str>,
) {
    fn preserve(
        labels: &mut std::collections::BTreeMap<String, String>,
        previous: &std::collections::BTreeMap<String, String>,
    ) {
        for (key, value) in previous {
            labels.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    // The spec's proxy identity always matches on PUT, so the proxy is
    // preserve-only: a spec created before labels existed keeps an unknown
    // origin on its proxy rather than being reattributed to the editor. Only
    // newly generated upstreams and plugins are stamped below.
    preserve(&mut bundle.proxy.labels, &previous.proxy.labels);
    if let Some(upstream) = &mut bundle.upstream {
        if let Some(old) = &previous.upstream
            && upstream.id == old.id
        {
            preserve(&mut upstream.labels, &old.labels);
        } else {
            crate::admin::provisioning::stamp(&mut upstream.labels, provisioner);
        }
    }
    for plugin in &mut bundle.plugins {
        if let Some(old) = previous.plugins.iter().find(|old| old.id == plugin.id) {
            preserve(&mut plugin.labels, &old.labels);
        } else {
            crate::admin::provisioning::stamp(&mut plugin.labels, provisioner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::HeaderMap;

    // -----------------------------------------------------------------------
    // Content-Type → SpecFormat parsing
    // -----------------------------------------------------------------------

    fn headers_with_ct(ct: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", ct.parse().unwrap());
        h
    }

    #[test]
    fn parse_content_type_json() {
        let h = headers_with_ct("application/json");
        assert_eq!(parse_content_type(&h), Some(SpecFormat::Json));
    }

    #[test]
    fn parse_content_type_json_with_charset() {
        let h = headers_with_ct("application/json; charset=utf-8");
        assert_eq!(parse_content_type(&h), Some(SpecFormat::Json));
    }

    #[test]
    fn parse_content_type_yaml_variants() {
        for ct in &[
            "application/yaml",
            "application/x-yaml",
            "text/yaml",
            "text/x-yaml",
        ] {
            let h = headers_with_ct(ct);
            assert_eq!(
                parse_content_type(&h),
                Some(SpecFormat::Yaml),
                "ct={ct} should map to Yaml"
            );
        }
    }

    #[test]
    fn parse_content_type_case_insensitive_json() {
        let h = headers_with_ct("Application/JSON");
        assert_eq!(
            parse_content_type(&h),
            Some(SpecFormat::Json),
            "Content-Type matching must be case-insensitive per RFC 7231"
        );
    }

    #[test]
    fn parse_content_type_case_insensitive_yaml() {
        let h = headers_with_ct("APPLICATION/YAML");
        assert_eq!(
            parse_content_type(&h),
            Some(SpecFormat::Yaml),
            "Content-Type matching must be case-insensitive per RFC 7231"
        );
    }

    #[test]
    fn parse_content_type_case_insensitive_text_yaml() {
        let h = headers_with_ct("Text/X-Yaml");
        assert_eq!(
            parse_content_type(&h),
            Some(SpecFormat::Yaml),
            "Content-Type matching must be case-insensitive per RFC 7231"
        );
    }

    #[test]
    fn parse_content_type_unknown_returns_none() {
        let h = headers_with_ct("text/plain");
        assert_eq!(parse_content_type(&h), None);
    }

    #[test]
    fn parse_content_type_missing_returns_none() {
        let h = HeaderMap::new();
        assert_eq!(parse_content_type(&h), None);
    }

    // -----------------------------------------------------------------------
    // Accept header negotiation
    // -----------------------------------------------------------------------

    fn headers_with_accept(accept: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("accept", accept.parse().unwrap());
        h
    }

    #[test]
    fn negotiate_accept_json_with_json_stored_is_identity() {
        let h = headers_with_accept("application/json");
        assert_eq!(negotiate_accept(&h, SpecFormat::Json), SpecFormat::Json);
    }

    // -----------------------------------------------------------------------
    // Format conversion
    // -----------------------------------------------------------------------

    #[test]
    fn convert_yaml_to_json_roundtrip() {
        let yaml = b"openapi: '3.0.3'\ninfo:\n  title: Test\n  version: '1.0'\n";
        let json_bytes = convert_format(yaml, SpecFormat::Yaml, SpecFormat::Json).unwrap();
        let val: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(val["openapi"].as_str(), Some("3.0.3"));
        assert_eq!(val["info"]["title"].as_str(), Some("Test"));
    }

    #[test]
    fn convert_json_to_yaml_roundtrip() {
        let json = br#"{"openapi":"3.0.3","info":{"title":"Test","version":"1.0"}}"#;
        let yaml_bytes = convert_format(json, SpecFormat::Json, SpecFormat::Yaml).unwrap();
        let val: serde_yaml::Value = serde_yaml::from_slice(&yaml_bytes).unwrap();
        let title = val["info"]["title"].as_str().unwrap_or("");
        assert_eq!(title, "Test");
    }

    #[test]
    fn convert_same_format_is_identity() {
        let input = b"hello world";
        assert_eq!(
            convert_format(input, SpecFormat::Json, SpecFormat::Json).unwrap(),
            input
        );
    }

    #[test]
    fn max_spec_decompress_bytes_saturates() {
        assert_eq!(max_spec_decompress_bytes(25), 50 * 1024 * 1024);
        assert_eq!(max_spec_decompress_bytes(usize::MAX), usize::MAX);
    }

    // -----------------------------------------------------------------------
    // Error → HTTP status mapping
    // -----------------------------------------------------------------------

    #[test]
    fn payload_too_large_maps_to_413() {
        let resp = error_response(ApiSpecError::PayloadTooLarge(25));
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Body-collection failures must surface a generic 400 with no leaked
    /// transport details — the underlying error is logged via `tracing::warn`
    /// instead. Regression guard against an earlier shape that forwarded the
    /// raw hyper error string into the response body.
    #[tokio::test]
    async fn body_collect_error_returns_generic_400() {
        let resp = error_response(ApiSpecError::BodyCollect);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = resp.into_body().collect().await.unwrap();
        let body = String::from_utf8(body.to_bytes().to_vec()).unwrap();
        assert!(body.contains("Failed to read request body"));
    }

    #[test]
    fn extract_error_maps_to_400() {
        let resp = error_response(ApiSpecError::Extract(ExtractError::MissingProxyExtension));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn validation_failures_maps_to_422() {
        let resp = error_response(ApiSpecError::ValidationFailures {
            spec_version: "3.1.0".to_string(),
            failures: vec![],
        });
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn not_found_maps_to_404() {
        let resp = error_response(ApiSpecError::NotFound);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn conflict_maps_to_409() {
        let resp = error_response(ApiSpecError::Conflict("dup".to_string()));
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn mongo_doc_too_large_maps_to_413() {
        let resp = error_response(ApiSpecError::MongoDocTooLarge);
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn no_database_maps_to_503() {
        let resp = error_response(ApiSpecError::NoDatabase);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn internal_maps_to_500() {
        let resp = error_response(ApiSpecError::Internal("boom".to_string()));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // -----------------------------------------------------------------------
    // DB error string classification
    // -----------------------------------------------------------------------

    #[test]
    fn classify_unique_constraint_as_conflict() {
        assert!(matches!(
            classify_db_error_str("UNIQUE constraint failed: proxies.id"),
            ApiSpecError::Conflict(_)
        ));
    }

    #[test]
    fn classify_duplicate_key_as_conflict() {
        assert!(matches!(
            classify_db_error_str("duplicate key value violates unique constraint"),
            ApiSpecError::Conflict(_)
        ));
    }

    #[test]
    fn classify_proxy_route_conflict_as_conflict() {
        assert!(matches!(
            classify_db_error_str(PROXY_ROUTE_CONFLICT_ERROR),
            ApiSpecError::Conflict(_)
        ));
    }

    #[test]
    fn classify_mongo_doc_limit() {
        assert!(matches!(
            classify_db_error_str("MongoDB document limit exceeded for collection"),
            ApiSpecError::MongoDocTooLarge
        ));
    }

    #[test]
    fn classify_not_found_row_missing() {
        assert!(matches!(
            classify_db_error_str("RowNotFound: no rows returned"),
            ApiSpecError::NotFound
        ));
    }

    #[test]
    fn classify_typed_sqlx_row_not_found() {
        assert!(matches!(
            classify_db_error(anyhow::Error::new(sqlx::Error::RowNotFound)),
            ApiSpecError::NotFound
        ));
    }

    #[test]
    fn classify_transient_db_connectivity_as_service_unavailable() {
        for err in [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
            sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection refused",
            )),
        ] {
            let classified = classify_db_error(anyhow::Error::new(err));
            assert!(
                matches!(classified, ApiSpecError::DatabaseUnavailable),
                "expected DatabaseUnavailable, got {classified:?}"
            );
            let resp = error_response(classified);
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn classify_schema_does_not_exist_as_internal() {
        assert!(matches!(
            classify_db_error_str(
                r#"error returned from database: relation "api_specs" does not exist"#
            ),
            ApiSpecError::Internal(_)
        ));
    }

    #[test]
    fn classify_column_does_not_exist_as_internal() {
        assert!(matches!(
            classify_db_error_str(
                r#"error returned from database: column "resource_hash" does not exist"#
            ),
            ApiSpecError::Internal(_)
        ));
    }

    #[test]
    fn classify_generic_error_as_internal() {
        assert!(matches!(
            classify_db_error_str("connection reset by peer"),
            ApiSpecError::Internal(_)
        ));
    }

    // -----------------------------------------------------------------------
    // List param parsing
    // -----------------------------------------------------------------------

    #[test]
    fn parse_list_filter_defaults() {
        let uri: hyper::Uri = "/api-specs".parse().unwrap();
        let f = parse_list_filter(&uri).expect("parse failed");
        assert_eq!(f.limit, 50);
        assert_eq!(f.offset, 0);
    }

    #[test]
    fn parse_list_filter_custom() {
        let uri: hyper::Uri = "/api-specs?limit=10&offset=20".parse().unwrap();
        let f = parse_list_filter(&uri).expect("parse failed");
        assert_eq!(f.limit, 10);
        assert_eq!(f.offset, 20);
    }

    #[test]
    fn parse_list_filter_clamps_max() {
        let uri: hyper::Uri = "/api-specs?limit=9999".parse().unwrap();
        let f = parse_list_filter(&uri).expect("parse failed");
        assert_eq!(f.limit, 200);
    }

    #[test]
    fn parse_list_filter_invalid_updated_since_returns_400() {
        let uri: hyper::Uri = "/api-specs?updated_since=not-a-date".parse().unwrap();
        let err = parse_list_filter(&uri).unwrap_err();
        assert!(
            matches!(err, ApiSpecError::BadRequest(_)),
            "invalid updated_since must return 400; got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Item 5 — sort_json_keys depth limit
    // -----------------------------------------------------------------------

    #[test]
    fn test_sort_json_keys_depth_limit() {
        // Valid generated openapi_validator / mcp_gateway configs up to
        // MAX_OPENAPI_VALIDATOR_CONFIG_DEPTH (64 container levels with scalar
        // leaves) must succeed so PUT can match them without returning 500.
        let mut depth_64 = serde_json::json!({"leaf": "value"});
        for _ in 0..(MAX_SORT_JSON_DEPTH - 1) {
            depth_64 = serde_json::json!({"nested": depth_64});
        }
        assert!(
            sort_json_keys(&depth_64, MAX_SORT_JSON_DEPTH).is_ok(),
            "sort_json_keys must accept valid depth-{} configs",
            MAX_SORT_JSON_DEPTH
        );

        // 65 container levels exceeds MAX_SORT_JSON_DEPTH (64) and must fail.
        let depth_65 = serde_json::json!({"nested": depth_64});
        let result = sort_json_keys(&depth_65, MAX_SORT_JSON_DEPTH);
        assert!(
            result.is_err(),
            "sort_json_keys must reject configs nested deeper than MAX_SORT_JSON_DEPTH ({})",
            MAX_SORT_JSON_DEPTH
        );
    }

    // -----------------------------------------------------------------------
    // Item 8 — title_contains wildcard rejection
    // -----------------------------------------------------------------------

    #[test]
    fn list_with_title_contains_wildcard_returns_400_percent() {
        let uri: hyper::Uri = "/api-specs?title_contains=foo%25bar".parse().unwrap();
        let err = parse_list_filter(&uri).unwrap_err();
        assert!(
            matches!(err, ApiSpecError::BadRequest(_)),
            "percent-sign in title_contains must return 400; got: {err:?}"
        );
    }

    #[test]
    fn list_with_title_contains_wildcard_returns_400_underscore() {
        // `_` is a SQL single-char wildcard; literal underscore must be rejected.
        let uri: hyper::Uri = "/api-specs?title_contains=foo_bar".parse().unwrap();
        let err = parse_list_filter(&uri).unwrap_err();
        assert!(
            matches!(err, ApiSpecError::BadRequest(_)),
            "underscore in title_contains must return 400; got: {err:?}"
        );
    }

    #[test]
    fn list_with_title_contains_wildcard_returns_400_backslash() {
        // URL-encode the backslash (%5C) so the URI parses.
        let uri: hyper::Uri = "/api-specs?title_contains=foo%5Cbar".parse().unwrap();
        let err = parse_list_filter(&uri).unwrap_err();
        assert!(
            matches!(err, ApiSpecError::BadRequest(_)),
            "backslash in title_contains must return 400; got: {err:?}"
        );
    }

    #[test]
    fn list_with_title_contains_plain_text_is_allowed() {
        let uri: hyper::Uri = "/api-specs?title_contains=MyApi".parse().unwrap();
        let f = parse_list_filter(&uri).expect("plain text must be allowed");
        assert_eq!(
            f.title_contains.as_deref(),
            Some("MyApi"),
            "plain title_contains must be accepted unchanged"
        );
    }

    // -----------------------------------------------------------------------
    // Item 10 — percent_decode rejects invalid UTF-8
    // -----------------------------------------------------------------------

    #[test]
    fn list_with_invalid_percent_encoding_returns_400() {
        // %80 is an invalid UTF-8 lead byte (continuation byte without start byte).
        let uri: hyper::Uri = "/api-specs?title_contains=%80invalid".parse().unwrap();
        let err = parse_list_filter(&uri).unwrap_err();
        assert!(
            matches!(err, ApiSpecError::BadRequest(_)),
            "invalid percent-encoding must return 400; got: {err:?}"
        );
    }

    #[test]
    fn percent_decode_valid_ascii_sequence() {
        // %41 = 'A', %42 = 'B' — valid UTF-8, must decode correctly.
        assert_eq!(percent_decode("%41%42C").unwrap(), "ABC");
    }

    #[test]
    fn percent_decode_invalid_utf8_returns_err() {
        // %ED%A0%80 is a surrogate code point — invalid UTF-8.
        assert!(
            percent_decode("%ED%A0%80").is_err(),
            "invalid UTF-8 byte sequence must be rejected"
        );
    }
}
