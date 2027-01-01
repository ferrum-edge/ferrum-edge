//! Tests for admin API validation improvements.
//!
//! Tests credential type whitelist, credential redaction coverage,
//! and validation constants.

use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;

#[test]
fn test_proxy_and_plugin_writes_run_plugin_graph_candidate_validation() {
    let source = include_str!("../../../src/admin/crud.rs");
    assert!(
        source.contains("validate_candidate_plugin_graph("),
        "cross-resource plugin checks must share one candidate graph"
    );
    assert!(
        source.contains("validate_plugin_composition_candidate(candidate, http_client)"),
        "admin candidates must enforce HMAC and correlation-ID composition"
    );
    assert!(
        source.contains("validate_tcp_connection_throttle_attachments(candidate)"),
        "admin candidates must reject unsupported TCP-throttle attachments"
    );
    assert!(
        source.matches("validate_plugin_graph_candidates(").count() >= 3,
        "the helper definition plus Proxy and PluginConfig admission calls must exist"
    );
    assert!(
        source.matches("std::slice::from_ref(resource)").count() >= 2,
        "both resource write paths must overlay their candidate"
    );
    let validation = source
        .rfind("validate_plugin_graph_candidates(")
        .expect("candidate validation call must exist");
    let persistence = source
        .rfind("resource.prepare_for_write()")
        .expect("CRUD persistence boundary must exist");
    assert!(
        validation < persistence,
        "candidate composition must be rejected before persistence"
    );
}

#[test]
fn proxy_and_api_spec_deletes_validate_the_post_cascade_plugin_graph() {
    let crud = include_str!("../../../src/admin/crud.rs");
    assert!(
        crud.contains("validate_plugin_graph_proxy_deletion_candidate("),
        "direct Proxy deletion must build the post-cascade graph"
    );
    assert!(
        crud.contains(
            "validate_plugin_graph_proxy_deletion_candidate(db, state, namespace, &existing.id)"
        ),
        "Proxy::before_delete must reject the candidate before persistence"
    );
    assert!(
        crud.contains("plugin.proxy_id.as_deref() != Some(removed_proxy_id)"),
        "the candidate must mirror proxy-scoped plugin cascade deletion"
    );
    assert!(
        crud.contains("plugin.scope != PluginScope::ProxyGroup"),
        "the candidate must mirror orphaned proxy-group cleanup"
    );

    let api_specs = include_str!("../../../src/admin/api_specs/handlers.rs");
    let validation = api_specs
        .rfind("validate_plugin_graph_proxy_deletion_candidate(")
        .expect("API-spec DELETE must validate its proxy cascade");
    let persistence = api_specs
        .rfind("persistence_db.delete_api_spec(&settlement_namespace, &persistence_id)")
        .expect("settled API-spec DELETE persistence call");
    assert!(validation < persistence);
}

#[test]
fn test_batch_writes_run_plugin_graph_candidate_validation() {
    let source = include_str!("../../../src/admin/mod.rs");
    assert!(
        source.contains("crud::validate_plugin_graph_candidates("),
        "batch Proxy and PluginConfig admission must validate the candidate chain"
    );
    assert!(source.contains("&batch.proxies,"));
    assert!(source.contains("&batch.plugin_configs,"));
    assert!(
        source.contains("if batch_submits_plugin_graph(&batch)"),
        "HTTP-only proxy chunks with empty associations must skip the plugin-graph snapshot"
    );
}

#[test]
fn batch_create_admission_uses_point_uniqueness_instead_of_namespace_snapshot() {
    let source = include_str!("../../../src/admin/mod.rs");
    let handler_start = source
        .find("// ---- Batch Create ----")
        .expect("batch create section");
    let handler_end = source[handler_start..]
        .find("\n// ---- Backup & Restore ----")
        .expect("backup section follows batch")
        + handler_start;
    let handler = &source[handler_start..handler_end];

    assert!(
        handler.contains("if batch_needs_consumer_snapshot(&batch)"),
        "full consumer snapshot is only for mTLS/HMAC credential or mTLS plugin candidates"
    );
    let snapshot_gate = handler
        .split("fn batch_needs_consumer_snapshot(batch: &RestorePayload) -> bool {")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("consumer snapshot gate body");
    assert!(
        snapshot_gate.contains("plugin.plugin_name == \"mtls_auth\""),
        "an mTLS plugin batch must load consumers before enabling the policy"
    );
    let snapshot = handler
        .find("load_namespace_snapshot(namespace)")
        .expect("gated snapshot load remains for mTLS/HMAC candidates");
    let gate = handler
        .find("if batch_needs_consumer_snapshot(&batch)")
        .expect("consumer snapshot gate");
    assert!(
        gate < snapshot,
        "load_namespace_snapshot must stay behind the credential-snapshot gate"
    );
    assert!(
        handler.contains("batch_existing_resource_conflict("),
        "existing-resource uniqueness must run as indexed lookups"
    );
    assert!(
        handler.contains("check_listen_path_unique("),
        "HTTP route uniqueness must use the host-overlap point query"
    );
    assert!(
        handler.contains("check_consumer_identity_unique("),
        "consumer identity uniqueness must use the identity-index point query"
    );
    // Issue #8262: bulk reads decide whether those point queries are needed.
    for prefilter in [
        "UniqueValue::ConsumerIdentity",
        "UniqueValue::KeyauthKey",
        "UniqueValue::MtlsIdentity",
        "UniqueValue::ProxyName",
        "UniqueValue::UpstreamName",
        ".stored_route_keys(",
        "get_upstreams_by_ids(",
    ] {
        assert!(
            handler.contains(prefilter),
            "batch admission must read {prefilter} in bulk"
        );
    }
    assert!(
        !handler.contains("db.get_upstream("),
        "persisted upstream references must be read in bulk"
    );

    let crud = include_str!("../../../src/admin/crud.rs");
    let plugin_graph = crud
        .split("pub(crate) async fn validate_plugin_graph_candidates(")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(crate) async fn validate_plugin_graph_proxy_deletion_candidate(")
                .next()
        })
        .expect("plugin-graph candidate helper");
    assert!(
        plugin_graph.contains("load_namespace_policy_graph(namespace)"),
        "plugin-graph admission must not decode every Consumer row"
    );
    assert!(
        !plugin_graph.contains("load_namespace_snapshot(namespace)"),
        "plugin-graph admission must not load the full namespace snapshot"
    );
    assert!(
        plugin_graph.contains("load_namespace_policy_neighborhood(namespace, &scope)"),
        "plugin-graph admission must load only the write's neighborhood when it can (issue #6056)"
    );
}

#[test]
fn test_plugin_graph_mutations_run_prospective_validation_before_persistence() {
    let crud_source = include_str!("../../../src/admin/crud.rs");
    assert!(crud_source.contains("validate_transaction_log_schema_candidates("));
    assert!(crud_source.contains("std::slice::from_ref(resource)"));
    assert!(crud_source.contains("Some(&existing.id)"));
    assert!(crud_source.contains(".chain(replaced_plugins.iter())"));
    assert!(crud_source.contains("is_enabled_config_graph_participant(resource)"));
    assert!(crud_source.contains("const SERIALIZE_NAMESPACE_CONFIG_ADMISSION: bool = true;"));
    // Upstream must take the durable namespace config admission lease like
    // Proxy/Consumer/PluginConfig — the advisory name precheck alone is
    // raceable across admin instances (issue #2999).
    let upstream_impl = crud_source
        .find("impl AdminResource for Upstream")
        .expect("Upstream AdminResource impl");
    let next_impl = crud_source[upstream_impl + 1..]
        .find("impl AdminResource for ")
        .map(|offset| upstream_impl + 1 + offset)
        .unwrap_or(crud_source.len());
    assert!(
        crud_source[upstream_impl..next_impl]
            .contains("const SERIALIZE_NAMESPACE_CONFIG_ADMISSION: bool = true;"),
        "Upstream must set SERIALIZE_NAMESPACE_CONFIG_ADMISSION = true"
    );
    assert!(crud_source.contains("tokio::task::spawn_blocking(move ||"));
    assert!(crud_source.contains("try_acquire_namespace_config_admission_lease("));
    assert!(crud_source.contains("renew_namespace_config_admission_lease("));
    assert!(crud_source.contains("release_namespace_config_admission_lease("));
    assert!(crud_source.contains("guard.ensure_held()"));
    assert!(crud_source.contains("run_to_completion_while_held"));
    assert!(crud_source.contains("NamespaceConfigAdmissionCompletion::Lost"));
    assert!(crud_source.contains("immediately_succeeds_generation"));
    assert!(crud_source.contains("InterveningWriteRecovery::KeepCurrent"));
    assert!(crud_source.contains("persist_delete_to_settlement("));
    assert!(crud_source.contains("audit::spawn_with_request_slot(persist_delete_to_settlement("));
    assert!(crud_source.contains("lease was lost before persistence started"));
    assert!(crud_source.contains("mark_mtls_dns_admission_unavailable(anyhow::anyhow!("));
    assert!(crud_source.contains("late_create_compensation_safe("));
    assert!(crud_source.contains("late plugin delete compensation could not restore proxy"));
    assert!(crud_source.contains("late_delete_api_spec_snapshot("));
    assert!(crud_source.contains("db.get_api_spec_by_proxy(namespace, &previous.id)"));
    assert!(crud_source.contains("&api_spec_snapshot.additional_upstreams,"));
    assert!(crud_source.contains("db.restore_api_spec_bundle("));
    assert!(crud_source.contains("&http_client,"));
    assert!(crud_source.contains("affected_upstreams"));
    assert!(crud_source.contains("task.abort();"));
    assert!(crud_source.contains("tokio::time::timeout("));
    assert!(crud_source.contains("drop(local);"));

    let graph_validation = crud_source
        .rfind("validate_transaction_log_schema_candidates(")
        .expect("delete candidate validation call must exist");
    let persistence = crud_source
        .rfind("resource.prepare_for_write()")
        .expect("CRUD persistence boundary must exist");
    assert!(
        graph_validation < persistence,
        "prospective graph validation must run before CRUD persistence"
    );

    let batch_source = include_str!("../../../src/admin/mod.rs");
    assert!(batch_source.contains("crud::validate_transaction_log_schema_candidates("));
    assert!(batch_source.contains("&batch.plugin_configs,"));
    assert!(batch_source.contains("is_enabled_config_graph_participant"));
    // Restore payload admission lives in `restore_admission.rs` (issue
    // #7532), shared with `ferrum-edge validate --backup`; the candidate
    // pipeline it calls stays in `mod.rs`.
    let admission_source = include_str!("../../../src/admin/restore_admission.rs");
    let restore_validator = batch_source
        .find("fn restore_candidate_validation_errors(")
        .expect("restore candidate validator must exist");
    let restore_handler = batch_source
        .find("async fn handle_restore(")
        .expect("restore handler must exist");
    assert!(
        batch_source[restore_validator..restore_handler]
            .contains(".validate_resource_ids(ValidationAction::Collect)"),
        "restore must reject malformed resource IDs/namespaces before persistence"
    );
    assert!(
        batch_source[restore_handler..].contains("tokio::task::spawn_blocking(move ||"),
        "restore graph construction must run off the Tokio worker"
    );
    assert!(
        batch_source[restore_handler..].contains("restore_admission::admit_restore_payload("),
        "restore must use the shared blocking admission"
    );
    assert!(
        admission_source.contains("super::restore_candidate_validation_errors("),
        "shared admission must run the restore candidate validator"
    );
    assert!(
        admission_source.contains("candidate.normalize_fields()"),
        "restore must normalize the actual candidate before validation"
    );
    assert!(
        !admission_source.contains("payload.proxies.clone()"),
        "restore must not validate a disposable clone of the wire payload"
    );
    assert!(
        admission_source.contains("payload.proxies = candidate.proxies"),
        "restore must persist the validated canonical instance"
    );
    assert!(
        batch_source
            .matches("crud::lock_namespace_config_admission(")
            .count()
            >= 5,
        "batch and restore mutations and their recovery paths must share namespace admission"
    );
    assert!(
        batch_source
            .matches(".run_to_completion_while_held(")
            .count()
            >= 5,
        "batch and restore persistence must preserve concrete outcomes across lease loss"
    );
    // `POST /batch` is all-or-nothing (issue #2401): one backend transaction
    // spans every dependency phase and every chunk, and the authorizing lease is
    // re-verified inside it. There is deliberately no compensating rollback for
    // batch create to fail — the transaction simply does not commit.
    assert!(batch_source.contains("db.ensure_atomic_batch_supported()"));
    assert!(batch_source.contains("batch_create_config_graph_atomically(&graph,"));
    assert!(batch_source.contains("Some(namespace_config_admission_guard.lease_ref())"));
    assert!(
        !batch_source.contains("rollback_failed_batch_create("),
        "batch create must not reintroduce compensating rollback"
    );
    assert!(
        !batch_source.contains("StatusCode::MULTI_STATUS"),
        "batch create must not reintroduce a partial-success response"
    );
    assert!(batch_source.contains("immediately_succeeds_generation(lost_generation)"));
    assert_eq!(
        batch_source
            .matches("acquire_credential_namespace_admission(db.clone(), namespace)")
            .count(),
        4,
        "every credential read/modify/write endpoint must take namespace admission"
    );
    assert!(batch_source.contains("async fn recover_late_credential_update("));
    assert!(batch_source.contains("async fn release_guard(&self)"));
    assert!(batch_source.contains("participates_in_config_graph(plugin_config)"));
    assert!(batch_source.contains("admission.run_mutation(db.update_consumer(&consumer, mode))"));
    assert!(
        batch_source.contains("late credential update compensation found no matching consumer")
    );
    let sql_store_source = include_str!("../../../src/config/db_loader.rs");
    assert!(sql_store_source.contains("config_admission_locks"));
    assert!(sql_store_source.contains("config_admission_lease_now_sql"));
    assert!(sql_store_source.contains("SELECT generation FROM config_admission_locks"));
    assert!(sql_store_source.contains("additionally failed to release the claimed lease"));
    assert!(sql_store_source.contains("batch_create_plugin_configs_chunk(&graph_configs, mode)"));
    assert!(sql_store_source.contains("partition(crate::plugins::transaction_log_schema::"));
    assert!(sql_store_source.contains("unrelated_configs.chunks(Self::BATCH_CHUNK_SIZE)"));
    assert!(sql_store_source.contains(".bind(proxy.updated_at.to_rfc3339())"));
    assert!(sql_store_source.contains(".bind(consumer.updated_at.to_rfc3339())"));
    assert!(sql_store_source.contains(".bind(pc.updated_at.to_rfc3339())"));
    assert!(sql_store_source.contains(".bind(upstream.updated_at.to_rfc3339())"));
    let mongo_store_source = include_str!("../../../src/config/mongo_store.rs");
    assert!(mongo_store_source.contains("config_admission_locks"));
    assert!(mongo_store_source.contains("server_time_lease_acquire_pipeline"));
    assert!(mongo_store_source.contains("\"generation\""));

    let pipeline_source = include_str!("../../../src/config/validation_pipeline.rs");
    assert!(pipeline_source.contains("transaction_log_schema::validate_config_graph("));

    let api_spec_source = include_str!("../../../src/admin/api_specs/handlers.rs");
    assert!(api_spec_source.contains("validate_transaction_log_schema_candidates("));
    assert!(
        api_spec_source.contains("validate_transaction_log_schema_api_spec_replacement_candidate(")
    );
    assert_eq!(
        api_spec_source
            .matches(
                "crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await",
            )
            .count(),
        3,
        "API-spec POST, PUT, and DELETE must serialize through persistence"
    );
    assert!(api_spec_source.contains("run_api_spec_persistence_while_held("));
    assert_eq!(
        api_spec_source
            .matches("return Ok(error_response(ApiSpecError::AdmissionUnavailable(")
            .count(),
        3,
        "API-spec POST, PUT, and DELETE lease failures must report admission outages"
    );
    assert!(api_spec_source.contains("enum ApiSpecLateWriteRecovery"));
    assert!(api_spec_source.contains("ApiSpecLateWriteRecovery::Retained"));
    let post_lock = api_spec_source
        .find("crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await")
        .expect("POST admission guard");
    let post_persist = api_spec_source
        .find("persistence_db.submit_api_spec_bundle(&persistence_bundle, &persistence_spec)")
        .expect("POST persistence");
    assert!(post_lock < post_persist);
    let put_lock = api_spec_source[post_lock + 1..]
        .find("crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await")
        .map(|position| position + post_lock + 1)
        .expect("PUT admission guard");
    let put_persist = api_spec_source
        .find("persistence_db.replace_api_spec_bundle(&persistence_bundle, &persistence_spec)")
        .expect("PUT persistence");
    assert!(put_lock < put_persist);
    let delete_lock = api_spec_source[put_lock + 1..]
        .find("crate::admin::crud::lock_namespace_config_admission(db.clone(), namespace).await")
        .map(|position| position + put_lock + 1)
        .expect("DELETE admission guard");
    let delete_persist = api_spec_source
        .find("persistence_db.delete_api_spec(&settlement_namespace, &persistence_id)")
        .expect("DELETE persistence");
    let delete_validation = api_spec_source[delete_lock..]
        .find("validate_transaction_log_schema_api_spec_deletion_candidate(")
        .map(|position| position + delete_lock)
        .expect("DELETE prospective graph validation");
    assert!(delete_lock < delete_validation);
    assert!(delete_validation < delete_persist);
}

#[test]
fn proxy_admin_normalize_trims_allowed_methods() {
    let source = include_str!("../../../src/admin/crud.rs");
    let proxy_impl = source
        .find("impl AdminResource for Proxy")
        .expect("Proxy admin implementation must exist");
    let normalize = source[proxy_impl..]
        .find("fn normalize(&mut self)")
        .map(|offset| proxy_impl + offset)
        .expect("Proxy admin normalize");
    let region_end = source[normalize..]
        .find("fn validate(")
        .map(|offset| normalize + offset)
        .expect("Proxy admin validate follows normalize");
    let normalize = &source[normalize..region_end];
    assert!(
        normalize.contains("normalize_http_method_token"),
        "Admin Proxy normalize must trim+uppercase allowed_methods"
    );
    assert!(
        normalize.contains("self.normalize_fields()"),
        "Admin Proxy normalize must still run Proxy::normalize_fields"
    );
}

#[test]
fn direct_api_spec_proxy_delete_rereads_ownership_and_uses_atomic_restore() {
    let source = include_str!("../../../src/admin/crud.rs");
    let proxy_impl = source
        .find("impl AdminResource for Proxy")
        .expect("Proxy admin implementation must exist");
    let compensation = source[proxy_impl..]
        .find("async fn compensate_late_delete(")
        .map(|offset| proxy_impl + offset)
        .expect("Proxy DELETE must define late compensation");
    let snapshot = source[compensation..]
        .find("async fn late_delete_api_spec_snapshot(")
        .map(|offset| compensation + offset)
        .expect("Proxy compensation must have a bounded source region");
    let recovery = &source[compensation..snapshot];
    let snapshot_end = source[snapshot..]
        .find("async fn check_uniqueness(")
        .map(|offset| snapshot + offset)
        .expect("Proxy snapshot must have a bounded source region");
    let ownership_snapshot = &source[snapshot..snapshot_end];

    assert!(recovery.contains("proxy: previous.clone()"));
    assert!(recovery.contains("api_spec_snapshot.upstream.clone()"));
    assert!(recovery.contains("&api_spec_snapshot.additional_upstreams"));
    assert!(recovery.contains("&api_spec_snapshot.additional_plugins"));
    assert!(recovery.contains("&http_client"));
    assert!(!recovery.contains("db.submit_api_spec_bundle("));

    assert!(ownership_snapshot.contains("db.get_upstream(namespace, current_upstream_id)"));
    assert!(ownership_snapshot.contains("current.api_spec_id.is_none()"));
    // One batched authoritative read, never one read per plugin (issue #8278).
    assert!(ownership_snapshot.contains("load_plugin_configs_by_id(db, namespace, lookup_ids)"));
    assert!(!ownership_snapshot.contains(".get_plugin_config("));
    assert!(ownership_snapshot.contains("if let Some(owner) = plugin.api_spec_id.as_deref()"));
    assert!(ownership_snapshot.contains("validate_api_spec_proxy_plugin_association("));
    assert!(ownership_snapshot.contains("validate_api_spec_restore_inputs("));
    assert!(ownership_snapshot.contains("additional_upstreams,"));
    assert!(ownership_snapshot.contains("additional_plugins,"));

    let ownership_validation = source
        .find("async fn validate_direct_api_spec_proxy_delete_restore_ownership(")
        .expect("direct proxy DELETE must validate authoritative restore ownership");
    let ownership_validation = source[ownership_validation..]
        .split_once("async fn validate_transaction_log_schema_candidates(")
        .map(|(body, _)| body)
        .expect("ownership validation must have a bounded source region");
    assert!(ownership_validation.contains("load_plugin_configs_by_id("));
    assert!(!ownership_validation.contains(".get_plugin_config("));
    assert!(ownership_validation.contains(".get_upstream(namespace, upstream_id)"));
    assert!(ownership_validation.contains("owner != spec.id"));
    assert!(source[proxy_impl..].contains(
        "validate_direct_api_spec_proxy_delete_restore_ownership(db, namespace, existing)"
    ));
}

#[test]
fn api_spec_restore_contract_requires_the_configured_validation_client() {
    let backend = include_str!("../../../src/config/db_backend.rs");
    let restore = backend
        .find("async fn restore_api_spec_bundle(")
        .expect("DatabaseBackend restore contract");
    let replace = backend[restore..]
        .find("async fn replace_api_spec_bundle(")
        .map(|offset| restore + offset)
        .expect("end of DatabaseBackend restore contract");
    let contract = &backend[restore..replace];
    assert!(contract.contains("validation_http_client: &PluginHttpClient"));

    let recovered_graph = backend
        .find("pub(crate) async fn validate_api_spec_recovered_plugin_graph(")
        .expect("recovered plugin graph validator");
    let restore_inputs = backend[recovered_graph..]
        .find("pub(crate) fn validate_api_spec_restore_inputs(")
        .map(|offset| recovered_graph + offset)
        .expect("end of recovered plugin graph validator");
    let validation = &backend[recovered_graph..restore_inputs];
    assert!(validation.contains("http_client: &PluginHttpClient"));
    assert!(validation.contains("let http_client = http_client.clone();"));
    assert!(validation.contains("if !plugin.enabled"));
    assert!(!validation.contains("PluginHttpClient::default()"));
}

#[test]
fn api_spec_delete_snapshots_current_hand_upstream_for_atomic_restore() {
    let source = include_str!("../../../src/admin/api_specs/handlers.rs");
    let delete_start = source
        .find("pub async fn handle_delete_api_spec(")
        .expect("API-spec DELETE handler");
    let delete = &source[delete_start..];

    assert!(delete.contains("existing_proxy.upstream_id.as_deref()"));
    assert!(delete.contains("db.get_upstream(namespace, upstream_id)"));
    assert!(delete.contains("upstream.api_spec_id.is_none()"));
    assert!(delete.contains("crate::admin::crud::load_plugin_configs_by_id("));
    assert!(
        !delete.contains(".get_plugin_config("),
        "plugin ownership must be read in one batch, not one read per id (issue #8278)"
    );
    let validation = delete
        .find("validate_api_spec_restore_inputs(")
        .expect("API-spec DELETE must validate its restore snapshot");
    let compensation = delete
        .find("compensate_late_api_spec_delete(")
        .expect("API-spec DELETE must compensate a late persistence failure");
    assert!(validation < compensation);
    assert!(delete[validation..compensation].contains("&additional_upstreams,"));
    assert!(delete[compensation..].contains("additional_upstreams,"));
}

#[test]
fn test_batch_hmac_uniqueness_is_gated_on_submitted_hmac_consumers() {
    let source = include_str!("../../../src/admin/mod.rs");
    let gate = r#".any(|consumer| !consumer.credential_entries("hmac_auth").is_empty())"#;
    let validation = "candidate_config.validate_unique_hmac_credentials()";
    let gate_position = source
        .find(gate)
        .expect("batch admission must detect submitted HMAC consumers");
    let validation_position = source
        .find(validation)
        .expect("batch admission must validate the authoritative HMAC candidate");
    assert!(
        gate_position < validation_position,
        "legacy HMAC duplicates must not block unrelated batch writes"
    );
}

// --- Credential type whitelist tests ---

#[test]
fn test_allowed_credential_types_contains_expected() {
    let expected = &["basicauth", "keyauth", "jwt", "hmac_auth", "mtls_auth"];
    for cred_type in expected {
        assert!(
            ferrum_edge::admin::ALLOWED_CREDENTIAL_TYPES.contains(cred_type),
            "Expected '{}' to be in ALLOWED_CREDENTIAL_TYPES",
            cred_type
        );
    }
}

#[test]
fn test_disallowed_credential_types_rejected() {
    let disallowed = &[
        "admin_flag",
        "custom",
        "unknown",
        "",
        "BASICAUTH",
        "basic_auth",
    ];
    for cred_type in disallowed {
        assert!(
            !ferrum_edge::admin::ALLOWED_CREDENTIAL_TYPES.contains(cred_type),
            "Expected '{}' to NOT be in ALLOWED_CREDENTIAL_TYPES",
            cred_type
        );
    }
}

#[test]
fn test_credential_types_count() {
    // Ensure we have exactly the 5 known credential types
    assert_eq!(
        ferrum_edge::admin::ALLOWED_CREDENTIAL_TYPES.len(),
        5,
        "Expected exactly 5 allowed credential types"
    );
}

// --- Credential redaction tests ---

fn make_consumer(
    credentials: std::collections::HashMap<String, serde_json::Value>,
) -> ferrum_edge::config::types::Consumer {
    ferrum_edge::config::types::Consumer {
        labels: Default::default(),
        id: "test-consumer".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: "test-user".to_string(),
        custom_id: None,
        credentials,
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[test]
fn test_redact_basicauth_password_hash_by_omission() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!({"username": "alice", "password_hash": "$2b$12$realhashabcdef"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_basicauth_plaintext_password_by_omission() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!({"password": "must-not-escape"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_basic_credential_user_shape_failure_is_bad_request() {
    let mut credential = json!({
        "password": "x".repeat(ferrum_edge::config::types::MAX_CREDENTIAL_VALUE_LENGTH + 1)
    });

    let status =
        ferrum_edge::_test_support::prepare_basic_auth_credential_for_test(&mut credential)
            .expect_err("oversized Basic password must be rejected");

    assert_eq!(status, hyper::StatusCode::BAD_REQUEST);
    assert!(credential.get("password").is_some());
    assert!(credential.get("password_hash").is_none());
}

#[test]
fn test_basic_credential_server_configuration_failures_are_internal_errors() {
    assert_eq!(
        ferrum_edge::_test_support::basic_auth_server_configuration_status_for_test(None),
        Some(hyper::StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert_eq!(
        ferrum_edge::_test_support::basic_auth_server_configuration_status_for_test(Some("weak")),
        Some(hyper::StatusCode::INTERNAL_SERVER_ERROR)
    );
}

#[test]
fn test_disabled_basic_auth_config_skips_plugin_construction() {
    let now = UtcTimestamp::now();
    let mut plugin_config = ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: "disabled-basic-auth".to_string(),
        plugin_name: "basic_auth".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        // An unsupported field makes constructor invocation fail regardless of
        // process environment, so this deterministically proves the disabled
        // admin path does not construct the plugin.
        config: json!({"realm": "staged-but-unused"}),
        scope: ferrum_edge::config::types::PluginScope::Global,
        proxy_id: None,
        enabled: false,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    };

    assert!(
        ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config).is_ok()
    );

    plugin_config.enabled = true;
    assert!(
        ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config).is_err()
    );
}

/// Restore is destructive: every admission check must run before the namespace
/// clear, and it must cover the same contracts as `POST /batch`
/// (issues #4265, #4282, #4283).
#[test]
fn restore_admission_covers_batch_contracts_before_the_namespace_clear() {
    let source = include_str!("../../../src/admin/mod.rs");
    // The payload admission restore runs before the clear is shared with
    // `ferrum-edge validate --backup` (issue #7532).
    let admission = include_str!("../../../src/admin/restore_admission.rs");

    let pipeline_start = source
        .find("fn restore_candidate_validation_errors(")
        .expect("restore validation pipeline must exist");
    let pipeline_end = pipeline_start
        + source[pipeline_start..]
            .find(".run();")
            .expect("restore pipeline must terminate");
    let pipeline = &source[pipeline_start..pipeline_end];
    for step in [
        "validate_unique_upstream_names",
        "validate_unique_proxy_names",
    ] {
        assert!(
            pipeline.contains(step),
            "restore must reject duplicate names before the clear: {step}"
        );
    }

    let restore_start = source
        .find("async fn handle_restore(")
        .expect("restore handler must exist");
    let restore = &source[restore_start..];
    let clear = restore
        .find("delete_all_resources(")
        .expect("restore must clear the namespace");
    let admitted = restore
        .find("restore_admission::admit_restore_payload(")
        .expect("restore must run the shared payload admission");
    assert!(
        admitted < clear,
        "payload admission must run before the destructive namespace clear"
    );
    for check in [
        "candidate.validate_mtls_auth_compatibility()",
        "collect_plugin_config_admission_errors_with(",
        "validate_candidate_plugin_graph(",
        "hash_consumer_credentials(",
    ] {
        assert!(
            admission.contains(check),
            "shared restore admission must run {check}"
        );
    }

    // The plugin-name/definition admission helper is shared with batch, so the
    // two cannot drift apart: batch calls the state wrapper, restore admission
    // the explicit-client form the wrapper delegates to.
    assert!(source.contains("collect_plugin_config_admission_errors(state, &batch.plugin_configs"));
    assert!(source.contains("    collect_plugin_config_admission_errors_with(\n"));
}

#[test]
fn test_disabled_unknown_plugin_name_remains_invalid() {
    let now = UtcTimestamp::now();
    let plugin_config = ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: "disabled-unknown-plugin".to_string(),
        plugin_name: "not_a_registered_plugin".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config: json!({"staged": true}),
        scope: ferrum_edge::config::types::PluginScope::Global,
        proxy_id: None,
        enabled: false,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    };

    assert!(
        ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config).is_err()
    );
}

#[test]
fn test_admin_stdout_logging_validation_rejects_unknown_paths() {
    let now = UtcTimestamp::now();
    for (config, path) in [
        (
            json!({"filters": {"errors_only": true}}),
            "stdout_logging.filters",
        ),
        (
            json!({"filter": {"error_only": true}}),
            "stdout_logging.filter.error_only",
        ),
    ] {
        let plugin_config = ferrum_edge::config::types::PluginConfig {
            labels: Default::default(),
            id: format!("invalid-{path}"),
            plugin_name: "stdout_logging".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            config,
            scope: ferrum_edge::config::types::PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: now,
            updated_at: now,
        };
        let error =
            ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
                .expect_err("admin validation must reject unknown keys");
        assert!(error.contains(path), "expected {path} in {error}");
    }
}

#[test]
fn test_admin_stdout_logging_validation_preserves_null_defaults() {
    for (index, config) in [serde_json::Value::Null, json!({"filter": null})]
        .into_iter()
        .enumerate()
    {
        let plugin_config = ferrum_edge::config::types::PluginConfig {
            labels: Default::default(),
            id: format!("stdout-null-default-{index}"),
            plugin_name: "stdout_logging".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            config,
            scope: ferrum_edge::config::types::PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        };
        ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
            .expect("admin validation must preserve null defaults");
    }
}

#[test]
fn test_admin_transaction_log_schema_rejects_unknown_closed_object_keys() {
    let now = UtcTimestamp::now();
    for (id, config, expected_path) in [
        (
            "outer-key",
            json!({"schemas": {"audit": {}}, "strict": true}),
            "`config`: unknown configuration key(s): \"config.strict\"",
        ),
        (
            "derived-key",
            json!({
                "schemas": {
                    "audit": {
                        "derived_fields": [
                            {"name": "outcome", "kind": "outcome", "from": "status"}
                        ]
                    }
                }
            }),
            "unknown schema key \"from\" at `derived_fields[0]`",
        ),
        (
            "metadata-key",
            json!({
                "schemas": {
                    "audit": {
                        "metadata": {"mode": "flatten", "on_collison": "overwrite"}
                    }
                }
            }),
            "unknown schema key \"on_collison\" at `metadata`",
        ),
    ] {
        let plugin_config = ferrum_edge::config::types::PluginConfig {
            labels: Default::default(),
            id: id.to_string(),
            plugin_name: "transaction_log_schema".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            config,
            scope: ferrum_edge::config::types::PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: now,
            updated_at: now,
        };
        let error =
            ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
                .expect_err("admin constructor validation must reject unknown keys");
        assert!(error.contains(expected_path), "unexpected error: {error}");
    }
}

#[test]
fn test_basic_auth_audit_redaction_uses_one_shape_independent_marker() {
    let password_hash = format!("hmac_sha256:{}", "a".repeat(64));
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!([{
            "password_hash": password_hash.clone(),
            "credential_label": "must-not-escape"
        }]),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::config::types::redact_consumer_credentials_for_audit(&consumer);
    assert_eq!(redacted.credentials["basicauth"], "[REDACTED]");

    let serialized = serde_json::to_string(&redacted).expect("redacted consumer serializes");
    assert!(!serialized.contains("password_hash"));
    assert!(!serialized.contains("credential_label"));
    assert!(!serialized.contains("must-not-escape"));
    assert!(!serialized.contains(&password_hash));
}

#[test]
fn test_audit_redaction_omits_unknown_credential_values() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "custom_auth".to_string(),
        json!([{"api_token": "audit-must-not-disclose-this-secret"}]),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::config::types::redact_consumer_credentials_for_audit(&consumer);
    assert!(!redacted.credentials.contains_key("custom_auth"));
    let serialized = serde_json::to_string(&redacted).expect("redacted consumer serializes");
    assert!(!serialized.contains("audit-must-not-disclose-this-secret"));
}

#[test]
fn test_redact_hmac_auth_secret() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "hmac_auth".to_string(),
        json!({"username": "bob", "secret": "supersecret123"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    let hmac = redacted.credentials.get("hmac_auth").unwrap();
    assert_eq!(hmac[0]["secret"], "[REDACTED]");
    assert!(hmac[0].get("username").is_none());
}

#[test]
fn test_redact_jwt_secret() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!({"secret": "my-jwt-secret", "algorithm": "HS256"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    let jwt = redacted.credentials.get("jwt").unwrap();
    assert_eq!(jwt[0]["secret"], "[REDACTED]");
    assert!(jwt[0].get("algorithm").is_none());
}

#[test]
fn test_redact_keyauth_key() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "keyauth".to_string(),
        json!({"key": "api-key-value-0123456789"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    let keyauth = redacted.credentials.get("keyauth").unwrap();
    assert_eq!(keyauth[0]["key"], "[REDACTED]");
}

#[test]
fn test_redact_multiple_credential_types() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!({"username": "alice", "password_hash": "hash123"}),
    );
    credentials.insert(
        "hmac_auth".to_string(),
        json!({"username": "alice", "secret": "secret123"}),
    );
    credentials.insert(
        "keyauth".to_string(),
        json!({"key": "api-key-value-0123456789"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);

    assert!(!redacted.credentials.contains_key("basicauth"));
    assert_eq!(redacted.credentials["hmac_auth"][0]["secret"], "[REDACTED]");
    assert_eq!(redacted.credentials["keyauth"][0]["key"], "[REDACTED]");
}

#[test]
fn test_redact_mtls_identity_unchanged() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "mtls_auth".to_string(),
        json!({"identity": "CN=client.example.com"}),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    assert_eq!(
        redacted.credentials["mtls_auth"][0]["identity"],
        "CN=client.example.com"
    );
}

#[test]
fn test_redact_empty_credentials() {
    let consumer = make_consumer(std::collections::HashMap::new());
    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    assert!(redacted.credentials.is_empty());
}

// ---- Multi-credential array redaction tests ----

#[test]
fn test_redact_array_jwt_secrets() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!([
            {"secret": "old-secret", "algorithm": "HS256"},
            {"secret": "new-secret", "algorithm": "HS256"}
        ]),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    let jwt = redacted.credentials.get("jwt").unwrap();
    let arr = jwt.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["secret"], "[REDACTED]");
    assert!(arr[0].get("algorithm").is_none());
    assert_eq!(arr[1]["secret"], "[REDACTED]");
    assert!(arr[1].get("algorithm").is_none());
}

#[test]
fn test_redact_array_basicauth_passwords_by_omission() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!([
            {"password_hash": "hash-old"},
            {"password_hash": "hash-new"}
        ]),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_array_hmac_secrets() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "hmac_auth".to_string(),
        json!([
            {"secret": "secret-1"},
            {"secret": "secret-2"}
        ]),
    );
    let consumer = make_consumer(credentials);

    let redacted = ferrum_edge::admin::redact_consumer_credentials(&consumer);
    let hmac = redacted.credentials.get("hmac_auth").unwrap();
    let arr = hmac.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["secret"], "[REDACTED]");
    assert_eq!(arr[1]["secret"], "[REDACTED]");
}

fn recovery_plugin(
    id: &str,
    plugin_name: &str,
    config: serde_json::Value,
) -> ferrum_edge::config::types::PluginConfig {
    ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: plugin_name.to_string(),
        config,
        scope: ferrum_edge::config::types::PluginScope::Global,
        enabled: true,
        proxy_id: None,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[test]
fn intervening_clear_recovery_preserves_both_valid_schema_graphs() {
    let snapshot = ferrum_edge::config::types::GatewayConfig {
        plugin_configs: vec![
            recovery_plugin(
                "snapshot-schema",
                "transaction_log_schema",
                json!({"schemas": {"snapshot": {"summary_type": "both"}}}),
            ),
            recovery_plugin(
                "snapshot-logger",
                "stdout_logging",
                json!({"schema_ref": "snapshot"}),
            ),
        ],
        ..Default::default()
    };
    let current = ferrum_edge::config::types::GatewayConfig {
        plugin_configs: vec![
            recovery_plugin(
                "intervening-schema",
                "transaction_log_schema",
                json!({"schemas": {"intervening": {"summary_type": "both"}}}),
            ),
            recovery_plugin(
                "intervening-logger",
                "stdout_logging",
                json!({"schema_ref": "intervening"}),
            ),
        ],
        ..Default::default()
    };

    let candidate = ferrum_edge::_test_support::intervening_clear_recovery_candidate_for_test(
        snapshot, current,
    );
    let ids = candidate
        .plugin_configs
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(ids.len(), 4);
    assert!(ids.contains("snapshot-schema"));
    assert!(ids.contains("snapshot-logger"));
    assert!(ids.contains("intervening-schema"));
    assert!(ids.contains("intervening-logger"));
    ferrum_edge::_test_support::validate_transaction_log_schema_graph_for_test(&candidate)
        .expect("the additive recovery union must retain a valid schema graph");
}

#[test]
fn intervening_clear_recovery_keeps_current_ids_and_rejects_invalid_union() {
    let snapshot = ferrum_edge::config::types::GatewayConfig {
        plugin_configs: vec![
            recovery_plugin(
                "same-id",
                "transaction_log_schema",
                json!({"schemas": {"snapshot-only": {"summary_type": "both"}}}),
            ),
            recovery_plugin(
                "snapshot-schema",
                "transaction_log_schema",
                json!({"schemas": {"duplicate": {"summary_type": "both"}}}),
            ),
        ],
        ..Default::default()
    };
    let current = ferrum_edge::config::types::GatewayConfig {
        plugin_configs: vec![
            recovery_plugin(
                "same-id",
                "transaction_log_schema",
                json!({"schemas": {"current-wins": {"summary_type": "both"}}}),
            ),
            recovery_plugin(
                "intervening-schema",
                "transaction_log_schema",
                json!({"schemas": {"duplicate": {"summary_type": "both"}}}),
            ),
        ],
        ..Default::default()
    };

    let candidate = ferrum_edge::_test_support::intervening_clear_recovery_candidate_for_test(
        snapshot, current,
    );
    let same_id = candidate
        .plugin_configs
        .iter()
        .find(|plugin| plugin.id == "same-id")
        .expect("the current same-id resource must survive");
    assert!(same_id.config["schemas"].get("current-wins").is_some());
    assert!(same_id.config["schemas"].get("snapshot-only").is_none());

    let errors =
        ferrum_edge::_test_support::validate_transaction_log_schema_graph_for_test(&candidate)
            .expect_err("duplicate names across the recovery union must fail closed");
    assert!(errors.iter().any(|error| error.contains("duplicate")));
}

fn recovery_owned_proxy(
    proxy_id: &str,
    spec_id: Option<&str>,
) -> ferrum_edge::config::types::Proxy {
    serde_json::from_value(json!({
        "id": proxy_id,
        "namespace": "ferrum",
        "listen_path": format!("/{proxy_id}"),
        "backend_scheme": "http",
        "backend_host": "backend.example.com",
        "backend_port": 8080,
        "api_spec_id": spec_id
    }))
    .expect("recovery proxy")
}

fn recovery_api_spec(spec_id: &str, proxy_id: &str) -> ferrum_edge::config::types::ApiSpec {
    let raw = br#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{}}"#;
    ferrum_edge::config::types::ApiSpec {
        id: spec_id.to_string(),
        namespace: "ferrum".to_string(),
        proxy_id: proxy_id.to_string(),
        spec_version: "3.1.0".to_string(),
        spec_format: ferrum_edge::config::types::SpecFormat::Json,
        spec_content: ferrum_edge::admin::spec_codec::compress_gzip(raw).expect("compress"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: raw.len() as u64,
        content_hash: ferrum_edge::admin::spec_codec::sha256_hex(raw),
        title: None,
        info_version: None,
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec![],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: String::new(),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// An intervening writer that re-created the snapshot's proxy id — but not its
/// API spec — must not have that proxy silently re-parented to the snapshot
/// spec. The spec is skipped and reported instead of inserted against a resource
/// this replay never wrote.
#[test]
fn additive_rollback_skips_specs_whose_owning_proxy_id_was_recreated() {
    let snapshot = ferrum_edge::config::types::GatewayConfig {
        proxies: vec![recovery_owned_proxy("shared-proxy", Some("snapshot-spec"))],
        ..Default::default()
    };
    // The intervening writer owns `shared-proxy` now, and carries no api_spec.
    let current = ferrum_edge::config::types::GatewayConfig {
        proxies: vec![recovery_owned_proxy("shared-proxy", None)],
        ..Default::default()
    };

    let (replayed, skipped, cleared, proxy_ownership) =
        ferrum_edge::_test_support::plan_additive_rollback_api_specs_for_test(
            snapshot,
            vec![recovery_api_spec("snapshot-spec", "shared-proxy")],
            current,
            Vec::new(),
        );
    assert!(
        replayed.is_empty(),
        "the snapshot spec must not be replayed against the intervening proxy: {replayed:?}"
    );
    assert_eq!(skipped, 1, "the skipped spec must be reported");
    assert_eq!(cleared, 0);
    assert!(
        proxy_ownership.is_empty(),
        "the intervening proxy already exists, so nothing is replayed: {proxy_ownership:?}"
    );
}

/// When the whole owning snapshot graph is still absent, the spec replays and
/// keeps its ownership tag.
#[test]
fn additive_rollback_replays_specs_whose_owning_proxy_is_also_replayed() {
    let snapshot = ferrum_edge::config::types::GatewayConfig {
        proxies: vec![recovery_owned_proxy(
            "snapshot-proxy",
            Some("snapshot-spec"),
        )],
        ..Default::default()
    };
    let current = ferrum_edge::config::types::GatewayConfig {
        proxies: vec![recovery_owned_proxy("intervening-proxy", None)],
        ..Default::default()
    };

    let (replayed, skipped, cleared, proxy_ownership) =
        ferrum_edge::_test_support::plan_additive_rollback_api_specs_for_test(
            snapshot,
            vec![recovery_api_spec("snapshot-spec", "snapshot-proxy")],
            current,
            Vec::new(),
        );
    assert_eq!(replayed, vec!["snapshot-spec".to_string()]);
    assert_eq!(skipped, 0);
    assert_eq!(cleared, 0);
    assert_eq!(
        proxy_ownership,
        vec![(
            "snapshot-proxy".to_string(),
            Some("snapshot-spec".to_string())
        )]
    );
}

/// A replayed resource whose owning spec is not replayed (here the intervening
/// writer already owns that spec id) is restored hand-managed rather than being
/// handed to a spec that never generated it.
#[test]
fn additive_rollback_strips_ownership_tags_for_specs_it_cannot_replay() {
    let snapshot = ferrum_edge::config::types::GatewayConfig {
        proxies: vec![recovery_owned_proxy("snapshot-proxy", Some("shared-spec"))],
        ..Default::default()
    };
    let current = ferrum_edge::config::types::GatewayConfig::default();

    let (replayed, skipped, cleared, proxy_ownership) =
        ferrum_edge::_test_support::plan_additive_rollback_api_specs_for_test(
            snapshot,
            vec![recovery_api_spec("shared-spec", "snapshot-proxy")],
            current,
            vec!["shared-spec".to_string()],
        );
    assert!(replayed.is_empty());
    assert_eq!(skipped, 0, "an intervening-owned spec id is not a skip");
    assert_eq!(cleared, 1);
    assert_eq!(
        proxy_ownership,
        vec![("snapshot-proxy".to_string(), None)],
        "the replayed proxy must not be attached to the intervening spec"
    );
}

#[test]
fn late_api_spec_post_compensation_preserves_intervening_proxy_plugins() {
    let api_spec_source = include_str!("../../../src/admin/api_specs/handlers.rs");
    assert!(api_spec_source.contains("late_api_spec_create_compensation_safe("));
    assert!(api_spec_source.contains("current_proxy.plugins.len() != expected_associations.len()"));
    assert!(
        api_spec_source
            .contains("list_proxy_scoped_plugin_config_ids(&spec.namespace, &bundle.proxy.id)"),
        "compensation must check scoped plugins through the authoritative id-only reader"
    );
}

/// Issue #8279: one owned copy of the incoming document and bundle serves both
/// persistence and the late-write compensation, which only borrow it. PUT keeps
/// the previous graph as its own owned snapshot.
#[test]
fn api_spec_writes_share_the_incoming_graph_with_late_compensation() {
    let source = include_str!("../../../src/admin/api_specs/handlers.rs");
    for (handler, next, compensation) in [
        (
            "pub async fn handle_post_api_spec(",
            "pub async fn handle_put_api_spec(",
            "compensate_late_api_spec_create(",
        ),
        (
            "pub async fn handle_put_api_spec(",
            "pub async fn handle_get_api_spec(",
            "compensate_late_api_spec_replace(",
        ),
    ] {
        let body = source
            .split_once(handler)
            .and_then(|(_, rest)| rest.split_once(next))
            .map(|(body, _)| body)
            .unwrap_or_else(|| panic!("{handler} body"));
        let settlement = body
            .find("let settlement_db = db.clone();")
            .unwrap_or_else(|| panic!("{handler} settlement"));
        let settlement: String = body[settlement..]
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert!(settlement.contains("letpersistence_bundle=bundle;"));
        assert!(settlement.contains("letpersistence_spec=spec;"));
        for copy in ["bundle.clone()", "spec.clone()"] {
            assert!(
                !settlement.contains(copy),
                "{handler} must not copy the incoming graph: {copy}"
            );
        }
        assert!(
            settlement.contains(&format!(
                "{compensation}compensation_db,&persistence_bundle,&persistence_spec,"
            )),
            "{handler} compensation must borrow the written graph"
        );
    }
}

#[test]
fn late_api_spec_put_reconciles_the_current_schema_graph() {
    let api_spec_source = include_str!("../../../src/admin/api_specs/handlers.rs");
    assert!(api_spec_source.contains("current_transaction_log_schema_graph_is_valid("));
    assert!(
        api_spec_source.contains("validate_transaction_log_schema_api_spec_replacement_candidate(")
    );
    let put_compensation = api_spec_source
        .rfind("compensate_late_api_spec_replace(")
        .expect("PUT must provide late-write graph reconciliation");
    assert!(api_spec_source[put_compensation..].contains("true,"));
}

#[test]
fn ambiguous_namespace_admission_acquisition_has_owned_cleanup() {
    let crud_source = include_str!("../../../src/admin/crud.rs");
    assert!(crud_source.contains("struct PendingNamespaceConfigAdmissionClaim"));
    assert!(crud_source.contains("let (result_tx, result_rx) = tokio::sync::oneshot::channel()"));
    assert!(crud_source.contains("an ambiguous namespace config admission acquisition"));
    assert!(crud_source.contains("a cancelled namespace config admission acquisition"));
}

#[test]
fn backup_with_api_specs_holds_admission_across_config_and_document_reads() {
    let admin = include_str!("../../../src/admin/mod.rs");
    let backup_start = admin
        .find("async fn handle_backup(")
        .expect("backup handler");
    let restore_start = admin[backup_start..]
        .find("async fn handle_restore(")
        .map(|offset| backup_start + offset)
        .expect("restore handler after backup");
    let backup = &admin[backup_start..restore_start];

    // Guard before both authoritative reads; both reads live inside the
    // held-lease export helper so a concurrent API-spec mutation cannot mix
    // ownership tags from one generation with documents from another.
    let acquire = backup
        .find("crud::lock_namespace_config_admission(db.clone(), namespace).await")
        .expect("api_specs-emitting backup must acquire namespace admission");
    let run_held = backup
        .find("run_to_completion_while_held(build_consistent_api_specs_backup(")
        .expect("backup must observe the lease through export");
    let helper = admin
        .find("async fn build_consistent_api_specs_backup(")
        .expect("consistent api_specs export helper");
    let helper_end = admin[helper..]
        .find("async fn handle_backup(")
        .map(|offset| helper + offset)
        .expect("helper precedes handle_backup");
    let helper_body = &admin[helper..helper_end];
    assert!(helper_body.contains("FullConfigLoadPurpose::BackupExport"));
    assert!(helper_body.contains("list_api_specs_with_content(namespace)"));
    assert!(
        helper_body
            .find("load_full_config_for_purpose")
            .expect("config load")
            < helper_body
                .find("list_api_specs_with_content")
                .expect("spec load")
    );
    assert!(acquire < run_held);

    // Acquisition failure and lease loss must fail closed — never emit the
    // Lost payload as an authoritative database backup, and never fall through
    // to a silent database-sourced export without the guard.
    assert!(backup.contains("backup_admission_unavailable_response()"));
    assert!(backup.contains("backup_namespace_admission_acquire"));
    assert!(backup.contains("backup_namespace_admission_lost"));
    assert!(backup.contains("backup_namespace_admission_before_export"));
    assert!(backup.contains("NamespaceConfigAdmissionCompletion::Lost"));
    assert!(
        backup.contains("Filtered backups that explicitly omit `api_specs` skip this guard"),
        "narrow skip for filtered omit must stay documented in code"
    );
    // Cached fallback stays available only after a held-lease config load
    // failure, never after admission acquisition/loss.
    assert!(backup.contains("ConsistentApiSpecsBackup::ConfigUnavailable"));
}

#[test]
fn mongo_namespace_admission_uses_the_dedicated_lease_client() {
    let mongo_source = include_str!("../../../src/config/mongo_store.rs");
    assert!(mongo_source.contains("fn lease_db(&self) -> MongoDatabaseHandle"));
    assert!(mongo_source.contains("self.lease_db().run_command(doc! { \"hello\": 1 })"));
    assert!(mongo_source.contains("let lease_db = self.lease_db();"));
}

#[test]
fn late_restore_clear_validates_the_union_before_additive_replay() {
    let restore_source = include_str!("../../../src/admin/mod.rs");
    let recovery_start = restore_source
        .find("async fn restore_snapshot_after_intervening_clear(")
        .expect("restore must have an additive late-clear recovery path");
    let recovery_end = restore_source[recovery_start..]
        .find("/// Finalize a failed restore")
        .map(|offset| recovery_start + offset)
        .expect("additive recovery helper must have a bounded source region");
    let recovery = &restore_source[recovery_start..recovery_end];
    let graph_validation = recovery
        .find("validate_transaction_log_schema_graph_on_blocking_pool(")
        .expect("the merged durable graph must be validated");
    let persistence = recovery
        .find("persist_payload_resources(")
        .expect("missing snapshot resources must be replayed");
    assert!(graph_validation < persistence);
    // The replay itself does not check routes, so this is the only place that
    // protects the routes of the intervening writer.
    let route_check = recovery
        .find("replayed_routes_already_claimed(&missing.proxies, &current.proxies)")
        .expect("routes of the intervening writer must be compared");
    assert!(route_check < persistence);
    assert!(restore_source.contains("finish_failed_restore_after_intervening_clear("));
}

/// Ordinary Consumer responses omit `basicauth` and unknown/custom credential
/// types entirely, so a read-modify-write PUT of such a response must not
/// persist them as deleted.
#[test]
fn test_consumer_update_preserves_response_hidden_credential_types() {
    let jwt_secret = "j".repeat(32);
    let hmac_secret = "h".repeat(32);
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "basicauth".to_string(),
        json!([{"password_hash": format!("hmac_sha256:{}", "a".repeat(64))}]),
    );
    credentials.insert(
        "custom_auth".to_string(),
        json!([{"api_token": "custom-token-must-survive"}]),
    );
    credentials.insert("another_custom".to_string(), json!([{"opaque": "value"}]));
    credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "live-api-key-0123456789"}]),
    );
    credentials.insert("jwt".to_string(), json!([{"secret": jwt_secret.clone()}]));
    credentials.insert(
        "hmac_auth".to_string(),
        json!([{"secret": hmac_secret.clone()}]),
    );
    credentials.insert("mtls_auth".to_string(), json!([{"identity": "spiffe://a"}]));
    let stored = make_consumer(credentials);

    // Exactly what a client receives from GET /consumers/{id}.
    let mut round_tripped = ferrum_edge::config::types::redact_consumer_credentials(&stored);
    assert!(!round_tripped.credentials.contains_key("basicauth"));
    assert!(!round_tripped.credentials.contains_key("custom_auth"));
    assert!(!round_tripped.credentials.contains_key("another_custom"));
    round_tripped.acl_groups = vec!["editors".to_string()];

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut round_tripped,
        &stored,
    );

    // Types the projection cannot represent are restored verbatim.
    for hidden in ["basicauth", "custom_auth", "another_custom"] {
        assert_eq!(
            round_tripped.credentials.get(hidden),
            stored.credentials.get(hidden),
            "{hidden} must survive a response round trip"
        );
    }
    // Placeholder secrets are restored, never persisted literally.
    assert_eq!(
        round_tripped.credentials["keyauth"],
        json!([{"key": "live-api-key-0123456789"}])
    );
    assert_eq!(
        round_tripped.credentials["jwt"],
        json!([{"secret": jwt_secret}])
    );
    assert_eq!(
        round_tripped.credentials["hmac_auth"],
        json!([{"secret": hmac_secret}])
    );
    assert_eq!(
        round_tripped.credentials["mtls_auth"],
        json!([{"identity": "spiffe://a"}])
    );
    let serialized = serde_json::to_string(&round_tripped).expect("consumer serializes");
    assert!(!serialized.contains("[REDACTED]"));
    assert_eq!(round_tripped.acl_groups, vec!["editors".to_string()]);
}

/// Preservation must not make credentials undeletable or unwritable: a type the
/// ordinary response does represent is still removed by omission, and an
/// explicitly supplied hidden type still replaces the stored value.
#[test]
fn test_consumer_update_preserves_only_unexpressible_credential_state() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "old-api-key-0123456789"}]),
    );
    credentials.insert("mtls_auth".to_string(), json!([{"identity": "spiffe://a"}]));
    credentials.insert("custom_auth".to_string(), json!([{"api_token": "old"}]));
    credentials.insert(
        "basicauth".to_string(),
        json!([{"password_hash": format!("hmac_sha256:{}", "b".repeat(64))}]),
    );
    let stored = make_consumer(credentials);

    let mut updated = make_consumer(std::collections::HashMap::new());
    updated
        .credentials
        .insert("custom_auth".to_string(), json!([{"api_token": "new"}]));
    updated.credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "rotated-api-key-0123456789"}]),
    );

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut updated,
        &stored,
    );

    // Omitted projected types are deleted; explicit values win over preservation.
    assert!(!updated.credentials.contains_key("mtls_auth"));
    assert_eq!(
        updated.credentials["custom_auth"],
        json!([{"api_token": "new"}])
    );
    assert_eq!(
        updated.credentials["keyauth"],
        json!([{"key": "rotated-api-key-0123456789"}])
    );
    // Hidden types the request never mentioned are still preserved.
    assert_eq!(
        updated.credentials.get("basicauth"),
        stored.credentials.get("basicauth")
    );
}

/// A partially edited rotation set must restore only the placeholder entries.
#[test]
fn test_consumer_update_restores_placeholder_entries_positionally() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "first-live-key-0123456789"}, {"key": "second-live-key-0123456789"}]),
    );
    let stored = make_consumer(credentials);

    let mut updated = make_consumer(std::collections::HashMap::new());
    updated.credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "rotated-key-0123456789"}, {"key": "[REDACTED]"}]),
    );

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut updated,
        &stored,
    );

    assert_eq!(
        updated.credentials["keyauth"],
        json!([{"key": "rotated-key-0123456789"}, {"key": "second-live-key-0123456789"}])
    );
}

/// A backup taken from a database written before the HS256-only JWT contract
/// must still satisfy restore validation.
#[test]
fn test_backup_canonicalizes_legacy_jwt_credentials_only() {
    let first_secret = "j".repeat(32);
    let second_secret = "r".repeat(40);
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!([
            {"secret": first_secret.clone(), "algorithm": "HS256"},
            {"secret": second_secret.clone(), "algorithm": "HS256", "key_id": "rotation"},
        ]),
    );
    credentials.insert(
        "basicauth".to_string(),
        json!([{"password_hash": format!("hmac_sha256:{}", "a".repeat(64))}]),
    );
    credentials.insert(
        "custom_auth".to_string(),
        json!([{"api_token": "custom", "extra": {"nested": true}}]),
    );
    let stored = make_consumer(credentials);

    let exported =
        ferrum_edge::config::types::canonicalize_consumer_credentials_for_backup(&stored);

    // Rotation entries and order are preserved; ignored selectors are dropped.
    assert_eq!(
        exported.credentials["jwt"],
        json!([{"secret": first_secret}, {"secret": second_secret}])
    );
    // Every other credential type, including custom maps, is exported verbatim.
    assert_eq!(
        exported.credentials.get("basicauth"),
        stored.credentials.get("basicauth")
    );
    assert_eq!(
        exported.credentials.get("custom_auth"),
        stored.credentials.get("custom_auth")
    );
    // The canonical export is what restore validation accepts.
    exported
        .validate_fields()
        .expect("canonical backup must restore");
    // The stored consumer is never mutated.
    assert_eq!(
        stored.credentials["jwt"][0]["algorithm"],
        json!("HS256"),
        "backup export must not mutate stored credentials"
    );
}

/// Canonicalization must not invent a secret it cannot see: an entry with no
/// string `secret` is left alone so restore reports it instead of silently
/// dropping stored data.
#[test]
fn test_backup_leaves_unrepresentable_jwt_entries_untouched() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!([{"algorithm": "RS256", "public_key": "pem"}]),
    );
    let stored = make_consumer(credentials);

    let exported =
        ferrum_edge::config::types::canonicalize_consumer_credentials_for_backup(&stored);

    assert_eq!(exported.credentials["jwt"], stored.credentials["jwt"]);
    assert!(exported.validate_fields().is_err());
}

/// Restore requires every credential value to be a non-empty array of objects,
/// so a legacy single-object value must be wrapped during export or the backup
/// it produces is rejected by the very endpoint it exists for.
#[test]
fn test_backup_normalizes_legacy_single_object_credentials_to_arrays() {
    let secret = "s".repeat(32);
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!({"secret": secret.clone(), "algorithm": "HS256"}),
    );
    credentials.insert(
        "keyauth".to_string(),
        json!({"key": "legacy-key-0123456789"}),
    );
    let stored = make_consumer(credentials);
    assert!(
        stored.validate_fields().is_err(),
        "the legacy single-object shape is not restorable as stored"
    );

    let exported =
        ferrum_edge::config::types::canonicalize_consumer_credentials_for_backup(&stored);

    assert_eq!(exported.credentials["jwt"], json!([{"secret": secret}]));
    assert_eq!(
        exported.credentials["keyauth"],
        json!([{"key": "legacy-key-0123456789"}]),
        "types without a single-field rule keep their fields, only the shape changes"
    );
    exported
        .validate_fields()
        .expect("the canonical export must be restorable");
    assert!(
        stored.credentials["jwt"].is_object(),
        "backup export must not mutate stored credentials"
    );
}

/// A `[REDACTED]` placeholder is replaced with the stored entry's canonical
/// field, not the raw stored entry: restoring a legacy `jwt` row verbatim would
/// reintroduce an `algorithm` selector and fail validation, breaking an edit to
/// an unrelated field on the same Consumer.
#[test]
fn test_consumer_update_restores_legacy_jwt_entries_canonically() {
    let secret = "s".repeat(32);
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "jwt".to_string(),
        json!([{"secret": secret.clone(), "algorithm": "HS256"}]),
    );
    let stored = make_consumer(credentials);

    let mut round_tripped = ferrum_edge::config::types::redact_consumer_credentials(&stored);
    assert_eq!(
        round_tripped.credentials["jwt"],
        json!([{"secret": "[REDACTED]"}])
    );

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut round_tripped,
        &stored,
    );

    assert_eq!(
        round_tripped.credentials["jwt"],
        json!([{"secret": secret}]),
        "the placeholder resolves to the canonical secret, not the legacy object"
    );
    round_tripped
        .validate_fields()
        .expect("an unrelated edit to a legacy-JWT consumer must still validate");
}

/// The placeholder is a round-trip marker, never credential material. A
/// submitted placeholder with no stored entry at that index — an array the
/// client grew — is left in place and rejected by validation instead of being
/// silently stored or silently matched to an unrelated entry.
#[test]
fn test_consumer_update_rejects_unmatched_redaction_placeholders() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "live-key-0123456789"}]),
    );
    let stored = make_consumer(credentials);

    let mut submitted = ferrum_edge::config::types::redact_consumer_credentials(&stored);
    submitted.credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "[REDACTED]"}, {"key": "[REDACTED]"}]),
    );

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut submitted,
        &stored,
    );

    assert_eq!(
        submitted.credentials["keyauth"],
        json!([{"key": "live-key-0123456789"}, {"key": "[REDACTED]"}]),
        "only the index backed by a stored entry is restored"
    );
    let errors = submitted
        .validate_fields()
        .expect_err("an unmatched placeholder must not become a live API key");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("reserved redaction placeholder")),
        "expected a reserved-placeholder rejection, got {errors:?}"
    );
}

/// The preservation rule follows the projection itself, not a static type
/// list: an `mtls_auth` map the projection filters out entirely is hidden from
/// the client too, so a round-tripped response must not delete it.
#[test]
fn test_consumer_update_preserves_credentials_the_projection_filtered_out() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert("mtls_auth".to_string(), json!([{"identity": "   "}]));
    let stored = make_consumer(credentials);

    let mut round_tripped = ferrum_edge::config::types::redact_consumer_credentials(&stored);
    assert!(!round_tripped.credentials.contains_key("mtls_auth"));

    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut round_tripped,
        &stored,
    );

    assert_eq!(
        round_tripped.credentials.get("mtls_auth"),
        stored.credentials.get("mtls_auth")
    );
}

/// A partially visible mTLS map is just as lossy as one the projection omits
/// entirely. An unchanged response round-trip must restore the filtered rows,
/// while an edited mTLS value remains an intentional wholesale replacement.
#[test]
fn test_consumer_update_preserves_partially_filtered_mtls_credentials() {
    let mut credentials = std::collections::HashMap::new();
    credentials.insert(
        "mtls_auth".to_string(),
        json!([
            {"identity": "spiffe://visible"},
            {"identity": "   ", "legacy_private_field": "must-survive"}
        ]),
    );
    let stored = make_consumer(credentials);

    let projected = ferrum_edge::config::types::redact_consumer_credentials(&stored);
    assert_eq!(
        projected.credentials["mtls_auth"],
        json!([{"identity": "spiffe://visible"}])
    );

    let mut round_tripped = projected.clone();
    round_tripped.acl_groups = vec!["editors".to_string()];
    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut round_tripped,
        &stored,
    );
    assert_eq!(
        round_tripped.credentials.get("mtls_auth"),
        stored.credentials.get("mtls_auth"),
        "an unchanged projection must not delete its filtered mTLS entries"
    );
    assert!(
        round_tripped.validate_fields().is_err(),
        "legacy-invalid hidden state must fail closed instead of being deleted"
    );

    let mut replacement = projected;
    replacement.credentials.insert(
        "mtls_auth".to_string(),
        json!([{"identity": "spiffe://replacement"}]),
    );
    ferrum_edge::config::types::preserve_response_hidden_consumer_credentials(
        &mut replacement,
        &stored,
    );
    assert_eq!(
        replacement.credentials["mtls_auth"],
        json!([{"identity": "spiffe://replacement"}]),
        "an edited mTLS value must remain an intentional replacement"
    );
}

// ---- PUT full-replace presence semantics (issue #4532) ----
//
// `AdminResource` is `pub(crate)`, so these assert the admission shape in
// `src/admin/crud.rs`. End-to-end behaviour is covered by
// `tests/integration/admin_cached_config_tests.rs`
// (`plugin_config_put_without_enabled_is_rejected_and_row_stays_disabled`,
// `plugin_config_post_without_enabled_is_still_accepted`, and
// `proxy_put_omitting_plugins_preserves_associations_and_empty_array_clears_them`).

#[test]
fn raw_body_admission_is_action_aware_and_plugin_config_requires_enabled_on_put() {
    let crud = include_str!("../../../src/admin/crud.rs");
    assert!(
        crud.contains("fn validate_raw_body(_body: &[u8], _action: WriteAction<'_>)"),
        "the raw-body hook must see the write action so a rule can be PUT-only"
    );
    assert!(
        crud.contains("R::validate_raw_body(body, action)"),
        "the shared write path must pass its action to the raw-body hook"
    );

    let plugin_impl = crud
        .find("impl AdminResource for PluginConfig {")
        .expect("PluginConfig admission impl must exist");
    let next_impl = crud[plugin_impl + 1..]
        .find("\nimpl AdminResource for ")
        .map(|offset| plugin_impl + 1 + offset)
        .unwrap_or(crud.len());
    let plugin_body = &crud[plugin_impl..next_impl];
    assert!(
        plugin_body.contains("fn validate_raw_body(body: &[u8], action: WriteAction<'_>)"),
        "PluginConfig must override the raw-body hook"
    );
    assert!(
        plugin_body.contains("let WriteAction::Update { .. } = action else {"),
        "the presence rule must be scoped to PUT; POST keeps defaulting `enabled`"
    );
    assert!(
        plugin_body.contains("!raw.contains_key(\"enabled\")"),
        "an absent `enabled` key — not a false value — is what must be rejected"
    );
    assert!(
        plugin_body.contains("'enabled' is required"),
        "the 400 must name the field the caller has to send"
    );
}

#[test]
fn proxy_put_restores_absent_plugins_before_prepare_for_update() {
    let crud = include_str!("../../../src/admin/crud.rs");
    assert!(
        crud.contains(
            "fn restore_absent_update_fields(\n        &mut self,\n        _existing: &Self,"
        ),
        "the presence-aware repair hook must exist on the trait"
    );
    let call = crud
        .find("resource.restore_absent_update_fields(existing, &raw)")
        .expect("the update arm must run the presence-aware repair");
    let prepare = crud[call..]
        .find("resource.prepare_for_update(existing)")
        .expect("prepare_for_update must follow in the same arm");
    assert!(
        prepare < 400,
        "the repair must run immediately before prepare_for_update"
    );

    let proxy_impl = crud
        .find("impl AdminResource for Proxy {")
        .expect("Proxy admission impl must exist");
    let next_impl = crud[proxy_impl + 1..]
        .find("\nimpl AdminResource for ")
        .map(|offset| proxy_impl + 1 + offset)
        .unwrap_or(crud.len());
    let proxy_body = &crud[proxy_impl..next_impl];
    assert!(
        proxy_body.contains("if !raw.contains_key(\"plugins\") {")
            && proxy_body.contains("self.plugins = existing.plugins.clone();"),
        "an absent `plugins` key must preserve the stored associations"
    );
}

#[test]
fn put_replace_semantics_are_documented_in_the_spec_and_admin_docs() {
    let spec = include_str!("../../../openapi.yaml");
    let docs = include_str!("../../../docs/admin_api.md");

    assert!(
        spec.contains("would silently re-enable a deliberately disabled"),
        "openapi.yaml must state that a plugin-config PUT requires `enabled`"
    );
    assert!(
        spec.contains("an omitted `plugins` key\n            preserves the stored associations"),
        "openapi.yaml must state that an absent `plugins` preserves associations"
    );
    assert!(
        docs.contains("## Replace semantics for `PUT`"),
        "docs/admin_api.md must carry the replace-semantics section"
    );
    for statement in [
        "**`PluginConfig.enabled` is required on `PUT`.**",
        "**An omitted `Proxy.plugins` preserves the stored associations.**",
        "**`Upstream.targets` is required by the schema**",
    ] {
        assert!(
            docs.contains(statement),
            "docs/admin_api.md must document {statement:?}"
        );
    }
}

#[test]
fn proxy_ws_origin_star_is_rejected_on_admin_and_validate_admission() {
    let crud = include_str!("../../../src/admin/crud.rs");
    let proxy_impl = crud
        .find("impl AdminResource for Proxy")
        .expect("Proxy admin implementation must exist");
    let validate = crud[proxy_impl..]
        .find("fn validate(")
        .map(|offset| proxy_impl + offset)
        .expect("Proxy admin validate");
    let region_end = crud[validate..]
        .find("fn cached_items(")
        .map(|offset| validate + offset)
        .expect("Proxy admin cached_items follows validate");
    let validate = &crud[validate..region_end];
    assert!(
        validate.contains("self.validate_fields()"),
        "Admin Proxy POST/PUT/PATCH/batch must reject '*' via validate_fields"
    );

    let restore = include_str!("../../../src/admin/mod.rs");
    assert!(
        restore.contains("candidate.allowed_ws_origins_admission_errors()"),
        "POST /restore must reject '*' the same way as Proxy admission"
    );

    let cli = include_str!("../../../src/cli.rs");
    let execute_validate = cli
        .split("pub fn execute_validate(")
        .nth(1)
        .expect("execute_validate")
        .split("pub fn execute_health(")
        .next()
        .unwrap_or(cli);
    assert!(
        execute_validate.contains("file_loader::load_config_from_file("),
        "ferrum-edge validate must load the file spec through the file-mode loader"
    );
    // Issue #7218: file mode refuses '*' at load and reload, so `validate`
    // inherits the refusal from the loader it shares with startup.
    let file_loader = include_str!("../../../src/config/file_loader.rs");
    let core = file_loader
        .split("fn decode_and_validate_document(")
        .nth(1)
        .expect("file-mode decode core")
        .split("/// Load and validate an owned file-mode candidate")
        .next()
        .unwrap_or(file_loader);
    assert!(
        core.contains("config.allowed_ws_origins_admission_errors()"),
        "file-mode load/reload (and so `ferrum-edge validate`) must reject '*'"
    );
}

/// Issue #5925: role-specific reads and placeholder detection must both call
/// the same projection helper, so their behavior cannot drift independently.
#[test]
fn role_projected_resources_refuse_writing_their_placeholders_back() {
    let crud = include_str!("../../../src/admin/crud.rs");
    let trait_start = crud
        .find("trait AdminResource")
        .expect("AdminResource trait must be found");
    let trait_end = crud[trait_start..]
        .find("impl AdminResource for Proxy")
        .expect("AdminResource implementations follow the trait")
        + trait_start;
    let trait_source = &crud[trait_start..trait_end];
    // Both paths are free functions over the one overridable hook, so an
    // implementation cannot customize the read or the write check alone.
    assert!(
        !trait_source.contains("fn response_body_for_role(")
            && !trait_source.contains("fn masked_placeholder_sites("),
        "the role response and placeholder detection must not be trait methods"
    );
    let free_fn = |signature: &str| {
        let start = crud
            .find(signature)
            .expect("shared projection function must exist");
        let body = &crud[start..];
        &body[..body.find("\n}\n").expect("function must end")]
    };
    assert!(
        free_fn("fn response_body_for_role<R: AdminResource>(")
            .contains("R::project_for_role_with(resource, role, &PlaceholderRendering)"),
        "response reads must use the shared role projection"
    );
    assert!(
        free_fn("fn masked_placeholder_sites<R: AdminResource>(")
            .contains("R::project_for_role_with(resource, role, &recorder)"),
        "placeholder detection must use the shared role projection"
    );

    let marker = "impl AdminResource for ";
    let starts: Vec<usize> = crud.match_indices(marker).map(|(at, _)| at).collect();
    assert!(!starts.is_empty(), "AdminResource impls must be found");
    let mut projected = Vec::new();
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(crud.len());
        let region = &crud[*start..end];
        let name = region[marker.len()..]
            .split_whitespace()
            .next()
            .expect("impl target name");
        assert!(
            !region.contains("fn response_body_for_role(")
                && !region.contains("fn masked_placeholder_sites("),
            "{name} must not override the shared role response or placeholder detection"
        );
        if region.contains("fn project_for_role_with(") {
            projected.push(name);
        }
    }
    projected.sort_unstable();
    assert_eq!(projected, ["PluginConfig", "Proxy", "Upstream"]);
    assert!(
        crud.contains("masked_placeholder_sites(&resource, actor.role)"),
        "the generic write path must run the check with the caller's role"
    );
}

/// Issue #6539: a disabled row skips plugin construction, but a native
/// librdkafka key is refused on it anyway, so the admin API (single writes,
/// batch and restore share this check) can never store one without
/// `FERRUM_KAFKA_ALLOW_NATIVE_CONFIG=true`.
#[test]
fn test_disabled_kafka_config_still_refuses_native_producer_keys() {
    let env = crate::unit::env_lock::EnvGuard::new(&[]);
    let now = UtcTimestamp::now();
    let plugin_config = ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: "disabled-kafka-native".to_string(),
        plugin_name: "kafka_logging".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config: json!({
            "broker_list": "localhost:9092",
            "topic": "logs",
            "producer_config": {"plugin.library.paths": "/opt/attacker/payload"}
        }),
        scope: ferrum_edge::config::types::PluginScope::Global,
        proxy_id: None,
        enabled: false,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    };

    let error = ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
        .expect_err("a disabled row must not store a native producer_config key");
    assert!(
        error.contains("FERRUM_KAFKA_ALLOW_NATIVE_CONFIG"),
        "{error}"
    );
    assert!(!error.contains("/opt/attacker/payload"), "{error}");

    env.set("FERRUM_KAFKA_ALLOW_NATIVE_CONFIG", "true");
    ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
        .expect("the opt-in admits the disabled row");
}

/// The replay writes skip the route check, so the recovery after another writer
/// got in must find routes of that writer itself, and only those.
#[test]
fn additive_rollback_counts_only_routes_the_intervening_writer_claims() {
    let proxy = |id: &str, hosts: &[&str], path: &str, scheme: &str| {
        serde_json::from_value::<ferrum_edge::config::types::Proxy>(json!({
            "id": id,
            "hosts": hosts,
            "listen_path": path,
            "backend_scheme": scheme,
            "backend_host": "backend.example.com",
            "backend_port": 8080
        }))
        .expect("proxy fixture")
    };
    let claimed = ferrum_edge::_test_support::replayed_routes_already_claimed_for_test;
    // Two snapshot proxies that overlap each other are what the replay is for.
    let missing = [
        proxy("exact", &["api.example.com"], "/shared", "http"),
        proxy("wildcard", &["*.example.com"], "/shared", "http"),
    ];
    assert_eq!(claimed(&missing, &[]), 0);
    assert_eq!(
        claimed(
            &missing,
            &[
                proxy("path", &["api.example.com"], "/other", "http"),
                proxy("host", &["api.example.org"], "/shared", "http"),
            ]
        ),
        0
    );
    assert_eq!(
        claimed(
            &missing,
            &[proxy("other", &["www.example.com"], "/shared", "http")]
        ),
        1
    );
    assert_eq!(
        claimed(&missing, &[proxy("all", &[], "/shared", "http")]),
        2
    );

    let mut other_port = proxy("port", &[], "/shared", "http");
    other_port.listen_port = Some(8443);
    assert_eq!(claimed(&missing, &[other_port]), 0);

    let host_only = |id: &str, host: &str| {
        let mut route = proxy(id, &[host], "/", "http");
        route.listen_path = None;
        route
    };
    let host = [host_only("host-a", "api.example.com")];
    let wildcard = [host_only("host-b", "*.example.com")];
    assert_eq!(claimed(&host, &wildcard), 1);
    assert_eq!(claimed(&missing, &wildcard), 0);

    // Stream proxies have no route that the stores compare.
    let mut stream = proxy("stream", &[], "/", "tcp");
    stream.listen_path = None;
    stream.listen_port = Some(9000);
    let stream = [stream];
    assert_eq!(claimed(&stream, &stream), 0);
}
