use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::identity::spiffe::SpiffeId;
use crate::modes::mesh::access_log_filter::parse_access_log_filter_expression;
use crate::modes::mesh::config::{
    AppProtocol, ConditionMatch, JwtHeader, MeshAccessLoggingConfig, MeshConsistentHash,
    MeshCorsOriginMatch, MeshCorsPolicy, MeshDestinationRule, MeshEndpoint, MeshJwtClaimHeader,
    MeshJwtRule, MeshLoadBalancer, MeshLocalityDistribute, MeshLocalityFailover,
    MeshLocalityLbSetting, MeshMetricsConfig, MeshOutlierDetection, MeshPolicy, MeshProxyConfig,
    MeshRequestAuthentication, MeshRule, MeshSidecar, MeshSidecarEgress, MeshSidecarIngress,
    MeshSimpleLb, MeshSubset, MeshTelemetryConfig, MeshTelemetryResource, MeshTracingConfig,
    MeshTrafficPolicy, MeshTrafficPolicyTls, MeshVirtualServiceCorsPolicy, MetricTagOverride,
    MtlsMode, PeerAuthentication, PolicyAction, PolicyScope, PolicyTargetAttachment,
    PortPatternAdmission, PrincipalMatch, RequestMatch, Resolution, ServiceEntry,
    ServiceEntryLocation, ServicePort, SourceNegationMatch, TagOverrideOperation,
    TelemetryTracingMode, TracingProvider, VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST,
    VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_PORT, Workload, WorkloadPort, WorkloadSelector,
    admit_request_match_port_pattern, egress_host_is_unresolvable_wildcard,
    is_valid_request_match_host_pattern, is_valid_request_match_method_pattern,
    normalize_mesh_condition_values, validate_mesh_condition, validate_mesh_export_to,
};
use crate::modes::mesh::metric_tag_cel::{
    parse_metric_tag_cel_expression, validate_metric_tag_cel_for_families,
};

use super::gateway_api::{compare_creation_timestamps, parse_k8s_timestamp};
use super::route_resource_admission::admit_route_resources;
use super::route_table_admission::dot_ancestors;
use super::{
    K8sAccumulator, K8sObject, K8sTranslateError, K8sTranslationOptions,
    MeshRouteDispatchDestination, MeshRouteDispatchPolicy, ProxyUpsert, RouteBackend,
    RouteProxySpec, SourceKind, attach_route_plugins_to_proxy, exact_path_listen_path,
    invalid_resource, is_vs_authority_header, mesh_route_dispatch_can_emit_rule,
    mesh_route_dispatch_has_unsupported_predicate, mesh_route_dispatch_plugin_from_rules,
    mesh_route_dispatch_published_config_bytes, mesh_route_dispatch_rules_for_proxy,
    namespaced_resource_key, optional_port_field, optional_target_weight_field,
    parse_istio_duration_ms, port_from_u64, proxy_for_route, request_termination_plugin_for_proxy,
    resolve_workload_entry_service_attachment, route_backends_require_node_waypoint_authz,
    route_listen_path_admission_errors, route_local_fault_delay_for_rule,
    route_local_fault_value_for_rule, route_request_transformer_plugin_for_proxy,
    route_response_transformer_plugin_for_proxy, sidecar_selector_from_istio, string_array,
    string_field, string_map, upstream_for_route, workload_selector_from_istio,
};
use crate::config::types::{
    BackendScheme, MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES,
    MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH, MAX_HOSTS_PER_PROXY, MAX_ID_LENGTH,
    MAX_PLUGIN_CONFIG_SIZE, MAX_RETRIES, MAX_TARGET_WEIGHT, MAX_TARGETS_PER_UPSTREAM,
    MAX_TIMEOUT_MS, PluginConfig, Proxy, RetryConfig, digest_bound_resource_id,
    validate_backend_tls_san_allow_list_entry, validate_backend_tls_sni, validate_host_entry,
    validate_system_trust_roots_skip_verify_pairing, validate_tls_material_source_field,
};
use crate::plugins::mesh::workload_metrics::validate_istio_telemetry_config;
use crate::startup::sanitize_startup_cause;
use crate::time_compat::UtcTimestamp;

const URI_LESS_MATCH_LISTEN_PATH: &str = "~.*";

/// Reserved unreachable hostname for all-zero L4 weighted splits.
///
/// Mirrors Gateway API's fail-closed zero-weight blackhole host. The backend
/// port is taken from the original destination(s) so omitted `match.port` keeps
/// correct listen-port inference (Gateway API can use a fixed sentinel port
/// because listener ports come from the Gateway, not destinations).
const L4_ZERO_WEIGHT_BACKEND_HOST: &str = "ferrum-zero-weight.invalid.";

pub(super) fn translate(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<bool, K8sTranslateError> {
    match object.kind.as_str() {
        "AuthorizationPolicy" => {
            let policy = authorization_policy(acc, object)?;
            // Bind the resolved CUSTOM provider onto the published mesh in the
            // SAME step that admits the policy, so a generation can never carry
            // a CUSTOM policy whose provider is absent.
            record_custom_action_providers(acc, object, &policy)?;
            acc.mesh.mesh_policies.push(policy);
            Ok(true)
        }
        "PeerAuthentication" => {
            let peer_auth = peer_authentication(&acc.options, object)?;
            acc.mesh.peer_authentications.push(peer_auth);
            Ok(true)
        }
        "ServiceEntry" => {
            acc.mesh.service_entries.push(service_entry(object)?);
            Ok(true)
        }
        "WorkloadEntry" => {
            acc.mesh.workloads.push(workload_entry(acc, object)?);
            acc.workload_entry_sources
                .push(super::K8sResourceKey::from_object(object));
            Ok(true)
        }
        "VirtualService" => {
            require_routable_virtual_service(object)?;
            // Issue #7499: a mesh-bound VirtualService's destinations in other
            // namespaces are admitted (ReferenceGrant, existing non-ExternalName
            // Service and port, EndpointSlice attribution) before anything is
            // translated, so a refusal rejects the VirtualService atomically
            // (`FerrumAccepted=False`, `RefNotPermitted`).
            let authorized_cross_namespace_targets =
                authorize_virtual_service_cross_namespace_destinations(acc, object)?;
            let (proxies, upstreams, plugins) = virtual_service_routes(object, acc)?;
            admit_route_resources(acc, object, &plugins, &upstreams)?;
            // Resolved before anything is upserted so an invalid `exportTo`
            // refuses the VirtualService atomically.
            let mesh_http_export_to = virtual_service_mesh_http_route_export_to(object)?;
            claim_virtual_service_ids(acc, object, &proxies, &upstreams)?;
            for upstream in upstreams {
                acc.upsert_upstream(upstream);
            }
            // Proxy-scoped plugins follow their proxy (GHSA-qw5p-g8jx-pmv8).
            // Plugin ids are derived from the proxy id, so pushing the plugins
            // of a proxy `upsert_proxy` refused would publish two plugin
            // configs with one `(namespace, id)`, and the publish-time
            // duplicate check would then reject every later Kubernetes
            // reconcile cluster-wide. A replaced proxy's previous plugins are
            // withdrawn for the same reason before this VirtualService's
            // plugins are added. (A second VirtualService deriving an owned id
            // never gets here: `claim_virtual_service_ids` refuses it.)
            let mut accepted_proxy_keys: Vec<(String, String)> = Vec::new();
            let mut refused_proxy_keys: Vec<(String, String)> = Vec::new();
            for proxy in proxies {
                let key = (proxy.namespace.clone(), proxy.id.clone());
                match acc.upsert_proxy(proxy, SourceKind::Istio) {
                    ProxyUpsert::Inserted => accepted_proxy_keys.push(key),
                    ProxyUpsert::Replaced => {
                        acc.config.plugin_configs.retain(|plugin| {
                            !(plugin.namespace == key.0
                                && plugin.proxy_id.as_deref() == Some(key.1.as_str()))
                        });
                        accepted_proxy_keys.push(key);
                    }
                    ProxyUpsert::Ignored => refused_proxy_keys.push(key),
                }
            }
            for plugin in plugins {
                let follows_refused_proxy = plugin.proxy_id.as_deref().is_some_and(|proxy_id| {
                    let is_key = |(namespace, id): &(String, String)| {
                        *namespace == plugin.namespace && id == proxy_id
                    };
                    refused_proxy_keys.iter().any(is_key) && !accepted_proxy_keys.iter().any(is_key)
                });
                if !follows_refused_proxy {
                    acc.config.plugin_configs.push(plugin);
                }
            }
            // Issue #7233: record which of the accepted HTTP route proxies
            // apply to mesh data planes, and to which namespaces, so the slice
            // builder can carry them to a NodeWaypoint.
            if let Some(export_to) = mesh_http_export_to {
                let proxy_ids: Vec<String> = accepted_proxy_keys
                    .into_iter()
                    .filter(|(namespace, id)| {
                        *namespace == object.metadata.namespace
                            && crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(
                                id,
                            )
                    })
                    .map(|(_, id)| id)
                    .collect();
                if !proxy_ids.is_empty() {
                    acc.mesh.virtual_service_http_routes.push(
                        crate::modes::mesh::config::MeshVirtualServiceHttpRoutes {
                            name: object.metadata.name.clone(),
                            namespace: object.metadata.namespace.clone(),
                            export_to,
                            proxy_ids,
                            authorized_cross_namespace_targets,
                        },
                    );
                }
            }
            Ok(true)
        }
        "DestinationRule" => {
            let dr = destination_rule(acc, object)?;
            acc.mesh.destination_rules.push(dr);
            Ok(true)
        }
        "RequestAuthentication" => {
            acc.mesh
                .request_authentications
                .push(request_authentication(acc, object)?);
            Ok(true)
        }
        "Sidecar" => {
            let sidecar = sidecar(object)?;
            acc.mesh.sidecars.push(sidecar);
            Ok(true)
        }
        "Telemetry" => {
            let telemetry = telemetry(acc, object)?;
            acc.mesh.telemetry_resources.push(telemetry);
            Ok(true)
        }
        "ProxyConfig" => {
            acc.mesh
                .proxy_configs
                .push(proxy_config(&acc.options, object)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Bind every route proxy and route upstream id `virtual_service` derived to
/// that object (GHSA-qw5p-g8jx-pmv8).
///
/// `resource_id` folds `.` into `-` and joins name and route suffix with `-`,
/// so two VirtualServices in one namespace can derive one id (`my.app` /
/// `my-app`, or `a` `http[1]` match 0 / `a-1` `http[0]`). The object
/// translated first (snapshot order) keeps the id; a later one is refused as a
/// whole with `invalid_resource`, so it reports `FerrumAccepted=False` instead
/// of having its route silently shadowed, or its upstream overwrite the
/// owner's backends, while reporting accepted. The error is returned before
/// anything is upserted, and the reconciler retranslates without the refused
/// object, so the refusal is atomic. Every id is checked before the first one
/// is claimed: a refused VirtualService owns none, so a third one that shares an
/// id with it is not refused in the same pass.
fn claim_virtual_service_ids(
    acc: &mut K8sAccumulator,
    virtual_service: &K8sObject,
    proxies: &[Proxy],
    upstreams: &[crate::config::types::Upstream],
) -> Result<(), K8sTranslateError> {
    let mut proxy_keys = Vec::with_capacity(proxies.len());
    for proxy in proxies {
        let Some(key) = namespaced_resource_key(&proxy.namespace, &proxy.id) else {
            continue;
        };
        if let Some(owner) = acc.istio_virtual_service_proxy_conflict(&key, virtual_service) {
            return Err(invalid_resource(
                virtual_service,
                format!(
                    "VirtualService route proxy id {:?} is already derived by VirtualService \
                     {:?} in the same namespace; rename one of the two VirtualServices",
                    proxy.id, owner.name
                ),
            ));
        }
        proxy_keys.push(key);
    }
    let mut upstream_keys = Vec::with_capacity(upstreams.len());
    for upstream in upstreams {
        let Some(key) = namespaced_resource_key(&upstream.namespace, &upstream.id) else {
            continue;
        };
        if let Some(owner) = acc.istio_virtual_service_upstream_conflict(&key, virtual_service) {
            return Err(invalid_resource(
                virtual_service,
                format!(
                    "VirtualService route upstream id {:?} is already derived by \
                     VirtualService {:?} in the same namespace; rename one of the two \
                     VirtualServices",
                    upstream.id, owner.name
                ),
            ));
        }
        upstream_keys.push(key);
    }
    acc.claim_istio_virtual_service_ids(virtual_service, proxy_keys, upstream_keys);
    Ok(())
}

fn authorization_policy(
    acc: &K8sAccumulator,
    object: &K8sObject,
) -> Result<MeshPolicy, K8sTranslateError> {
    let action = match string_field(&object.spec, "action").unwrap_or("ALLOW") {
        "ALLOW" => PolicyAction::Allow,
        "DENY" => PolicyAction::Deny,
        "AUDIT" => PolicyAction::Audit,
        "CUSTOM" => PolicyAction::Custom {
            provider: resolve_custom_action_provider(acc, object)?,
        },
        other => {
            return Err(invalid_resource(
                object,
                format!("AuthorizationPolicy action {other:?} is unsupported"),
            ));
        }
    };
    let is_custom = matches!(action, PolicyAction::Custom { .. });
    if !is_custom && object.spec.get("provider").is_some() {
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy provider is only valid with action CUSTOM",
        ));
    }

    let has_selector = object.spec.get("selector").is_some();
    let has_target_refs = has_istio_target_refs(&object.spec);
    if has_selector && has_target_refs {
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy must set at most one of selector or targetRefs",
        ));
    }

    let scope = if has_target_refs {
        let attachments =
            resolve_authorization_policy_target_refs(acc, object, "AuthorizationPolicy")?;
        PolicyScope::TargetRefs { attachments }
    } else {
        istio_policy_scope(&acc.options, object, object.spec.get("selector"))
    };

    let mut rules = Vec::new();
    for rule in object
        .spec
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        rules.extend(mesh_rules(object, rule, &action)?);
    }
    if is_custom && rules.is_empty() {
        // Istio refuses a CUSTOM policy without rules, and so must Ferrum: a
        // ruleless CUSTOM policy has no matching surface, so admitting one
        // would produce an accepted-but-inert delegation — exactly the
        // fail-open shape this issue exists to remove.
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy with action CUSTOM requires at least one rule",
        ));
    }
    if rules.is_empty() && action == PolicyAction::Allow {
        tracing::warn!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", object.metadata.namespace.to_string()),
                &[]
            ),
            policy = %sanitize_startup_cause(
                format!("{:?}", object.metadata.name.to_string()),
                &[]
            ),
            "Istio ALLOW AuthorizationPolicy has no rules; emitting synthetic never-match allow rule to preserve allow-nothing semantics",
        );
        rules.push(allow_nothing_rule());
    }

    Ok(MeshPolicy {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        rules,
    })
}

/// Resolve `AuthorizationPolicy.spec.provider.name` for `action: CUSTOM`
/// (issue #3235).
///
/// Every failure mode is DISTINCT and field-shaped so an operator can tell a
/// typo from an unsupported provider variant from a missing meshConfig entry:
///
/// * absent / non-object / unknown-field `provider` block
/// * empty, over-long, or non-string `provider.name`
/// * a name declared as `envoyExtAuthzGrpc` (a variant Ferrum refuses)
/// * a name declared as some other provider kind (e.g. a tracing provider)
/// * a name not declared in `meshConfig.extensionProviders` at all
///
/// The lookup is against the ROOT-namespace meshConfig registry only, so a
/// tenant namespace can never introduce (or shadow) a provider — cross-namespace
/// provider resolution is structurally impossible rather than filtered.
fn resolve_custom_action_provider(
    acc: &K8sAccumulator,
    object: &K8sObject,
) -> Result<String, K8sTranslateError> {
    use crate::modes::mesh::config::{
        MAX_MESH_EXT_AUTHZ_NAME_LEN, sanitize_mesh_ext_authz_diagnostic,
    };

    let Some(provider) = object.spec.get("provider") else {
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy with action CUSTOM requires provider.name",
        ));
    };
    let Some(provider_object) = provider.as_object() else {
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy provider must be an object",
        ));
    };
    for key in provider_object.keys() {
        if key != "name" {
            return Err(invalid_resource(
                object,
                format!(
                    "AuthorizationPolicy provider does not support field {:?}",
                    sanitize_mesh_ext_authz_diagnostic(key)
                ),
            ));
        }
    }
    let name = match provider_object.get("name") {
        Some(Value::String(name)) => name.trim(),
        Some(_) => {
            return Err(invalid_resource(
                object,
                "AuthorizationPolicy provider.name must be a string",
            ));
        }
        None => {
            return Err(invalid_resource(
                object,
                "AuthorizationPolicy with action CUSTOM requires provider.name",
            ));
        }
    };
    if name.is_empty() {
        return Err(invalid_resource(
            object,
            "AuthorizationPolicy provider.name must be non-empty",
        ));
    }
    if name.len() > MAX_MESH_EXT_AUTHZ_NAME_LEN {
        return Err(invalid_resource(
            object,
            format!(
                "AuthorizationPolicy provider.name must be at most {MAX_MESH_EXT_AUTHZ_NAME_LEN} characters"
            ),
        ));
    }

    if acc.mesh_config_registry.ext_authz_provider(name).is_some() {
        return Ok(name.to_string());
    }
    let display = sanitize_mesh_ext_authz_diagnostic(name);
    let root_namespace = &acc.options.istio_root_namespace;
    if let Some(reason) = acc.mesh_config_registry.refused_provider_reason(name) {
        return Err(invalid_resource(
            object,
            format!(
                "AuthorizationPolicy provider.name {display:?} is declared in \
                 meshConfig.extensionProviders in the Istio root namespace {root_namespace:?}, \
                 but that entry was refused: {reason}"
            ),
        ));
    }
    if acc
        .mesh_config_registry
        .is_unsupported_ext_authz_provider(name)
    {
        return Err(invalid_resource(
            object,
            format!(
                "AuthorizationPolicy provider.name {display:?} is declared in meshConfig as an \
                 external authorization provider variant Ferrum does not implement (only \
                 envoyExtAuthzHttp is supported)"
            ),
        ));
    }
    if acc.mesh_config_registry.is_known_non_tracing_provider(name)
        || acc.mesh_config_registry.tracing_provider(name).is_some()
    {
        return Err(invalid_resource(
            object,
            format!(
                "AuthorizationPolicy provider.name {display:?} is declared in meshConfig but is \
                 not an external authorization provider"
            ),
        ));
    }
    Err(invalid_resource(
        object,
        format!(
            "AuthorizationPolicy provider.name {display:?} is not declared in \
             meshConfig.extensionProviders in the Istio root namespace {root_namespace:?}"
        ),
    ))
}

/// Copy every provider a freshly admitted policy binds onto the published mesh.
///
/// Idempotent and order-independent: the same provider referenced by several
/// policies is recorded once. A conflicting redefinition is impossible here
/// because the registry itself refuses divergent duplicates.
fn record_custom_action_providers(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    policy: &MeshPolicy,
) -> Result<(), K8sTranslateError> {
    use crate::modes::mesh::config::MAX_MESH_EXT_AUTHZ_PROVIDERS;

    for rule in &policy.rules {
        let Some(name) = rule.action.custom_provider() else {
            continue;
        };
        if acc
            .mesh
            .ext_authz_providers
            .iter()
            .any(|provider| provider.name == name)
        {
            continue;
        }
        let Some(provider) = acc.mesh_config_registry.ext_authz_provider(name).cloned() else {
            // Unreachable through `authorization_policy` (the action only
            // resolves against an admitted provider), but a lookup that
            // silently produced nothing would publish an unbindable CUSTOM
            // policy, so fail closed rather than assume.
            return Err(invalid_resource(
                object,
                "AuthorizationPolicy CUSTOM provider could not be resolved",
            ));
        };
        if acc.mesh.ext_authz_providers.len() >= MAX_MESH_EXT_AUTHZ_PROVIDERS {
            return Err(invalid_resource(
                object,
                format!(
                    "mesh external authorization providers are limited to {MAX_MESH_EXT_AUTHZ_PROVIDERS} entries"
                ),
            ));
        }
        acc.mesh.ext_authz_providers.push(provider);
    }
    acc.mesh
        .ext_authz_providers
        .sort_by(|left, right| left.name.cmp(&right.name));
    Ok(())
}

const AUTHZ_TARGET_REF_MAX: usize = crate::modes::mesh::config::MAX_POLICY_TARGET_REFS;
const GATEWAY_API_GROUP: &str = "gateway.networking.k8s.io";
pub(super) const ISTIO_NETWORKING_GROUP: &str = "networking.istio.io";

fn resolve_authorization_policy_target_refs(
    acc: &K8sAccumulator,
    object: &K8sObject,
    kind: &str,
) -> Result<Vec<PolicyTargetAttachment>, K8sTranslateError> {
    let entries = authorization_policy_target_ref_entries(object, kind)?;

    // Issue #7863: an arm whose exact target is absent from the inventory (a
    // missing Service or missing Gateway) can never match, so it is retained
    // beside a resolved sibling instead of refusing the whole policy, matching
    // native/file validation (`validate_mesh_policy_target_refs_scope`).
    // Runtime matching stays exact, so the retained arm never becomes a
    // wildcard. A policy with no resolved arm is still refused. Structural,
    // ownership, and unplaceable-target refusals (including an existing
    // non-waypoint Gateway or GatewayClass) are never deferred.
    let mut attachments = Vec::with_capacity(entries.len());
    let mut resolved = 0usize;
    let mut first_missing: Option<K8sTranslateError> = None;
    for (path, entry) in entries {
        match resolve_one_authorization_policy_target_ref(acc, object, kind, &path, entry)? {
            TargetRefResolution::Resolved(attachment) => {
                resolved += 1;
                attachments.push(attachment);
            }
            TargetRefResolution::Missing { attachment, error } => {
                if first_missing.is_none() {
                    first_missing = Some(error);
                }
                attachments.push(attachment);
            }
            TargetRefResolution::Refused { error, .. } => return Err(error),
        }
    }
    if resolved == 0
        && let Some(error) = first_missing
    {
        return Err(error);
    }
    Ok(attachments)
}

/// The declared `targetRef` / `targetRefs[]` entries with their display paths,
/// refusing a non-array `targetRefs`, an empty list, or one over the bound.
fn authorization_policy_target_ref_entries<'a>(
    object: &'a K8sObject,
    kind: &str,
) -> Result<Vec<(String, &'a Value)>, K8sTranslateError> {
    let mut entries: Vec<(String, &Value)> = Vec::new();
    if let Some(entry) = object.spec.get("targetRef") {
        entries.push(("targetRef".to_string(), entry));
    }
    if let Some(raw) = object.spec.get("targetRefs") {
        let target_refs = raw.as_array().ok_or_else(|| {
            invalid_resource(object, format!("{kind} targetRefs must be an array"))
        })?;
        entries.extend(
            target_refs
                .iter()
                .enumerate()
                .map(|(index, entry)| (format!("targetRefs[{index}]"), entry)),
        );
    }
    if entries.is_empty() {
        return Err(invalid_resource(
            object,
            format!("{kind} targetRef or targetRefs is required and must not be empty"),
        ));
    }
    if entries.len() > AUTHZ_TARGET_REF_MAX {
        return Err(invalid_resource(
            object,
            format!(
                "{kind} targetRef and targetRefs support at most {AUTHZ_TARGET_REF_MAX} entries"
            ),
        ));
    }
    Ok(entries)
}

/// Outcome of resolving one well-formed `targetRefs[]` entry against the
/// snapshot. A structural, ownership, or unplaceable-target refusal (malformed
/// entry, cross-namespace target, non-root `GatewayClass`, existing
/// non-waypoint `Gateway` or `GatewayClass`, `ServiceEntry`, unsupported kind)
/// is the resolver's `Err` instead: Ferrum cannot place a waypoint-only marker
/// where such an arm would apply.
enum TargetRefResolution {
    /// The target exists; the arm attaches to it.
    Resolved(PolicyTargetAttachment),
    /// A `Service` or `Gateway` named by exact `(namespace, name)` that does
    /// not exist in the snapshot. The arm matches nothing; it is deferred
    /// beside a resolved sibling.
    Missing {
        attachment: PolicyTargetAttachment,
        error: K8sTranslateError,
    },
    /// A `GatewayClass` arm the policy cannot be accepted with. `attachment`
    /// is where a fail-closed marker for the refused policy still applies: the
    /// waypoints of a supported class whose GatewayClass object is absent, or
    /// `None` for an absent class no Ferrum waypoint carries (an existing
    /// non-waypoint `GatewayClass` returns `Err` instead).
    Refused {
        attachment: Option<PolicyTargetAttachment>,
        error: K8sTranslateError,
    },
}

/// Where the fail-closed marker of a refused `targetRefs` AuthorizationPolicy
/// applies (issue #7863).
///
/// A valid `targetRefs` policy applies at the waypoints of its targets only,
/// never on a sidecar. Its marker keeps that reach: it carries every arm Ferrum
/// can represent, so a refused DENY keeps denying (and a refused ALLOW keeps
/// its allow-nothing floor) wherever the policy would have applied, and
/// nowhere else. Slices retain a `TargetRefs` policy only at a waypoint where
/// an arm matches exactly, so an arm whose target is absent from the
/// Kubernetes snapshot applies to nothing there (Istio's semantics) but still
/// covers a target the merged native/file mesh layer supplies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusedTargetRefsReach {
    /// The marker is published with `PolicyScope::TargetRefs` over these
    /// attachments: every arm that resolves or names a missing Service or
    /// Gateway, plus a supported `GatewayClass` whose object is absent.
    Attachments(Vec<PolicyTargetAttachment>),
    /// Every arm names an absent unsupported `GatewayClass` (e.g. a typo) that
    /// no Ferrum waypoint carries: the policy applies to nothing, as in Istio,
    /// so no marker is published. (An existing non-waypoint `GatewayClass` is
    /// unplaceable and falls back to the mesh-wide fail-closed marker instead.
    /// An unsupported class arm cannot be published: a class-less waypoint
    /// binding keeps every enforcing `GatewayClass` policy and refuses its
    /// configuration, so a typo would take waypoints down.)
    Nothing,
}

/// Compute the marker reach of a refused `targetRefs` AuthorizationPolicy
/// against the snapshot inventory, or `None` when Ferrum cannot place where
/// the policy would apply (no target references, `selector` set as well, a
/// malformed or over-long list, or an arm refused for its structure,
/// ownership, or unplaceable target such as an existing non-waypoint `Gateway`
/// or `GatewayClass`, a `ServiceEntry`, an unsupported kind, a cross-namespace
/// target or a non-root `GatewayClass`). With `None` the marker keeps the
/// namespace-wide (mesh-wide in the Istio root namespace) fallback of
/// [`refused_policy_scope`].
pub(crate) fn refused_target_refs_reach(
    acc: &K8sAccumulator,
    object: &K8sObject,
) -> Option<RefusedTargetRefsReach> {
    if !has_istio_target_refs(&object.spec) || object.spec.get("selector").is_some() {
        return None;
    }
    let kind = "AuthorizationPolicy";
    let entries = authorization_policy_target_ref_entries(object, kind).ok()?;
    let mut attachments = Vec::with_capacity(entries.len());
    for (path, entry) in entries {
        match resolve_one_authorization_policy_target_ref(acc, object, kind, &path, entry).ok()? {
            // A missing Service or Gateway arm is kept even with no resolved
            // sibling: it matches nothing in this snapshot, so no slice
            // retains the marker for it, but a target the merged native/file
            // mesh layer supplies keeps the restriction the policy declared.
            // The marker therefore need not pass whole-snapshot admission
            // (`validate_mesh_policy_target_refs_scope` refuses a list with no
            // resolved arm); a slice carries it only beside its target.
            TargetRefResolution::Resolved(attachment)
            | TargetRefResolution::Missing { attachment, .. }
            | TargetRefResolution::Refused {
                attachment: Some(attachment),
                ..
            } => attachments.push(attachment),
            TargetRefResolution::Refused {
                attachment: None, ..
            } => {}
        }
    }
    Some(if attachments.is_empty() {
        RefusedTargetRefsReach::Nothing
    } else {
        RefusedTargetRefsReach::Attachments(attachments)
    })
}

fn has_istio_target_refs(spec: &Value) -> bool {
    spec.get("targetRef").is_some() || spec.get("targetRefs").is_some()
}

fn resolve_one_authorization_policy_target_ref(
    acc: &K8sAccumulator,
    object: &K8sObject,
    kind_label: &str,
    path: &str,
    entry: &Value,
) -> Result<TargetRefResolution, K8sTranslateError> {
    use crate::modes::mesh::config::{
        MAX_POLICY_TARGET_REF_GROUP_LEN, MAX_POLICY_TARGET_REF_KIND_LEN,
        MAX_POLICY_TARGET_REF_NAME_LEN, MAX_POLICY_TARGET_REF_NAMESPACE_LEN,
    };

    if !entry.is_object() {
        return Err(invalid_resource(
            object,
            format!("{kind_label} {path} must be an object"),
        ));
    }
    let kind = string_field(entry, "kind")
        .ok_or_else(|| invalid_resource(object, format!("{kind_label} {path}.kind is required")))?;
    if kind.len() > MAX_POLICY_TARGET_REF_KIND_LEN {
        return Err(invalid_resource(
            object,
            format!(
                "{kind_label} {path}.kind must be at most {MAX_POLICY_TARGET_REF_KIND_LEN} characters"
            ),
        ));
    }
    let name = string_field(entry, "name")
        .ok_or_else(|| invalid_resource(object, format!("{kind_label} {path}.name is required")))?;
    if name.trim().is_empty() {
        return Err(invalid_resource(
            object,
            format!("{kind_label} {path}.name must be non-empty"),
        ));
    }
    if name.len() > MAX_POLICY_TARGET_REF_NAME_LEN {
        return Err(invalid_resource(
            object,
            format!(
                "{kind_label} {path}.name must be at most {MAX_POLICY_TARGET_REF_NAME_LEN} characters"
            ),
        ));
    }
    let group = string_field(entry, "group").unwrap_or("");
    if group.len() > MAX_POLICY_TARGET_REF_GROUP_LEN {
        return Err(invalid_resource(
            object,
            format!(
                "{kind_label} {path}.group must be at most {MAX_POLICY_TARGET_REF_GROUP_LEN} characters"
            ),
        ));
    }
    let normalized_group = normalize_target_ref_group(group);
    let target_namespace = match string_field(entry, "namespace") {
        Some(ns) if !ns.trim().is_empty() => {
            if ns.len() > MAX_POLICY_TARGET_REF_NAMESPACE_LEN {
                return Err(invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path}.namespace must be at most {MAX_POLICY_TARGET_REF_NAMESPACE_LEN} characters"
                    ),
                ));
            }
            ns.to_string()
        }
        Some(_) => {
            return Err(invalid_resource(
                object,
                format!("{kind_label} {path}.namespace must be non-empty when set"),
            ));
        }
        None => object.metadata.namespace.clone(),
    };

    match (normalized_group.as_str(), kind) {
        ("", "Service") => {
            ensure_authz_target_ref_same_namespace(
                object,
                kind_label,
                path,
                &target_namespace,
                "Service",
                name,
            )?;
            let missing = (!acc.service_exists(&target_namespace, name)).then(|| {
                invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path} Service {target_namespace:?}/{name:?} was not found; \
                         a target that does not exist matches nothing"
                    ),
                )
            });
            let attachment = PolicyTargetAttachment::Service {
                namespace: target_namespace,
                name: name.to_string(),
            };
            Ok(match missing {
                Some(error) => TargetRefResolution::Missing { attachment, error },
                None => TargetRefResolution::Resolved(attachment),
            })
        }
        (GATEWAY_API_GROUP, "Gateway") => {
            ensure_authz_target_ref_same_namespace(
                object,
                kind_label,
                path,
                &target_namespace,
                "Gateway",
                name,
            )?;
            if let Some(class_name) = acc.non_waypoint_gateway(&target_namespace, name) {
                // An existing non-waypoint Gateway (e.g. an ingress Gateway)
                // is a real target Ferrum cannot place a waypoint-only policy
                // on, not an absent target that matches nothing. Refuse the
                // whole policy as unplaceable so it is never deferred beside a
                // resolved sibling and its marker keeps the namespace-wide
                // (or mesh-wide) fail-closed fallback.
                let detail = match class_name {
                    Some(class_name) => {
                        format!("uses non-waypoint gatewayClassName {class_name:?}")
                    }
                    None => "has no waypoint gatewayClassName".to_string(),
                };
                return Err(invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path} Gateway {target_namespace:?}/{name:?} {detail}; \
                         Ferrum enforces AuthorizationPolicy targetRefs on waypoint Gateways \
                         (istio-waypoint/ferrum-waypoint) only"
                    ),
                ));
            }
            let missing = (!acc.waypoint_gateway_exists(&target_namespace, name)).then(|| {
                invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path} Gateway {target_namespace:?}/{name:?} was not found; \
                         a target that does not exist matches nothing"
                    ),
                )
            });
            let attachment = PolicyTargetAttachment::Gateway {
                namespace: target_namespace,
                name: name.to_string(),
            };
            Ok(match missing {
                Some(error) => TargetRefResolution::Missing { attachment, error },
                None => TargetRefResolution::Resolved(attachment),
            })
        }
        (GATEWAY_API_GROUP, "GatewayClass") => {
            if object.metadata.namespace != acc.options.istio_root_namespace {
                return Err(invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path} GatewayClass attachments must live in the Istio \
                         root namespace ({:?})",
                        acc.options.istio_root_namespace
                    ),
                ));
            }
            if string_field(entry, "namespace").is_some() {
                return Err(invalid_resource(
                    object,
                    format!(
                        "{kind_label} {path} GatewayClass must not set namespace \
                         (GatewayClass is cluster-scoped)"
                    ),
                ));
            }
            let known = acc.mesh.waypoint_bindings.iter().any(|binding| {
                binding
                    .gateway_class_name
                    .as_deref()
                    .is_some_and(|class| class == name)
            }) || super::gateway_api::is_supported_waypoint_gateway_class(name);
            if !known {
                if acc.gateway_class_exists(name) {
                    // An existing non-waypoint GatewayClass (e.g. an ingress
                    // class such as `ferrum` or `istio`) is a real target Istio
                    // enforces on, not a nonexistent typo. Ferrum cannot place
                    // a waypoint-only marker on it, so refuse it as unplaceable
                    // (`refused_target_refs_reach` returns `None`, keeping the
                    // mesh-wide fail-closed marker).
                    return Err(invalid_resource(
                        object,
                        format!(
                            "{kind_label} {path} GatewayClass {name:?} exists but is not a \
                             waypoint GatewayClass; Ferrum enforces AuthorizationPolicy \
                             targetRefs on istio-waypoint/ferrum-waypoint classes only"
                        ),
                    ));
                }
                // No GatewayClass of this name exists and no waypoint binding
                // carries it (e.g. a typo), so like Istio it matches nothing:
                // a marker for the refused policy has nowhere to apply (issue
                // #7863).
                return Ok(TargetRefResolution::Refused {
                    attachment: None,
                    error: invalid_resource(
                        object,
                        format!(
                            "{kind_label} {path} GatewayClass {name:?} is unsupported; \
                             Ferrum accepts istio-waypoint/ferrum-waypoint class attachments"
                        ),
                    ),
                });
            }
            // Supported waypoint class names alone are not enough — the
            // cluster-scoped GatewayClass object must be present (fail closed).
            // Presence is independent of Ferrum ownership; Istio-owned
            // `istio-waypoint` classes are valid attachment targets.
            //
            // Waypoints of a supported class can still be bound without the
            // object, so a marker for the refused policy keeps the class arm
            // and fails closed on those waypoints (issue #7863).
            let attachment = PolicyTargetAttachment::GatewayClass {
                name: name.to_string(),
            };
            if !acc.gateway_class_exists(name) {
                return Ok(TargetRefResolution::Refused {
                    attachment: Some(attachment),
                    error: invalid_resource(
                        object,
                        format!(
                            "{kind_label} {path} GatewayClass {name:?} was not found; \
                             targeted policies fail closed when the target is missing"
                        ),
                    ),
                });
            }
            Ok(TargetRefResolution::Resolved(attachment))
        }
        // Istio lists same-namespace `ServiceEntry` as a supported attachment,
        // but Ferrum has no ServiceEntry ↔ waypoint association model: waypoint
        // bindings enumerate Kubernetes Services only, and destination policy
        // scopes are indexed by `MeshService` identity. Accepting one would
        // either be silently inert or — worse — attach to an unrelated
        // same-named Kubernetes Service. Refuse it until the model exists
        // rather than translate an accepted-but-unenforced security policy.
        (ISTIO_NETWORKING_GROUP, "ServiceEntry") => Err(invalid_resource(
            object,
            format!(
                "{kind_label} {path} ServiceEntry attachments are not supported yet; \
                 Ferrum has no ServiceEntry-to-waypoint association model, so such a policy \
                 could not be enforced on ServiceEntry traffic. Use a Service, Gateway, or \
                 GatewayClass targetRef, or a workload selector"
            ),
        )),
        (group, kind) => Err(invalid_resource(
            object,
            format!(
                "{kind_label} {path} group {group:?} kind {kind:?} is unsupported; \
                 supported attachments are Service (core) and Gateway/GatewayClass \
                 (gateway.networking.k8s.io)"
            ),
        )),
    }
}

fn normalize_target_ref_group(group: &str) -> String {
    let trimmed = group.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("core") {
        String::new()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Istio's AuthorizationPolicy contract lists `Gateway`, `Service`, and
/// `ServiceEntry` `targetRefs` as **same namespace only**
/// (<https://istio.io/latest/docs/reference/config/security/authorization-policy/>).
/// `PolicyTargetReference.namespace` exists on the shared type, but the
/// AuthorizationPolicy support contract does not widen those kinds, and Gateway
/// API `ReferenceGrant` governs Gateway API routes — not Istio policy
/// attachment.
///
/// Ferrum enforces it fail-closed rather than accepting a ReferenceGrant,
/// because a cross-namespace attachment could not work end to end anyway: the
/// CP's `policy_scope_can_apply_to_namespace` runs
/// `resource_owner_can_apply_to_namespace` first, so a non-root policy owner is
/// filtered out before the target namespace's DP slice is built. Accepting it
/// would report `Accepted` for a policy that never reaches its destination.
fn ensure_authz_target_ref_same_namespace(
    object: &K8sObject,
    kind: &str,
    path: &str,
    target_namespace: &str,
    to_kind: &str,
    to_name: &str,
) -> Result<(), K8sTranslateError> {
    if target_namespace == object.metadata.namespace {
        return Ok(());
    }
    Err(invalid_resource(
        object,
        format!(
            "{kind} {path} references {to_kind} {target_namespace:?}/{to_name:?} in \
             another namespace; Istio {kind} targetRefs to {to_kind} are \
             same-namespace only (policy namespace {:?})",
            object.metadata.namespace
        ),
    ))
}

fn allow_nothing_rule() -> MeshRule {
    MeshRule {
        never_matches: true,
        action: PolicyAction::Allow,
        ..MeshRule::default()
    }
}

/// A DENY rule with no source, operation, or condition: it matches every
/// request and connection, like Istio's `rules: [{}]`.
fn deny_everything_rule() -> MeshRule {
    MeshRule {
        action: PolicyAction::Deny,
        ..MeshRule::default()
    }
}

fn mesh_rules(
    object: &K8sObject,
    rule: &Value,
    action: &PolicyAction,
) -> Result<Vec<MeshRule>, K8sTranslateError> {
    let sources: Vec<&Value> = rule
        .get("from")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|source_entry| source_entry.get("source").unwrap_or(&Value::Null))
        .collect();
    // Fail closed on any source field we do not yet support, mirroring the
    // `to.operation` side (`validate_supported_operation_fields`). Without
    // this gate, an unsupported source key (e.g. a future Istio field) would
    // be silently dropped and the rule would match more traffic than the
    // operator authored.
    for source in &sources {
        validate_supported_source_fields(object, source)?;
    }
    let mut to = Vec::new();
    let mut has_unconstrained_to = false;
    for (index, entry) in rule
        .get("to")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let request = request_match(object, entry.get("operation").unwrap_or(&Value::Null))?;
        validate_operation_patterns(object, index, &request)?;
        if request_match_is_unconstrained(&request) {
            has_unconstrained_to = true;
        } else {
            to.push(request);
        }
    }
    if has_unconstrained_to {
        to.clear();
    }
    let mut when = Vec::new();
    if let Some(when_value) = rule.get("when") {
        let conditions = when_value
            .as_array()
            .ok_or_else(|| invalid_resource(object, "rules[].when must be an array"))?;
        // Bound the externally supplied condition list: `when[]` is conjunctive
        // and walked in order on every request that reaches the rule.
        if conditions.len() > crate::modes::mesh::config::MAX_MESH_RULE_CONDITIONS {
            return Err(invalid_resource(
                object,
                format!(
                    "rules[].when supports at most {} entries",
                    crate::modes::mesh::config::MAX_MESH_RULE_CONDITIONS
                ),
            ));
        }
        for (index, condition) in conditions.iter().enumerate() {
            when.push(condition_match(object, index, condition)?);
        }
    }

    if sources.is_empty() {
        return Ok(vec![MeshRule {
            from: Vec::new(),
            to,
            when,
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: SourceNegationMatch::default(),
            never_matches: false,
            action: action.clone(),
        }]);
    }

    sources
        .into_iter()
        .map(|source| {
            Ok(MeshRule {
                from: principal_matches(object, source)?,
                to: to.clone(),
                when: when.clone(),
                request_principals: string_array(source, "requestPrincipals"),
                not_request_principals: string_array(source, "notRequestPrincipals"),
                source_negation: source_negation_match(object, source)?,
                never_matches: false,
                action: action.clone(),
            })
        })
        .collect()
}

fn principal_matches(
    object: &K8sObject,
    source: &Value,
) -> Result<Vec<PrincipalMatch>, K8sTranslateError> {
    let principals = string_array(source, "principals");
    let service_accounts = service_account_principal_patterns(object, source, "serviceAccounts")?;
    let namespaces = string_array(source, "namespaces");
    let trust_domains = string_array(source, "trustDomains");

    if !service_accounts.is_empty() && (!principals.is_empty() || !namespaces.is_empty()) {
        return Err(invalid_resource(
            object,
            "rules[].from[].source.serviceAccounts cannot be set with principals or namespaces"
                .to_string(),
        ));
    }

    let principal_patterns = if service_accounts.is_empty() {
        principals
    } else {
        service_accounts
    };
    if principal_patterns.is_empty() && namespaces.is_empty() && trust_domains.is_empty() {
        return Ok(Vec::new());
    }

    let principal_patterns = optional_match_values(principal_patterns);
    let namespaces = optional_match_values(namespaces);
    let trust_domains = optional_match_values(trust_domains);

    let mut matches = Vec::new();
    for principal in &principal_patterns {
        for namespace in &namespaces {
            for trust_domain in &trust_domains {
                matches.push(PrincipalMatch {
                    spiffe_id_pattern: principal.clone(),
                    namespace_pattern: namespace.clone(),
                    trust_domain: None,
                    trust_domain_pattern: trust_domain.clone(),
                });
            }
        }
    }

    Ok(matches)
}

fn optional_match_values(values: Vec<String>) -> Vec<Option<String>> {
    if values.is_empty() {
        vec![None]
    } else {
        values.into_iter().map(Some).collect()
    }
}

fn service_account_principal_patterns(
    object: &K8sObject,
    source: &Value,
    field: &str,
) -> Result<Vec<String>, K8sTranslateError> {
    string_array(source, field)
        .into_iter()
        .map(|service_account| service_account_principal_pattern(object, field, &service_account))
        .collect()
}

fn service_account_principal_pattern(
    object: &K8sObject,
    field: &str,
    service_account: &str,
) -> Result<String, K8sTranslateError> {
    if service_account.contains('*') {
        return Err(invalid_resource(
            object,
            format!("rules[].from[].source.{field} {service_account:?} must not contain wildcards"),
        ));
    }

    let (namespace, service_account) = match service_account.split_once('/') {
        Some((namespace, service_account)) if !service_account.contains('/') => {
            (namespace, service_account)
        }
        Some(_) => {
            return Err(invalid_resource(
                object,
                format!(
                    "rules[].from[].source.{field} {service_account:?} must be \
                     `<serviceaccount>` or `<namespace>/<serviceaccount>`"
                ),
            ));
        }
        None => (object.metadata.namespace.as_str(), service_account),
    };

    if namespace.is_empty() || service_account.is_empty() {
        return Err(invalid_resource(
            object,
            format!(
                "rules[].from[].source.{field} {service_account:?} must include a non-empty \
                 namespace and service account"
            ),
        ));
    }

    Ok(format!("*/ns/{namespace}/sa/{service_account}"))
}

/// Translate the conjunctive source-negative / IP-block fields of one Istio
/// `from[].source` block into a [`SourceNegationMatch`]. IP blocks are
/// validated here so a malformed CIDR rejects the resource (fail-closed)
/// rather than silently never matching at request time.
fn source_negation_match(
    object: &K8sObject,
    source: &Value,
) -> Result<SourceNegationMatch, K8sTranslateError> {
    let parse_ip_blocks =
        |field: &str| -> Result<Vec<crate::modes::mesh::config::ParsedCidr>, K8sTranslateError> {
            string_array(source, field)
                .into_iter()
                .map(|block| {
                    crate::modes::mesh::config::ParsedCidr::parse(&block).map_err(|reason| {
                        invalid_resource(
                            object,
                            format!("rules[].from[].source.{field} {block:?} is invalid: {reason}"),
                        )
                    })
                })
                .collect()
        };

    let mut not_spiffe_id_patterns = string_array(source, "notPrincipals");
    not_spiffe_id_patterns.extend(service_account_principal_patterns(
        object,
        source,
        "notServiceAccounts",
    )?);

    Ok(SourceNegationMatch {
        not_spiffe_id_patterns,
        not_namespace_patterns: string_array(source, "notNamespaces"),
        not_trust_domain_patterns: string_array(source, "notTrustDomains"),
        ip_blocks: parse_ip_blocks("ipBlocks")?,
        not_ip_blocks: parse_ip_blocks("notIpBlocks")?,
        remote_ip_blocks: parse_ip_blocks("remoteIpBlocks")?,
        not_remote_ip_blocks: parse_ip_blocks("notRemoteIpBlocks")?,
    })
}

/// Reject any `from[].source` field that the translator does not yet support
/// so the resource fails closed instead of silently admitting more traffic.
/// Mirrors [`validate_supported_operation_fields`] on the `to.operation` side.
fn validate_supported_source_fields(
    object: &K8sObject,
    source: &Value,
) -> Result<(), K8sTranslateError> {
    for key in source
        .as_object()
        .into_iter()
        .flat_map(|fields| fields.keys())
    {
        match key.as_str() {
            "principals"
            | "notPrincipals"
            | "serviceAccounts"
            | "notServiceAccounts"
            | "namespaces"
            | "notNamespaces"
            | "trustDomains"
            | "notTrustDomains"
            | "ipBlocks"
            | "notIpBlocks"
            | "remoteIpBlocks"
            | "notRemoteIpBlocks"
            | "requestPrincipals"
            | "notRequestPrincipals" => {}
            _ => {
                return Err(invalid_resource(
                    object,
                    format!("rules[].from[].source[{key:?}] is unsupported"),
                ));
            }
        }
    }
    Ok(())
}

fn request_match(object: &K8sObject, operation: &Value) -> Result<RequestMatch, K8sTranslateError> {
    validate_supported_operation_fields(object, operation)?;
    let (ports, port_patterns) = operation_ports(object, operation, "ports")?;
    let (not_ports, not_port_patterns) = operation_ports(object, operation, "notPorts")?;

    Ok(RequestMatch {
        methods: string_array(operation, "methods"),
        paths: string_array(operation, "paths"),
        hosts: string_array(operation, "hosts"),
        headers: HashMap::new(),
        ports,
        port_patterns,
        not_methods: string_array(operation, "notMethods"),
        not_paths: string_array(operation, "notPaths"),
        not_hosts: string_array(operation, "notHosts"),
        not_ports,
        not_port_patterns,
    })
}

/// Check the patterns of one `to[].operation`, before an operation without
/// constraints can remove it from the translated rule.
fn validate_operation_patterns(
    object: &K8sObject,
    index: usize,
    request: &RequestMatch,
) -> Result<(), K8sTranslateError> {
    const METHOD: &str = "method pattern (expected a method, `*`, `<prefix>*`, or `*<suffix>`)";
    const PATH: &str = "path pattern (path templates and braces are not supported)";
    const HOST: &str = "host pattern (expected hostname, [ipv6], or host:port/host:* with u16 \
                        numeric or `*` port)";
    // Istio reads `{*}` and `{**}` as path templates and refuses every other
    // brace. The native check refuses only the templates.
    let has_no_brace: fn(&str) -> bool = |pattern| !pattern.contains(['{', '}']);
    let is_method: fn(&str) -> bool = is_valid_request_match_method_pattern;
    let is_host: fn(&str) -> bool = is_valid_request_match_host_pattern;
    for (field, patterns, is_valid, expected) in [
        ("methods", &request.methods, is_method, METHOD),
        ("notMethods", &request.not_methods, is_method, METHOD),
        ("paths", &request.paths, has_no_brace, PATH),
        ("notPaths", &request.not_paths, has_no_brace, PATH),
        ("hosts", &request.hosts, is_host, HOST),
        ("notHosts", &request.not_hosts, is_host, HOST),
    ] {
        for (k, pattern) in patterns.iter().enumerate() {
            if !is_valid(pattern) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "rules[].to[{index}].operation.{field}[{k}] {pattern:?} is not a valid \
                         {expected}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_supported_operation_fields(
    object: &K8sObject,
    operation: &Value,
) -> Result<(), K8sTranslateError> {
    for key in operation
        .as_object()
        .into_iter()
        .flat_map(|fields| fields.keys())
    {
        match key.as_str() {
            "methods" | "paths" | "hosts" | "ports" | "notMethods" | "notPaths" | "notHosts"
            | "notPorts" => {}
            _ => {
                return Err(invalid_resource(
                    object,
                    format!("rules[].to[].operation[{key:?}] is unsupported"),
                ));
            }
        }
    }
    Ok(())
}

fn operation_ports(
    object: &K8sObject,
    operation: &Value,
    field: &str,
) -> Result<(Vec<u16>, Vec<String>), K8sTranslateError> {
    let mut ports = Vec::new();
    let mut port_patterns = Vec::new();
    for port in string_array(operation, field) {
        match admit_request_match_port_pattern(&port) {
            PortPatternAdmission::Admissible => {
                port_patterns.push(port);
            }
            PortPatternAdmission::Inadmissible => {
                // Field-specific, no-echo: never surface the operator-supplied
                // pattern (may be hostile) in AuthorizationPolicy diagnostics.
                return Err(invalid_resource(
                    object,
                    format!(
                        "rules[].to[].operation.{field} contains an inadmissible port pattern \
                         (expected '*', '<digits>*', or '*<digits>' that can match a \
                         destination/listener port in 1..=65535)"
                    ),
                ));
            }
            PortPatternAdmission::NotAPattern => {
                // Literal numeric ports stay representable; every other value
                // (mid-string stars, named ports, empty, out-of-range) fails
                // closed with the same no-echo field-specific diagnostic.
                // Deliberately avoids `port_from_string`, which echoes `{raw}`
                // for non-AuthorizationPolicy callers that still want that.
                match port.parse::<u64>() {
                    Ok(raw) if (1..=u64::from(u16::MAX)).contains(&raw) => {
                        ports.push(raw as u16);
                    }
                    _ => {
                        return Err(invalid_resource(
                            object,
                            format!(
                                "rules[].to[].operation.{field} must be a numeric port in \
                                 1..=65535 or an admissible port pattern (expected '*', \
                                 '<digits>*', or '*<digits>' that can match a \
                                 destination/listener port in 1..=65535)"
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok((ports, port_patterns))
}

fn request_match_is_unconstrained(request: &RequestMatch) -> bool {
    request.methods.is_empty()
        && request.paths.is_empty()
        && request.hosts.is_empty()
        && request.headers.is_empty()
        && request.ports.is_empty()
        && request.port_patterns.is_empty()
        && request.not_methods.is_empty()
        && request.not_paths.is_empty()
        && request.not_hosts.is_empty()
        && request.not_ports.is_empty()
        && request.not_port_patterns.is_empty()
}

fn condition_match(
    object: &K8sObject,
    index: usize,
    value: &Value,
) -> Result<ConditionMatch, K8sTranslateError> {
    let key = string_field(value, "key").ok_or_else(|| {
        invalid_resource(object, format!("rules[].when[{index}].key is required"))
    })?;
    let mut condition = ConditionMatch {
        key: key.to_string(),
        values: string_array(value, "values"),
        not_values: string_array(value, "notValues"),
    };
    // One shared contract for every configuration surface (Kubernetes here,
    // file/native `MeshConfig` validation, and the `mesh_authz` construction
    // gate). Documented Istio keys Ferrum cannot source are ADMITTED here on
    // purpose: rejecting the resource drops the whole AuthorizationPolicy,
    // which is fail-OPEN for a DENY. The evaluator applies Istio's explicit
    // unsourceable-attribute semantics instead — see
    // `crate::modes::mesh::policy::condition_kind_is_sourceable`.
    if let Err(issues) = validate_mesh_condition(&condition)
        && let Some(issue) = issues.first()
    {
        return Err(invalid_resource(
            object,
            format!(
                "rules[].when[{index}].{} {}",
                issue.istio_path(),
                issue.reason
            ),
        ));
    }
    // Normalize `connection.sni` values (one trailing dot stripped, ASCII
    // lowercased, U-labels converted to A-labels) and `destination.port` values
    // (plain decimal), as every other load surface does, so the translated
    // policy compares directly with the received SNI and the connection's port.
    // Validation above admitted every value this can convert.
    normalize_mesh_condition_values(&mut condition);
    Ok(condition)
}

fn peer_authentication(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> Result<PeerAuthentication, K8sTranslateError> {
    let mtls = object.spec.get("mtls").unwrap_or(&Value::Null);
    // An omitted `mtls` block or `mtls.mode` decodes to Istio `UNSET`, which
    // inherits from the next-higher tier; it is NOT a concrete `PERMISSIVE`.
    let effective_mtls_mode = mtls_mode(string_field(mtls, "mode").unwrap_or("UNSET"))
        .map_err(|message| invalid_resource(object, format!("mtls.mode {message}")))?;
    let mut port_overrides = HashMap::new();
    for (port, value) in object
        .spec
        .get("portLevelMtls")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|ports| ports.iter())
    {
        let port = port_from_string(object, port, "portLevelMtls")?;
        let mode =
            mtls_mode(string_field(value, "mode").unwrap_or("UNSET")).map_err(|message| {
                invalid_resource(object, format!("portLevelMtls[\"{port}\"].mode {message}"))
            })?;
        port_overrides.insert(port, mode);
    }

    let selector = object.spec.get("selector");
    let scope = istio_policy_scope(options, object, selector);

    Ok(PeerAuthentication {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        mtls_mode: effective_mtls_mode,
        port_overrides,
    })
}

/// Translate an Istio `Sidecar` resource into a [`MeshSidecar`].
///
/// Parses:
///   - `spec.workloadSelector.matchLabels` → [`MeshSidecar::workload_selector`]
///     with the Sidecar's own namespace. Istio only treats selector-less root
///     namespace Sidecars as global defaults; labeled root Sidecars remain
///     namespace-scoped.
///   - `spec.egress[].hosts` → [`MeshSidecarEgress::hosts`] (verbatim — the
///     slice builder parses each entry via `MeshSidecarEgress::parse_host_pattern`).
///   - `spec.egress[].port.number` → [`MeshSidecarEgress::port`] (optional).
///   - `spec.ingress[]` → [`MeshSidecarIngress`] (port, protocol, name, bind,
///     and `defaultEndpoint`). Per Istio semantics, when `ingress` is present
///     it replaces the workload's default per-service-port inbound listeners;
///     the slice builder resolves each entry to a routable loopback target and
///     the inbound materializer emits HTTP routes or raw-TCP relays from them
///     (see `materialize_sidecar_inbound_proxies`). Inadmissible Unix-socket
///     `defaultEndpoint`s, Unix endpoints paired with stream protocols, and
///     unrecognized/`Udp` protocols are parsed but cannot be modeled and stay
///     in the `deferred_fields` report (resolved fail-closed downstream).
///   - `spec.outboundTrafficPolicy.mode` → [`MeshSidecar::outbound_traffic_policy`]
///     (issue #3262), the workload-scoped override of the mesh-wide policy.
///     Classification is delegated to the shared, fail-closed
///     [`classify_sidecar_outbound_traffic_policy`] so the status writer's
///     `deferred_fields` report can never disagree with what is enforced.
fn sidecar(object: &K8sObject) -> Result<MeshSidecar, K8sTranslateError> {
    let workload_selector = sidecar_workload_selector(object);
    let (egress_inherits_defaults, egress) = sidecar_egress(object)?;
    let (ingress_declared, ingress) = sidecar_ingress(object)?;

    // `spec.outboundTrafficPolicy` (issue #3262). A present-but-unrepresentable
    // block resolves to REGISTRY_ONLY rather than rejecting the resource — see
    // `classify_sidecar_outbound_traffic_policy` for why dropping the Sidecar
    // would WIDEN egress instead of failing closed.
    let outbound_policy = classify_sidecar_outbound_traffic_policy(&object.spec);
    if let Some(reason) = outbound_policy.deferred {
        report_sidecar_outbound_policy_degradation(
            &object.metadata.namespace,
            &object.metadata.name,
            reason,
        );
    }

    Ok(MeshSidecar {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        workload_selector,
        egress_inherits_defaults,
        egress,
        ingress_declared,
        ingress,
        outbound_traffic_policy: outbound_policy.policy,
    })
}

/// Fail-closed stand-in for a Sidecar that translation refused
/// (GHSA-2r85-85hh-23mw).
///
/// Dropping a refused Sidecar WIDENS the workloads it selects: their egress
/// scope and `REGISTRY_ONLY` registry fall back to the namespace or mesh
/// default, and a declared `ingress[]` falls back to the default inbound
/// listeners. So the resource keeps its place in Sidecar selection (same name,
/// namespace and `workloadSelector`) and every block that could not be
/// translated takes its most restrictive form:
///
/// * a declared `egress` that does not translate, or names a host no data
///   plane accepts, becomes an explicit empty `egress: []` (block all) with
///   `outboundTrafficPolicy` `REGISTRY_ONLY`;
/// * a declared `ingress` that does not translate becomes an explicit empty
///   `ingress: []`, which replaces the default inbound listeners with none.
///
/// A block that does translate, or that was omitted, is published exactly as
/// an accepted Sidecar would publish it. The skip map still carries the
/// translation error, so status keeps reporting the resource as rejected.
pub(crate) fn refused_sidecar(object: &K8sObject) -> MeshSidecar {
    let workload_selector = sidecar_workload_selector(object);
    let (egress_inherits_defaults, egress, outbound_traffic_policy) = match sidecar_egress(object) {
        Ok((inherits, egress))
            if crate::modes::mesh::config::sidecar_egress_hosts_are_valid(&egress) =>
        {
            (
                inherits,
                egress,
                classify_sidecar_outbound_traffic_policy(&object.spec).policy,
            )
        }
        Ok(_) | Err(_) => (
            false,
            Vec::new(),
            Some(crate::modes::mesh::config::OutboundTrafficPolicy::RegistryOnly),
        ),
    };
    let (ingress_declared, ingress) =
        sidecar_ingress(object).unwrap_or_else(|_| (true, Vec::new()));
    MeshSidecar {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        workload_selector,
        egress_inherits_defaults,
        egress,
        ingress_declared,
        ingress,
        outbound_traffic_policy,
    }
}

fn sidecar_workload_selector(object: &K8sObject) -> Option<WorkloadSelector> {
    let selector_value = object.spec.get("workloadSelector")?;
    let labels = sidecar_selector_from_istio(Some(selector_value));
    if labels.is_empty() {
        None
    } else {
        Some(WorkloadSelector {
            labels,
            namespace: Some(object.metadata.namespace.clone()),
        })
    }
}

/// Translate `spec.egress[]`, returning `(egress_inherits_defaults, egress)`.
fn sidecar_egress(object: &K8sObject) -> Result<(bool, Vec<MeshSidecarEgress>), K8sTranslateError> {
    let mut egress = Vec::new();
    let mut egress_inherits_defaults = false;
    match object.spec.get("egress") {
        None => {
            // Istio: omitted egress inherits the namespace default outbound
            // scope. Keep it distinct from an explicit empty `egress: []`,
            // which means block all.
            egress_inherits_defaults = true;
        }
        Some(raw_egress) => {
            let entries = raw_egress
                .as_array()
                .ok_or_else(|| invalid_resource(object, "Sidecar egress must be an array"))?;
            for entry in entries {
                let hosts_value = entry.get("hosts").ok_or_else(|| {
                    invalid_resource(
                        object,
                        "Sidecar egress[].hosts must be a non-empty array of strings",
                    )
                })?;
                let hosts_array = hosts_value.as_array().ok_or_else(|| {
                    invalid_resource(
                        object,
                        "Sidecar egress[].hosts must be a non-empty array of strings",
                    )
                })?;
                if hosts_array.is_empty() {
                    return Err(invalid_resource(
                        object,
                        "Sidecar egress[].hosts must be a non-empty array of strings",
                    ));
                }
                let hosts: Vec<String> = hosts_array
                    .iter()
                    .map(|host| {
                        host.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                            invalid_resource(
                                object,
                                "Sidecar egress[].hosts must be a non-empty array of strings",
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                let port = match entry.get("port") {
                    Some(port_obj) => optional_port_field(
                        object,
                        port_obj.get("number"),
                        "Sidecar egress[].port.number",
                    )?,
                    None => None,
                };
                egress.push(MeshSidecarEgress { hosts, port });
            }
        }
    }
    Ok((egress_inherits_defaults, egress))
}

/// Translate `spec.ingress[]`, returning `(ingress_declared, ingress)`.
fn sidecar_ingress(
    object: &K8sObject,
) -> Result<(bool, Vec<MeshSidecarIngress>), K8sTranslateError> {
    // `spec.ingress[]` — custom inbound listeners. Each entry MUST declare a
    // `port.number`; `defaultEndpoint` and everything else are optional. We
    // translate the entry shape here (parse + validate the required fields) and
    // defer the routable/unsupported decision (admissible vs. inadmissible Unix
    // paths, unrecognized protocols, arbitrary IPs, or an omitted endpoint)
    // to `MeshSidecarIngress::resolve` at slice build, so the status writer can
    // keep unsupported entries in `deferred_fields` while accepting the
    // resource. Recognized HTTP and stream protocols are modeled (#3260).
    let mut ingress = Vec::new();
    // Istio distinguishes an OMITTED `ingress` block (keep automatic
    // per-service-port inbound defaults) from a DECLARED one — including an
    // explicit empty `ingress: []`, which configures the workload's inbound
    // listeners explicitly and REPLACES the defaults. Record presence so the
    // slice builder suppresses the default inbound routes for an explicit-empty
    // ingress instead of falling back to the service-port defaults. Mirrors
    // `egress_inherits_defaults`'s omitted-vs-explicit-empty distinction.
    let ingress_declared = object.spec.get("ingress").is_some();
    if let Some(raw_ingress) = object.spec.get("ingress") {
        let entries = raw_ingress
            .as_array()
            .ok_or_else(|| invalid_resource(object, "Sidecar ingress must be an array"))?;
        for entry in entries {
            let port_obj = entry
                .get("port")
                .ok_or_else(|| invalid_resource(object, "Sidecar ingress[].port is required"))?;
            let port = optional_port_field(
                object,
                port_obj.get("number"),
                "Sidecar ingress[].port.number",
            )?
            .ok_or_else(|| {
                invalid_resource(
                    object,
                    "Sidecar ingress[].port.number is required and must be 1-65535",
                )
            })?;
            // Use the ingress-specific classifier (NOT the generic
            // `app_protocol`): a custom inbound listener routes recognized
            // HTTP-family and stream-family protocols; a mistyped protocol maps
            // to `Unknown` so resolution defers it fail-closed instead of
            // exposing it on either lane. A missing protocol maps to `Tcp`
            // (Istio's unset-port default) and is stream-modeled (#3260).
            let protocol =
                sidecar_ingress_app_protocol(port_obj.get("protocol").and_then(Value::as_str));
            let name = port_obj
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let bind = entry
                .get("bind")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            // `defaultEndpoint` is OPTIONAL in Istio (an entry without one
            // forwards nowhere). We accept it as-is; resolution treats an empty
            // or unsupported endpoint as a non-modeled (deferred) listener
            // rather than rejecting the whole resource.
            let default_endpoint = entry
                .get("defaultEndpoint")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_default();
            ingress.push(MeshSidecarIngress {
                port,
                protocol,
                name,
                bind,
                default_endpoint,
            });
        }
    }
    Ok((ingress_declared, ingress))
}

fn request_authentication(
    acc: &K8sAccumulator,
    object: &K8sObject,
) -> Result<MeshRequestAuthentication, K8sTranslateError> {
    reject_unenforceable_target_refs(acc, object, "RequestAuthentication")?;
    let scope = istio_policy_scope(&acc.options, object, object.spec.get("selector"));

    let jwt_rules: Vec<MeshJwtRule> = object
        .spec
        .get("jwtRules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|rule| translate_jwt_rule(object, rule))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(MeshRequestAuthentication {
        refused: false,
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        jwt_rules,
    })
}

/// Fail-closed stand-in for a RequestAuthentication that translation refused
/// (issue #6656).
///
/// A refused resource used to be dropped from the published configuration,
/// which removes JWT validation, token stripping and gateway-owned claim
/// headers from every workload it selects: a forged or invalid token, or a
/// client-supplied claim header, then reached the backend. Ferrum cannot
/// enforce the resource faithfully, so it is published with no JWT rules and
/// `refused: true`; the data plane refuses every HTTP request to the selected
/// workloads until the resource is fixed.
///
/// The scope is the resource's own selector scope. A `targetRef(s)` attachment
/// is not supported for RequestAuthentication, so its target cannot be
/// resolved; the refusal then covers the namespace (mesh-wide in the Istio
/// root namespace), the narrowest scope that still contains the target.
pub(crate) fn refused_request_authentication(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> MeshRequestAuthentication {
    MeshRequestAuthentication {
        refused: true,
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope: refused_policy_scope(options, object),
        jwt_rules: Vec::new(),
    }
}

/// Scope a refused security resource's fail-closed marker when its reach is
/// not narrowed any further.
///
/// The resource's own `selector` scope when it declares no `targetRef(s)`.
/// A `targetRef(s)` resource whose targets Ferrum cannot place covers its
/// namespace, or the mesh in the Istio root namespace: the narrowest scope that
/// still contains every target it could name. A selector that does not parse
/// also falls back to that scope. A refused AuthorizationPolicy whose targets
/// can be placed is narrowed to them first ([`refused_target_refs_reach`]).
///
/// The status writer reports this scope from the same function (issue
/// #7863), so the `FerrumAccepted=False` message names who the marker really
/// applies to, sidecars included.
pub(crate) fn refused_policy_scope(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> PolicyScope {
    let selector = if has_istio_target_refs(&object.spec) {
        None
    } else {
        object.spec.get("selector")
    };
    istio_policy_scope(options, object, selector)
}

/// Fail-closed stand-in for an AuthorizationPolicy that translation refused
/// (GHSA-2r85-85hh-23mw).
///
/// A refused policy used to be dropped from the published configuration, which
/// removes enforcement from every workload it selects: a refused DENY stops
/// denying, a refused CUSTOM stops delegating to its external authorizer, and a
/// refused ALLOW that was a workload's only ALLOW removes the implicit-deny
/// floor, so every caller is allowed. Ferrum cannot enforce the resource
/// faithfully, so it is published under its own name with one rule that never
/// grants more than the resource did. Its scope is `reach` when the translator
/// could place a `targetRefs` policy's targets (issue #7863): its own
/// attachments, so the marker applies at their waypoints only, or no marker at
/// all when every arm names an absent unsupported `GatewayClass` no Ferrum
/// waypoint carries ([`RefusedTargetRefsReach`]). Otherwise it is
/// [`refused_policy_scope`].
///
/// The rule:
///
/// * `ALLOW` (or an omitted action): Istio's allow-nothing rule. It keeps the
///   implicit-deny floor and grants nothing, so the workload accepts only what
///   its other ALLOW policies grant.
/// * `DENY`, `CUSTOM`, or an action Ferrum cannot read: a DENY rule with no
///   conditions, which denies every request and connection to the scope. For
///   CUSTOM this matches the runtime rule that a delegation which cannot be
///   executed denies.
/// * `AUDIT` changes no decision, so it publishes nothing (`None`).
///
/// The skip map still carries the translation error, so status keeps reporting
/// the resource as rejected.
pub(crate) fn refused_authorization_policy(
    options: &K8sTranslationOptions,
    object: &K8sObject,
    reach: Option<&RefusedTargetRefsReach>,
) -> Option<MeshPolicy> {
    let scope = match reach {
        Some(RefusedTargetRefsReach::Attachments(attachments)) => PolicyScope::TargetRefs {
            attachments: attachments.clone(),
        },
        Some(RefusedTargetRefsReach::Nothing) => return None,
        None => refused_policy_scope(options, object),
    };
    let rule = match object.spec.get("action") {
        None => allow_nothing_rule(),
        Some(action) => match action.as_str() {
            Some("ALLOW") => allow_nothing_rule(),
            Some("AUDIT") => return None,
            _ => deny_everything_rule(),
        },
    };
    Some(MeshPolicy {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        rules: vec![rule],
    })
}

/// Fail-closed stand-in for a PeerAuthentication that translation refused
/// (GHSA-2r85-85hh-23mw).
///
/// Dropping a refused PeerAuthentication lets the workloads it selects fall
/// back to the next tier's mode (or Ferrum's `PERMISSIVE` default), so a
/// refused workload-level `STRICT` would admit plaintext. The resource is
/// published under its own name and selector scope at `STRICT` with no port
/// overrides. Within one tier the most restrictive mode wins, so the marker
/// can only tighten inbound mTLS for the workloads it selects.
pub(crate) fn refused_peer_authentication(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> PeerAuthentication {
    PeerAuthentication {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope: istio_policy_scope(options, object, object.spec.get("selector")),
        mtls_mode: MtlsMode::Strict,
        port_overrides: HashMap::new(),
    }
}

fn translate_jwt_rule(object: &K8sObject, rule: &Value) -> Result<MeshJwtRule, K8sTranslateError> {
    let issuer = string_field(rule, "issuer")
        .ok_or_else(|| {
            invalid_resource(
                object,
                "RequestAuthentication jwtRules[].issuer is required",
            )
        })?
        .to_string();

    if issuer.trim().is_empty() {
        return Err(invalid_resource(
            object,
            "RequestAuthentication jwtRules[].issuer must not be empty",
        ));
    }

    let audiences = optional_string_array(
        object,
        rule,
        "audiences",
        "RequestAuthentication jwtRules[].audiences",
    )?;
    // Ferrum has no OIDC discovery, so a rule needs `jwksUri` or inline
    // `jwks`. Native mesh admission (`validate_mesh_fields`) requires one too;
    // refusing here makes an issuer-only rule a fail-closed refusal (issue
    // #6656) instead of a published rule that vetoes the whole reload and
    // keeps the previous configuration in force.
    let jwks_uri = string_field(rule, "jwksUri")
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned);
    let jwks = string_field(rule, "jwks")
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned);
    if jwks_uri.is_none() && jwks.is_none() {
        return Err(invalid_resource(
            object,
            "RequestAuthentication jwtRules[] needs jwksUri or jwks; Ferrum does not discover \
             keys from the issuer",
        ));
    }

    let from_headers = jwt_from_headers(object, rule)?;

    let from_params = optional_string_array(
        object,
        rule,
        "fromParams",
        "RequestAuthentication jwtRules[].fromParams",
    )?;
    let forward_original_token = rule
        .get("forwardOriginalToken")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let output_claim_to_headers = jwt_output_claim_to_headers(object, rule)?;

    refuse_unsupported_space_delimited_claims(object, rule)?;
    let presence_is_permissive = jwt_presence_is_permissive(object, rule)?;

    // Recognized-but-unenforced JWT-rule fields. Warn by FIELD NAME only —
    // a `fromCookies` entry names the cookie a token rides in, so echoing the
    // value would log a credential location. The same fields are surfaced in
    // the resource's `deferred_fields` status block
    // (`request_authentication_deferred_fields`); keep the two in sync.
    for (field, present) in [
        (
            "outputPayloadToHeader",
            rule.get("outputPayloadToHeader").is_some(),
        ),
        ("fromCookies", rule.get("fromCookies").is_some()),
        ("timeout", rule.get("timeout").is_some()),
        ("presence", presence_is_permissive),
    ] {
        if present {
            tracing::warn!(
                namespace = %sanitize_startup_cause(
                    format!("{:?}", object.metadata.namespace.to_string()),
                    &[]
                ),
                resource = %sanitize_startup_cause(
                    format!("{:?}", object.metadata.name.to_string()),
                    &[]
                ),
                field = field,
                "RequestAuthentication jwtRules[] field is recognized but not enforced; \
                 surfaced in status deferred_fields",
            );
        }
    }

    Ok(MeshJwtRule {
        issuer,
        audiences,
        jwks_uri,
        jwks,
        from_headers,
        from_params,
        forward_original_token,
        output_claim_to_headers,
    })
}

/// Refuse `jwtRules[].spaceDelimitedClaims` entries Ferrum cannot honour.
///
/// Only `scope` and `permission` are read as space-delimited lists, as in Istio
/// with or without the field. An entry for any other claim is refused.
fn refuse_unsupported_space_delimited_claims(
    object: &K8sObject,
    rule: &Value,
) -> Result<(), K8sTranslateError> {
    let claims = optional_string_array(
        object,
        rule,
        "spaceDelimitedClaims",
        "RequestAuthentication jwtRules[].spaceDelimitedClaims",
    )?;
    for (index, claim) in claims.iter().enumerate() {
        if !crate::modes::mesh::config::MESH_SPACE_DELIMITED_CLAIMS.contains(&claim.as_str()) {
            return Err(invalid_resource(
                object,
                format!(
                    "RequestAuthentication jwtRules[].spaceDelimitedClaims[{index}] {claim:?} is \
                     not supported (only `scope` and `permission` are split on spaces)"
                ),
            ));
        }
    }
    Ok(())
}

/// Read `jwtRules[].presence`: whether it is `PERMISSIVE`.
///
/// Ferrum implements Istio's default, `OPTIONAL`: a request without a token is
/// allowed and an invalid token is refused. `PERMISSIVE` would also allow an
/// invalid token, so keeping the default only refuses more. `REQUIRED` would
/// refuse a request without the token, which Ferrum does not do, so that value
/// and any unknown one refuse the resource.
fn jwt_presence_is_permissive(object: &K8sObject, rule: &Value) -> Result<bool, K8sTranslateError> {
    match rule.get("presence") {
        None | Some(Value::Null) => Ok(false),
        Some(presence) => match presence.as_str() {
            Some("OPTIONAL") => Ok(false),
            Some("PERMISSIVE") => Ok(true),
            _ => Err(invalid_resource(
                object,
                "RequestAuthentication jwtRules[].presence supports only `OPTIONAL` and \
                 `PERMISSIVE`; to require a token, remove the field and add a DENY \
                 AuthorizationPolicy with `notRequestPrincipals: [\"*\"]` for the HTTP ports",
            )),
        },
    }
}

/// Translate `jwtRules[].outputClaimToHeaders` (issue #4277).
///
/// Istio SETS and OVERWRITES these headers from the validated token, which is
/// exactly what makes them trustworthy to a backend. Ferrum's projection is
/// gateway-owned in the same sense: `jwks_auth` strips every declared header
/// from the inbound request before validation and re-asserts it only from a
/// validated claim. Because that ownership is the security property, an entry
/// Ferrum cannot represent is REJECTED (`FerrumAccepted=False` / `Invalid`)
/// rather than dropped — a dropped entry would leave the header unowned and
/// client-forgeable on a workload migrated from Istio.
fn jwt_output_claim_to_headers(
    object: &K8sObject,
    rule: &Value,
) -> Result<Vec<MeshJwtClaimHeader>, K8sTranslateError> {
    let Some(raw) = rule.get("outputClaimToHeaders") else {
        return Ok(Vec::new());
    };
    let entries = raw.as_array().ok_or_else(|| {
        invalid_resource(
            object,
            "RequestAuthentication jwtRules[].outputClaimToHeaders must be an array of objects",
        )
    })?;
    if entries.len() > crate::modes::mesh::config::MAX_MESH_JWT_OUTPUT_CLAIM_HEADERS {
        return Err(invalid_resource(
            object,
            format!(
                "RequestAuthentication jwtRules[].outputClaimToHeaders supports at most {} entries",
                crate::modes::mesh::config::MAX_MESH_JWT_OUTPUT_CLAIM_HEADERS
            ),
        ));
    }
    let mut out: Vec<MeshJwtClaimHeader> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let path = format!("RequestAuthentication jwtRules[].outputClaimToHeaders[{index}]");
        let object_entry = entry
            .as_object()
            .ok_or_else(|| invalid_resource(object, format!("{path} must be an object")))?;
        for key in object_entry.keys() {
            if key != "header" && key != "claim" {
                return Err(invalid_resource(
                    object,
                    format!(
                        "{path} does not support field {:?}",
                        crate::modes::mesh::config::sanitize_mesh_ext_authz_diagnostic(key)
                    ),
                ));
            }
        }
        let header = string_field(entry, "header")
            .ok_or_else(|| invalid_resource(object, format!("{path}.header is required")))?;
        let claim = string_field(entry, "claim")
            .ok_or_else(|| invalid_resource(object, format!("{path}.claim is required")))?;
        let (header, claim) =
            crate::modes::mesh::config::validate_mesh_jwt_claim_header(header, claim)
                .map_err(|error| invalid_resource(object, format!("{path}: {error}")))?;
        // Backend-equivalent spellings (`X_Tenant_Id` / `x-tenant-id`) are one
        // destination, matching the injected `jwks_auth` admission. A refused
        // RequestAuthentication fails closed (issue #6656).
        if out.iter().any(|existing| {
            crate::proxy::headers::field_names_equivalent_for_backends(&existing.header, &header)
        }) {
            return Err(invalid_resource(
                object,
                format!(
                    "{path} declares header {header:?} more than once; a destination may be \
                     asserted from exactly one claim"
                ),
            ));
        }
        out.push(MeshJwtClaimHeader { header, claim });
    }
    Ok(out)
}

fn jwt_from_headers(object: &K8sObject, rule: &Value) -> Result<Vec<JwtHeader>, K8sTranslateError> {
    let Some(raw) = rule.get("fromHeaders") else {
        return Ok(Vec::new());
    };
    let Some(headers) = raw.as_array() else {
        return Err(invalid_resource(
            object,
            "RequestAuthentication jwtRules[].fromHeaders must be an array of objects",
        ));
    };

    headers
        .iter()
        .enumerate()
        .map(|(index, header)| {
            let name = string_field(header, "name").ok_or_else(|| {
                invalid_resource(
                    object,
                    format!(
                        "RequestAuthentication jwtRules[].fromHeaders[{index}].name is required"
                    ),
                )
            })?;
            let prefix = match header.get("prefix") {
                Some(prefix) => {
                    let prefix = prefix.as_str().ok_or_else(|| {
                        invalid_resource(
                            object,
                            format!(
                                "RequestAuthentication jwtRules[].fromHeaders[{index}].prefix must be a string"
                            ),
                        )
                    })?;
                    (!prefix.is_empty()).then_some(prefix)
                }
                None => None,
            };
            Ok(JwtHeader {
                name: name.to_string(),
                prefix: prefix.map(ToOwned::to_owned),
            })
        })
        .collect()
}

/// Refuse a `targetRef` / `targetRefs`-carrying resource whose attachments Ferrum cannot
/// enforce (issue #4305).
///
/// `istio_policy_scope` has three outcomes and reads `selector` only, so a
/// resource carrying ONLY either target-reference form looks selector-less and WIDENS to
/// namespace scope — or, in the Istio root namespace, to the whole mesh. For a
/// `RequestAuthentication` that installs a JWT provider on workloads that were
/// never in scope; for a `Telemetry` that can disable access logging mesh-wide.
/// Both are fail-open, so both are refused.
///
/// The attachments are still resolved through the SHARED AuthorizationPolicy
/// machinery first, so an operator sees the precise structural diagnostic
/// (unknown kind, cross-namespace Service, missing target, selector conflict)
/// before the "not enforceable here" refusal. Only `AuthorizationPolicy` /
/// `MeshPolicy` implement end-to-end `targetRefs` attachment today — see
/// `reject_unsupported_target_refs_scope` at the native/file/xDS boundary and
/// `scope_applies_to_workload`, which fails `PolicyScope::TargetRefs` closed for
/// non-waypoint slices. Translating one here would produce an accepted,
/// permanently inert policy instead of a visible rejection.
fn reject_unenforceable_target_refs(
    acc: &K8sAccumulator,
    object: &K8sObject,
    kind: &str,
) -> Result<(), K8sTranslateError> {
    if !has_istio_target_refs(&object.spec) {
        return Ok(());
    }
    if object.spec.get("selector").is_some() {
        return Err(invalid_resource(
            object,
            format!("{kind} must set at most one of selector or targetRefs"),
        ));
    }
    // Surface structural/ownership problems with the exact same diagnostics an
    // AuthorizationPolicy would produce.
    resolve_authorization_policy_target_refs(acc, object, kind)?;
    let field = if object.spec.get("targetRef").is_some() && object.spec.get("targetRefs").is_none()
    {
        "targetRef"
    } else {
        "targetRefs"
    };
    Err(invalid_resource(
        object,
        format!(
            "{kind} {field} is not supported; Ferrum implements targetRefs attachment for \
             AuthorizationPolicy only, and admitting this resource would widen it to \
             namespace-wide (or mesh-wide in the Istio root namespace) scope. Use a workload \
             selector to scope it explicitly"
        ),
    ))
}

fn istio_policy_scope(
    options: &K8sTranslationOptions,
    object: &K8sObject,
    selector: Option<&Value>,
) -> PolicyScope {
    let is_root_namespace = object.metadata.namespace == options.istio_root_namespace;
    let selector_namespace = (!is_root_namespace).then(|| object.metadata.namespace.clone());
    match workload_selector_from_istio(selector, selector_namespace) {
        Some(selector) => PolicyScope::WorkloadSelector { selector },
        None if is_root_namespace => PolicyScope::MeshWide,
        None => PolicyScope::Namespace {
            namespace: object.metadata.namespace.clone(),
        },
    }
}

fn optional_string_array(
    object: &K8sObject,
    value: &Value,
    key: &str,
    display_path: &str,
) -> Result<Vec<String>, K8sTranslateError> {
    let Some(raw) = value.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = raw.as_array() else {
        return Err(invalid_resource(
            object,
            format!("{display_path} must be an array of strings"),
        ));
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            item.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                invalid_resource(object, format!("{display_path}[{index}] must be a string"))
            })
        })
        .collect()
}

fn port_from_string(object: &K8sObject, raw: &str, field: &str) -> Result<u16, K8sTranslateError> {
    let parsed = raw.parse::<u64>().map_err(|_| {
        invalid_resource(
            object,
            format!("{field} must be a numeric port between 1 and 65535 (got {raw:?})"),
        )
    })?;
    port_from_u64(object, parsed, field)
}

/// `trafficPolicy` fields of Istio's DestinationRule that Ferrum accepts but
/// does not enforce: the path below the policy block, and the text reported
/// for it.
const UNENFORCED_TRAFFIC_POLICY_FIELDS: &[(&[&str], &str)] = &[
    (
        &["proxyProtocol"],
        "proxyProtocol (not applied: no PROXY protocol header is sent to the backend)",
    ),
    (
        &["retryBudget"],
        "retryBudget (not applied: concurrent retries are not limited; use \
         connectionPool.http.maxRetries to cap the retries of each request)",
    ),
    (
        &["tunnel"],
        "tunnel (not applied: TCP and TLS routes are not tunneled through the destination host)",
    ),
    (
        &["connectionPool", "tcp", "maxConnectionDuration"],
        "connectionPool.tcp.maxConnectionDuration (not applied: a backend connection is not \
         closed after this duration)",
    ),
    (
        &["connectionPool", "http", "useClientProtocol"],
        "connectionPool.http.useClientProtocol (not applied: the backend HTTP version does not \
         follow the client's)",
    ),
    (
        &["loadBalancer", "warmup"],
        "loadBalancer.warmup (not applied: traffic to a new endpoint is not ramped up)",
    ),
    (
        &["loadBalancer", "warmupDurationSecs"],
        "loadBalancer.warmupDurationSecs (not applied: traffic to a new endpoint is not ramped \
         up)",
    ),
];

/// `deferred_fields` entries for [`UNENFORCED_TRAFFIC_POLICY_FIELDS`] present
/// in the top-level, `portLevelSettings`, or subset policy of one
/// DestinationRule. Shared with `istio_status` so the report cannot diverge
/// from the translation warnings.
pub(crate) fn destination_rule_deferred_traffic_policy_fields(spec: &Value) -> Vec<&'static str> {
    let top_level = spec.get("trafficPolicy");
    let port_level_policies = top_level
        .and_then(|policy| policy.get("portLevelSettings"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let subset_policies = spec
        .get("subsets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|subset| subset.get("trafficPolicy"));
    let policies: Vec<&Value> = top_level
        .into_iter()
        .chain(port_level_policies)
        .chain(subset_policies)
        .collect();
    UNENFORCED_TRAFFIC_POLICY_FIELDS
        .iter()
        .filter(|(path, _)| {
            policies.iter().any(|policy| {
                path.iter()
                    .try_fold(*policy, |value, key| value.get(*key))
                    // An explicit `false` asks for what Ferrum already does.
                    .is_some_and(|value| !value.is_null() && value.as_bool() != Some(false))
            })
        })
        .map(|(_, label)| *label)
        .collect()
}

fn destination_rule(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<MeshDestinationRule, K8sTranslateError> {
    let host_raw = string_field(&object.spec, "host")
        .ok_or_else(|| invalid_resource(object, "DestinationRule requires spec.host"))?;
    let host_trimmed = host_raw.trim();
    let absolute_two_label =
        host_trimmed.ends_with('.') && host_trimmed.trim_end_matches('.').matches('.').count() == 1;
    let host_stripped = host_trimmed.trim_end_matches('.').to_ascii_lowercase();
    if host_stripped.is_empty() {
        return Err(invalid_resource(
            object,
            "DestinationRule spec.host must be a non-empty hostname",
        ));
    }
    let host = if absolute_two_label {
        format!("{host_stripped}.")
    } else {
        host_stripped
    };
    if let Some(message) = unenforced_destination_rule_field(object) {
        return Err(invalid_resource(object, message));
    }

    let traffic_policy = object
        .spec
        .get("trafficPolicy")
        .map(|tp| translate_traffic_policy(acc, object, tp, TrafficPolicyScope::TopLevelOrPort))
        .transpose()?
        .filter(traffic_policy_has_applied_fields);

    let port_level_settings = object
        .spec
        .get("trafficPolicy")
        .and_then(|tp| tp.get("portLevelSettings"))
        .map(|pls| translate_port_level_settings(acc, object, pls))
        .transpose()?
        .unwrap_or_default();

    let subsets = object
        .spec
        .get("subsets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|subset| translate_subset(acc, object, subset))
        .collect::<Result<Vec<_>, _>>()?;

    for field in destination_rule_deferred_traffic_policy_fields(&object.spec) {
        acc.warnings.push(format!(
            "DestinationRule {:?}/{:?}: trafficPolicy.{field}",
            object.metadata.namespace, object.metadata.name
        ));
    }

    // `spec.exportTo` visibility (issue #2465). Istio's default for an
    // omitted — or explicitly empty — list is PUBLIC, so it is materialized as
    // an explicit `["*"]`: the mesh model's EMPTY `export_to` means
    // namespace-local on the native/file sources, exactly like ServiceEntry and
    // the VirtualService CORS carrier, and leaving the list empty here would
    // silently make every Kubernetes DestinationRule namespace-local.
    //
    // `optional_string_array` (not the lossy `string_array`) is deliberate: a
    // non-array `exportTo`, or a non-string entry, is a REJECTION rather than a
    // silently dropped visibility constraint. The declaring namespace travels
    // on the rule itself, which is what lets `.` expand later.
    let export_to = {
        let declared = optional_string_array(
            object,
            &object.spec,
            "exportTo",
            "DestinationRule spec.exportTo",
        )?;
        let mut errors = Vec::new();
        validate_mesh_export_to("DestinationRule spec", &declared, &mut errors);
        if let Some(first) = errors.first() {
            return Err(invalid_resource(object, first.clone()));
        }
        if declared.is_empty() {
            vec!["*".to_string()]
        } else {
            let mut entries = declared;
            crate::modes::mesh::config::normalize_mesh_export_to(&mut entries);
            entries
        }
    };

    Ok(MeshDestinationRule {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        host,
        traffic_policy,
        port_level_settings,
        subsets,
        export_to,
    })
}

/// Every client TLS block of a DestinationRule: its top-level policy, its
/// ports, its subsets, and their ports.
fn destination_rule_client_tls(object: &K8sObject) -> Vec<&Value> {
    let subsets = object.spec.get("subsets").and_then(Value::as_array);
    std::iter::once(&object.spec)
        .chain(subsets.into_iter().flatten())
        .filter_map(|scope| scope.get("trafficPolicy"))
        .flat_map(|policy| {
            let ports = policy.get("portLevelSettings").and_then(Value::as_array);
            std::iter::once(policy).chain(ports.into_iter().flatten())
        })
        .filter_map(|policy| policy.get("tls"))
        .filter(|tls| tls.is_object())
        .collect()
}

/// Whether a client TLS block asks the client to originate TLS. An omitted
/// `mode` is `SIMPLE`.
fn client_tls_originates(tls: &Value) -> bool {
    string_field(tls, "mode") != Some("DISABLE")
}

/// Why a DestinationRule cannot be translated: it names a field that limits
/// which clients it applies to, how the server is verified, or which
/// certificate the client presents, and that Ferrum does not enforce. A
/// `DISABLE` block never uses its TLS material, so `caCrl` and `credentialName`
/// limit nothing there.
fn unenforced_destination_rule_field(object: &K8sObject) -> Option<&'static str> {
    if object
        .spec
        .get("workloadSelector")
        .is_some_and(|selector| !selector.is_null())
    {
        return Some(
            "DestinationRule spec.workloadSelector is not supported: Ferrum applies a rule to \
             every client workload that can see it. Remove workloadSelector to apply the rule to \
             all of them",
        );
    }
    let is_set = |tls: &Value, field: &str| {
        tls.get(field)
            .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
    };
    destination_rule_client_tls(object)
        .into_iter()
        .filter(|tls| client_tls_originates(tls))
        .find_map(|tls| {
            if is_set(tls, "caCrl") {
                Some(
                    "trafficPolicy.tls.caCrl is not supported: Ferrum does not check the server \
                     certificate against a per-rule revocation list. Remove caCrl to apply the \
                     rule without one",
                )
            } else if is_set(tls, "credentialName") {
                Some(
                    "trafficPolicy.tls.credentialName is not supported: Ferrum does not load TLS \
                     material from it. Name the material with caCertificates, and with \
                     clientCertificate and privateKey for MUTUAL; for ISTIO_MUTUAL only remove it",
                )
            } else {
                None
            }
        })
}

/// Fail-closed stand-in for a DestinationRule refused for a field Ferrum does
/// not enforce ([`unenforced_destination_rule_field`]).
///
/// A refused rule that originates TLS keeps governing its destination: the
/// stand-in keeps only the rule's host and `exportTo`, with a client TLS block
/// that closes the whole destination ([`MeshTrafficPolicyTls::refused`]). The
/// skip map still carries the translation error, so status keeps reporting the
/// resource as rejected.
///
/// `None` leaves the rule out like any other refused DestinationRule: it names
/// no such field, originates no TLS, or has no readable host or `exportTo`.
pub(crate) fn refused_destination_rule(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> Option<MeshDestinationRule> {
    unenforced_destination_rule_field(object)?;
    if !destination_rule_client_tls(object)
        .into_iter()
        .any(client_tls_originates)
    {
        return None;
    }
    let mut visible = object.clone();
    visible
        .spec
        .as_object_mut()?
        .retain(|field, _| matches!(field.as_str(), "host" | "exportTo"));
    let mut rule = destination_rule(&mut K8sAccumulator::new(options.clone()), &visible).ok()?;
    rule.traffic_policy = Some(MeshTrafficPolicy {
        tls: Some(MeshTrafficPolicyTls::refused()),
        ..MeshTrafficPolicy::default()
    });
    Some(rule)
}

/// Parse Istio `trafficPolicy.portLevelSettings` into a per-port
/// [`MeshTrafficPolicy`] map keyed by port number. Each entry is a regular
/// traffic-policy block scoped to one port; the cold-path apply pass layers
/// the resolved policy onto the matching upstream's `port_overrides`.
fn translate_port_level_settings(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    value: &Value,
) -> Result<HashMap<u16, MeshTrafficPolicy>, K8sTranslateError> {
    let entries = value.as_array().ok_or_else(|| {
        invalid_resource(object, "trafficPolicy.portLevelSettings must be an array")
    })?;

    let mut out = HashMap::with_capacity(entries.len());
    let mut seen_ports = HashSet::with_capacity(entries.len());
    for entry in entries {
        let port_value = entry
            .get("port")
            .and_then(|p| p.get("number"))
            .ok_or_else(|| {
                invalid_resource(
                    object,
                    "trafficPolicy.portLevelSettings[].port.number is required",
                )
            })?;
        let port_u64 = port_value.as_u64().ok_or_else(|| {
            invalid_resource(
                object,
                "trafficPolicy.portLevelSettings[].port.number must be an integer",
            )
        })?;
        let port = port_from_u64(
            object,
            port_u64,
            "trafficPolicy.portLevelSettings[].port.number",
        )?;

        if !seen_ports.insert(port) {
            return Err(invalid_resource(
                object,
                format!("trafficPolicy.portLevelSettings has duplicate port \"{port}\""),
            ));
        }
        let policy =
            translate_traffic_policy(acc, object, entry, TrafficPolicyScope::TopLevelOrPort)?;
        if traffic_policy_has_applied_fields(&policy) {
            out.insert(port, policy);
        }
    }
    Ok(out)
}

fn traffic_policy_has_applied_fields(policy: &MeshTrafficPolicy) -> bool {
    policy != &MeshTrafficPolicy::default()
}

/// Where a `trafficPolicy` block sits in a DestinationRule. All supported HTTP
/// connection-pool fields are preserved and enforced in every scope; the scope
/// remains explicit because the apply layer gives subset policy its own
/// precedence tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficPolicyScope {
    /// `spec.trafficPolicy` or a `spec.trafficPolicy.portLevelSettings[]` entry.
    TopLevelOrPort,
    /// `spec.subsets[].trafficPolicy`. Same applied HTTP connection-pool fields
    /// as top-level/port, resolved with field-level precedence
    /// `portLevelSettings` > selected subset > top-level.
    Subset,
}

fn translate_traffic_policy(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    value: &Value,
    scope: TrafficPolicyScope,
) -> Result<MeshTrafficPolicy, K8sTranslateError> {
    let tcp = value.get("connectionPool").and_then(|cp| cp.get("tcp"));

    let connect_timeout_ms = match tcp.and_then(|tcp| tcp.get("connectTimeout")) {
        Some(raw) => Some(parse_tcp_connect_timeout_ms(object, raw)?),
        None => None,
    };

    let max_connections = tcp
        .map(|tcp| translate_tcp_max_connections(object, tcp))
        .transpose()?
        .flatten();

    let tcp_keepalive = tcp
        .and_then(|tcp| tcp.get("tcpKeepalive"))
        .map(|ka| translate_tcp_keepalive(object, ka))
        .transpose()?
        .filter(|cfg| !cfg.is_empty());

    let tcp_idle_timeout_seconds = match tcp.and_then(|tcp| string_field(tcp, "idleTimeout")) {
        Some(raw) => Some(parse_tcp_idle_timeout_seconds(object, raw)?),
        None => None,
    };

    let connection_pool_http = value
        .get("connectionPool")
        .and_then(|cp| cp.get("http"))
        .map(|http| translate_connection_pool_http(acc, object, http, scope))
        .transpose()?
        .flatten();

    let outlier_detection = value
        .get("outlierDetection")
        .map(|od| translate_outlier_detection(object, od))
        .transpose()?;

    let load_balancer = value
        .get("loadBalancer")
        .and_then(|lb| {
            (lb.get("simple").is_some()
                || lb.get("consistentHash").is_some()
                || lb.get("localityLbSetting").is_none())
            .then(|| translate_load_balancer(acc, object, lb))
        })
        .transpose()?;

    // `localityLbSetting` lives under `trafficPolicy.loadBalancer.localityLbSetting`
    // in the Istio v1beta1 schema. Parse it independently of the algorithm so
    // operators that configure only `localityLbSetting` (no simple/consistentHash
    // change) still get weighted distribution and failover semantics.
    let locality_lb_setting = value
        .get("loadBalancer")
        .and_then(|lb| lb.get("localityLbSetting"))
        .map(|setting| translate_locality_lb_setting(object, setting))
        .transpose()?;

    let tls = value
        .get("tls")
        .map(|tls| translate_client_tls_settings(object, tls, &acc.options.istio_root_namespace))
        .transpose()?;

    Ok(MeshTrafficPolicy {
        connect_timeout_ms,
        outlier_detection,
        load_balancer,
        tls,
        locality_lb_setting,
        max_connections,
        tcp_keepalive,
        tcp_idle_timeout_seconds,
        connection_pool_http,
    })
}

/// Parse `connectionPool.tcp.maxConnections`. Istio's schema typing is
/// `int32`; values <= 0 are rejected with an error so operators see the
/// misconfiguration at translate time rather than silently dropping the cap.
/// Values > `u32::MAX` cannot occur because the upper bound is already the
/// Istio CRD's `int32` validation, but the explicit clamp keeps the parse
/// total even when callers feed us unvalidated JSON.
fn translate_tcp_max_connections(
    object: &K8sObject,
    tcp: &Value,
) -> Result<Option<u32>, K8sTranslateError> {
    let Some(value) = tcp.get("maxConnections") else {
        return Ok(None);
    };
    let raw = value.as_i64().ok_or_else(|| {
        invalid_resource(
            object,
            "trafficPolicy.connectionPool.tcp.maxConnections must be an integer",
        )
    })?;
    if raw <= 0 {
        return Err(invalid_resource(
            object,
            "trafficPolicy.connectionPool.tcp.maxConnections must be positive".to_string(),
        ));
    }
    if raw > i64::from(u32::MAX) {
        return Err(invalid_resource(
            object,
            format!("trafficPolicy.connectionPool.tcp.maxConnections (\"{raw}\") exceeds u32::MAX"),
        ));
    }
    Ok(Some(raw as u32))
}

/// Translate Istio `connectionPool.tcp.tcpKeepalive` into Ferrum's typed
/// keepalive override. Each subfield is independently optional. `time` and
/// `interval` are `google.protobuf.Duration` strings; sub-second values are
/// rejected because the underlying `TCP_KEEPIDLE` / `TCP_KEEPINTVL` socket
/// options are specified in seconds on every supported platform. `probes` is
/// `uint32`; zero is rejected because the socket option requires at least one
/// probe before declaring the connection dead.
fn translate_tcp_keepalive(
    object: &K8sObject,
    keepalive: &Value,
) -> Result<crate::config::types::TcpKeepaliveCfg, K8sTranslateError> {
    let time_seconds = match string_field(keepalive, "time") {
        Some(raw) => Some(parse_keepalive_duration_seconds(object, "time", raw)?),
        None => None,
    };
    let interval_seconds = match string_field(keepalive, "interval") {
        Some(raw) => Some(parse_keepalive_duration_seconds(object, "interval", raw)?),
        None => None,
    };
    let probes = match keepalive.get("probes") {
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                invalid_resource(
                    object,
                    "trafficPolicy.connectionPool.tcp.tcpKeepalive.probes must be a non-negative integer",
                )
            })?;
            if raw == 0 {
                return Err(invalid_resource(
                    object,
                    "trafficPolicy.connectionPool.tcp.tcpKeepalive.probes must be positive",
                ));
            }
            if raw > u64::from(u32::MAX) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.connectionPool.tcp.tcpKeepalive.probes (\"{raw}\") exceeds u32::MAX"
                    ),
                ));
            }
            Some(raw as u32)
        }
        None => None,
    };
    Ok(crate::config::types::TcpKeepaliveCfg {
        time_seconds,
        interval_seconds,
        probes,
    })
}

/// Parse an Istio duration into whole seconds. Sub-second values (e.g.,
/// `"500ms"`) are rejected — TCP_KEEPIDLE / TCP_KEEPINTVL are specified in
/// seconds on every supported platform, and rounding silently would let an
/// operator's intent (idle probe at 1.5s) come up at 1s with no warning.
fn parse_keepalive_duration_seconds(
    object: &K8sObject,
    field: &str,
    raw: &str,
) -> Result<u32, K8sTranslateError> {
    let ms = parse_istio_duration_ms(raw).ok_or_else(|| {
        invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.tcpKeepalive.{field} {raw:?} is not a valid \
                 Istio duration"
            ),
        )
    })?;
    if ms == 0 {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.tcpKeepalive.{field} must be at least 1s, got \
                 {raw:?}"
            ),
        ));
    }
    if ms % 1000 != 0 {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.tcpKeepalive.{field} {raw:?} must be a whole \
                 number of seconds (sub-second precision is not supported by TCP keepalive \
                 socket options)"
            ),
        ));
    }
    let seconds = ms / 1000;
    if seconds > u64::from(u32::MAX) {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.tcpKeepalive.{field} {raw:?} exceeds u32::MAX \
                 seconds"
            ),
        ));
    }
    Ok(seconds as u32)
}

/// Translate Istio `connectionPool.http` into Ferrum's typed HTTP overlay.
///
/// Supported fields: `idleTimeout`, `http2MaxRequests`, `maxConcurrentStreams`,
/// `h2UpgradePolicy`, `maxRetries`, and `http1MaxPendingRequests`.
/// `maxRequestsPerConnection` is
/// parsed and validated for operator feedback, but is NOT projected because the
/// runtime does not have close-after-N-requests behavior for the shared backend
/// pools. Returning `Ok(None)` from this function signals
/// "block was present but no supported field was set" so the caller can skip
/// emitting an empty overlay on the slice.
///
/// All six applied fields are enforced at top-level, `portLevelSettings`, AND
/// subset scope with field-level precedence
/// `portLevelSettings` > selected subset > top-level.
///
/// `http2MaxRequests` and `maxConcurrentStreams` are DIFFERENT controls and are
/// carried separately (issue #3775). `http2MaxRequests` is Istio's "maximum
/// number of active requests to a destination, applicable to both HTTP1.1 and
/// HTTP2" — a destination-wide request budget enforced by
/// `src/backend_active_request_limit.rs` across every transport, connection, and
/// pool shard. `maxConcurrentStreams` is the per-HTTP/2-connection stream limit
/// and is the only one of the two that programs the hyper H2 builder.
///
/// `maxRetries` semantics differ honestly from Envoy: Envoy's
/// `connectionPool.http.maxRetries` is a cluster-wide outstanding-retry
/// concurrency budget; Ferrum's retry model is per-request, so the field is
/// projected as a per-request retry-count CAP (see `docs/mesh.md` and
/// `route_retry_ceiling` / `retry_attempt_allowed_for_target`). It is
/// validated as a non-negative integer;
/// zero explicitly disables an existing retry policy for the destination.
///
/// `http1MaxPendingRequests` is honestly reinterpreted as a max-concurrent-
/// in-flight-HTTP/1.1-requests cap, NOT Envoy's connection-pending-queue:
/// reqwest's `send()` resolves at response headers with no connection-acquire
/// hook, so true pending-queue depth is unmeasurable (see `docs/mesh.md`;
/// "upstream overflow" → 503). Scoped to the reqwest/H1 dispatch path; validated
/// as a positive integer here (zero rejected) like the other uint32 knobs.
///
/// `scope` is retained for call-site clarity; validation and carriage are
/// identical in all scopes.
fn translate_connection_pool_http(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    http: &Value,
    _scope: TrafficPolicyScope,
) -> Result<Option<crate::modes::mesh::config::MeshConnectionPoolHttp>, K8sTranslateError> {
    use crate::modes::mesh::config::MeshConnectionPoolHttp;

    // `maxRequestsPerConnection` is parsed and validated so malformed
    // DestinationRules still fail closed, but it is not carried on the mesh
    // overlay: the runtime has no close-after-N backend request behavior for
    // the shared reqwest/direct-H2/gRPC/H3/HBONE pools. Keep this warning and
    // `DEFERRED_CONNECTION_POOL_HTTP_FIELDS` in `istio_status.rs` in sync.
    if let Some(v) = http.get("maxRequestsPerConnection") {
        let _ = translate_http_uint32(object, "maxRequestsPerConnection", v, true)?;
        acc.warnings.push(format!(
            "DestinationRule {:?}/{:?}: connectionPool.http.maxRequestsPerConnection is parsed \
             and validated but not applied (backend close-after-N-requests is unsupported); use \
             maxConcurrentStreams for per-connection HTTP/2 stream concurrency or \
             http2MaxRequests for the destination-wide active-request budget instead",
            object.metadata.namespace, object.metadata.name
        ));
    }
    let idle_timeout_ms = match string_field(http, "idleTimeout") {
        Some(raw) => Some(parse_http_idle_timeout_ms(object, raw)?),
        None => None,
    };
    let http2_max_requests = match http.get("http2MaxRequests") {
        Some(v) => Some(translate_http_uint32(object, "http2MaxRequests", v, false)?),
        None => None,
    };
    // Istio's per-HTTP/2-connection stream control. Distinct from
    // `http2MaxRequests` above: this one, and only this one, programs the H2
    // transport builder. Zero is rejected like the other positive uint32 knobs.
    let max_concurrent_streams = match http.get("maxConcurrentStreams") {
        Some(v) => Some(translate_http_uint32(
            object,
            "maxConcurrentStreams",
            v,
            false,
        )?),
        None => None,
    };
    let h2_upgrade_policy = match http.get("h2UpgradePolicy") {
        Some(v) => translate_h2_upgrade_policy(object, v)?,
        None => None,
    };
    // `maxRetries: 0` is an explicit cap that disables an existing retry
    // policy for this destination without synthesizing one. This is especially
    // important at subset scope, where operators use zero to keep a fragile
    // subset from inheriting the broader route's retry budget (#3241).
    let max_retries = match http.get("maxRetries") {
        Some(v) => Some(translate_http_uint32(object, "maxRetries", v, true)?),
        None => None,
    };

    // `http1MaxPendingRequests` — honestly reinterpreted as a concurrent
    // in-flight HTTP/1.1 request cap because reqwest exposes no true
    // connection-pending-queue hook. Validated as a positive integer like the
    // other uint32 knobs (zero would shed every H1 request). Applied at runtime
    // as a per-logical-destination `(namespace, upstream/Service identity,
    // policy port, selected subset)` in-flight gate on the reqwest/H1 dispatch
    // path and H3→plain bridge (503 "upstream overflow" when full); see
    // `Proxy.pool_http1_max_pending_requests` and
    // `src/backend_pending_limit.rs`. No longer deferred at top-level/port.
    let http1_max_pending_requests = match http.get("http1MaxPendingRequests") {
        Some(v) => Some(translate_http_uint32(
            object,
            "http1MaxPendingRequests",
            v,
            false,
        )?),
        None => None,
    };

    let overlay = MeshConnectionPoolHttp {
        idle_timeout_ms,
        http2_max_requests,
        max_concurrent_streams,
        h2_upgrade_policy,
        max_retries,
        http1_max_pending_requests,
    };
    if overlay == MeshConnectionPoolHttp::default() {
        Ok(None)
    } else {
        Ok(Some(overlay))
    }
}

/// Parse `connectionPool.http.h2UpgradePolicy`. Istio's enum is `DEFAULT`,
/// `DO_NOT_UPGRADE`, `UPGRADE`. `DEFAULT` maps to the explicit
/// `H2UpgradePolicy::Default` variant (NOT `None`): dispatch treats it like
/// absent (probe-driven), but carrying it lets an EXPLICIT port-level
/// `DEFAULT` clear an inherited top-level `UPGRADE`/`DO_NOT_UPGRADE` for that
/// port (see `apply_connection_pool_http_to_port_override`), which a collapse
/// to `None` (indistinguishable from absent) could not do. Unknown values
/// fail closed at translate time rather than silently defaulting — a typo
/// should surface, not be guessed.
fn translate_h2_upgrade_policy(
    object: &K8sObject,
    value: &Value,
) -> Result<Option<crate::config::types::H2UpgradePolicy>, K8sTranslateError> {
    use crate::config::types::H2UpgradePolicy;
    let raw = value.as_str().ok_or_else(|| {
        invalid_resource(
            object,
            "trafficPolicy.connectionPool.http.h2UpgradePolicy must be a string",
        )
    })?;
    match raw {
        "DEFAULT" => Ok(Some(H2UpgradePolicy::Default)),
        "UPGRADE" => Ok(Some(H2UpgradePolicy::Upgrade)),
        "DO_NOT_UPGRADE" => Ok(Some(H2UpgradePolicy::DoNotUpgrade)),
        _ => Err(invalid_resource(
            object,
            "trafficPolicy.connectionPool.http.h2UpgradePolicy is not a valid value (expected DEFAULT, UPGRADE, or DO_NOT_UPGRADE)",
        )),
    }
}

/// Parse a uint32 `connectionPool.http.*` knob. Negative and non-integer
/// values are always rejected. `allow_zero` controls the lower bound: most
/// knobs (`http2MaxRequests`, `maxConcurrentStreams`,
/// `http1MaxPendingRequests`) reject `0`, while
/// `maxRetries` accepts it as an explicit retry-disabling cap and
/// `maxRequestsPerConnection` accepts it as Istio's documented "unlimited"
/// sentinel. The latter field is still deferred, but accepting `0` keeps
/// validation compatible with Istio while status/warnings make the no-op visible.
fn translate_http_uint32(
    object: &K8sObject,
    field: &str,
    value: &Value,
    allow_zero: bool,
) -> Result<u32, K8sTranslateError> {
    let raw = value.as_i64().ok_or_else(|| {
        invalid_resource(
            object,
            format!("trafficPolicy.connectionPool.http.{field} must be an integer"),
        )
    })?;
    let lower_bound_violated = if allow_zero { raw < 0 } else { raw <= 0 };
    if lower_bound_violated {
        let requirement = if allow_zero {
            "must be non-negative"
        } else {
            "must be positive"
        };
        return Err(invalid_resource(
            object,
            format!("trafficPolicy.connectionPool.http.{field} {requirement}"),
        ));
    }
    if raw > i64::from(u32::MAX) {
        return Err(invalid_resource(
            object,
            format!("trafficPolicy.connectionPool.http.{field} exceeds u32::MAX"),
        ));
    }
    Ok(raw as u32)
}

/// Parse `connectionPool.http.idleTimeout` (`google.protobuf.Duration`
/// string) into milliseconds. Sub-second precision is rejected because the
/// downstream `Proxy.pool_idle_timeout_seconds` field is whole-second
/// granular and silently rounding `500ms` to `1s` would not match the
/// operator's intent. Zero is rejected for the same reason (the H1/H2 pool
/// treats `0s` as "no idle reuse" which is almost certainly a misconfig).
///
/// Upper bound mirrors `crate::config::types::MAX_POOL_IDLE_TIMEOUT` (1
/// hour). The per-target Cow-clone in `resolve_effective_proxy_for_target`
/// writes the resolved seconds value directly onto `Proxy` without re-running
/// `validate_fields()`, so an `idleTimeout` above the proxy-level cap would
/// silently bypass that validator. Rejecting here keeps the translate path
/// and the admin admit path consistent.
fn parse_http_idle_timeout_ms(object: &K8sObject, raw: &str) -> Result<u64, K8sTranslateError> {
    let ms = parse_istio_duration_ms(raw).ok_or_else(|| {
        invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.http.idleTimeout {raw:?} is not a valid Istio \
                 duration"
            ),
        )
    })?;
    if ms == 0 {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.http.idleTimeout must be at least 1s, got {raw:?}"
            ),
        ));
    }
    if ms % 1000 != 0 {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.http.idleTimeout {raw:?} must be a whole number of \
                 seconds (sub-second precision is not supported by the proxy idle-timeout field)"
            ),
        ));
    }
    let max_ms = crate::config::types::MAX_POOL_IDLE_TIMEOUT.saturating_mul(1_000);
    if ms > max_ms {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.http.idleTimeout {raw:?} exceeds the proxy \
                 idle-timeout cap of {}s",
                crate::config::types::MAX_POOL_IDLE_TIMEOUT
            ),
        ));
    }
    Ok(ms)
}

/// Parse `connectionPool.tcp.idleTimeout` into whole seconds.
///
/// Unlike HTTP `idleTimeout` (a pool idle bound that rejects 0), TCP idle is
/// a bidirectional inactivity watermark on the byte relay: `0s` / `0ms` means
/// disabled, matching `Proxy.tcp_idle_timeout_seconds`. Sub-second values
/// other than 0 are rejected because the proxy field is whole-second
/// granular. Values above `MAX_TCP_IDLE_TIMEOUT` (24h) are rejected so the
/// K8s surface stays consistent with the admin admit-path validator.
/// `connectionPool.tcp.connectTimeout` lands on the proxy's
/// `backend_connect_timeout_ms` (or a per-port override of it), which config
/// validation bounds to `1..=MAX_TIMEOUT_MS`. Refuse anything outside that
/// range here, like the sibling durations, rather than silently dropping an
/// unparseable value (which kept the default timeout while reporting the
/// resource Accepted) or emitting a value the data plane refuses.
fn parse_tcp_connect_timeout_ms(object: &K8sObject, raw: &Value) -> Result<u64, K8sTranslateError> {
    let ms = raw
        .as_str()
        .and_then(parse_istio_duration_ms)
        .ok_or_else(|| {
            invalid_resource(
                object,
                "trafficPolicy.connectionPool.tcp.connectTimeout is not a valid Istio duration",
            )
        })?;
    if ms == 0 || ms > MAX_TIMEOUT_MS {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.connectTimeout must be between 1ms and \
                 {MAX_TIMEOUT_MS}ms"
            ),
        ));
    }
    Ok(ms)
}

fn parse_tcp_idle_timeout_seconds(object: &K8sObject, raw: &str) -> Result<u64, K8sTranslateError> {
    let ms = parse_istio_duration_ms(raw).ok_or_else(|| {
        invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.idleTimeout {raw:?} is not a valid Istio duration"
            ),
        )
    })?;
    if ms == 0 {
        return Ok(0);
    }
    if ms % 1000 != 0 {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.idleTimeout {raw:?} must be a whole number of \
                 seconds (sub-second precision is not supported by the proxy idle-timeout field)"
            ),
        ));
    }
    let seconds = ms / 1000;
    if seconds > crate::config::types::MAX_TCP_IDLE_TIMEOUT {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.connectionPool.tcp.idleTimeout {raw:?} exceeds the proxy \
                 idle-timeout cap of {}s",
                crate::config::types::MAX_TCP_IDLE_TIMEOUT
            ),
        ));
    }
    Ok(seconds)
}

fn translate_locality_lb_setting(
    object: &K8sObject,
    value: &Value,
) -> Result<MeshLocalityLbSetting, K8sTranslateError> {
    let enabled = value
        .get("enabled")
        .and_then(Value::as_bool)
        // Istio's default for `enabled` is true when the block is present.
        .unwrap_or(true);

    let has_distribute = value.get("distribute").is_some();
    let has_failover = value.get("failover").is_some();
    let has_failover_priority = value.get("failoverPriority").is_some();
    let mode_count = has_distribute as u8 + has_failover as u8 + has_failover_priority as u8;
    if mode_count > 1 {
        return Err(invalid_resource(
            object,
            "trafficPolicy.loadBalancer.localityLbSetting must set only one of \
             distribute, failover, or failoverPriority",
        ));
    }

    let distribute = if let Some(entries) = value.get("distribute") {
        let arr = entries.as_array().ok_or_else(|| {
            invalid_resource(
                object,
                "trafficPolicy.loadBalancer.localityLbSetting.distribute must be an array",
            )
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for (idx, entry) in arr.iter().enumerate() {
            let from = string_field(entry, "from")
                .ok_or_else(|| {
                    invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].from is required"
                        ),
                    )
                })?
                .to_string();
            if !is_valid_locality_pattern(&from) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].from \
                         {from:?} is not a valid region[/zone[/subzone]] locality"
                    ),
                ));
            }
            let to_obj = entry.get("to").and_then(Value::as_object).ok_or_else(|| {
                invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].to is required"
                    ),
                )
            })?;
            let mut to = std::collections::BTreeMap::new();
            for (locality, weight) in to_obj {
                if !is_valid_locality_pattern(locality) {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].to \
                             key {locality:?} is not a valid region[/zone[/subzone]] locality"
                        ),
                    ));
                }
                let weight_u64 = weight.as_u64().ok_or_else(|| {
                    invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].to \
                             value for {locality:?} must be a non-negative integer"
                        ),
                    )
                })?;
                if weight_u64 > u64::from(u32::MAX) {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].to \
                             value for {locality:?} exceeds u32::MAX"
                        ),
                    ));
                }
                to.insert(locality.clone(), weight_u64 as u32);
            }
            if to.is_empty() {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.distribute[{idx}].to \
                         must not be empty"
                    ),
                ));
            }
            out.push(MeshLocalityDistribute { from, to });
        }
        out
    } else {
        Vec::new()
    };

    let failover = if let Some(entries) = value.get("failover") {
        let arr = entries.as_array().ok_or_else(|| {
            invalid_resource(
                object,
                "trafficPolicy.loadBalancer.localityLbSetting.failover must be an array",
            )
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for (idx, entry) in arr.iter().enumerate() {
            let from = string_field(entry, "from")
                .ok_or_else(|| {
                    invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.failover[{idx}].from is required"
                        ),
                    )
                })?
                .to_string();
            if !is_valid_failover_region(&from) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failover[{idx}].from \
                         {from:?} is not a valid region name"
                    ),
                ));
            }
            let to = string_field(entry, "to")
                .ok_or_else(|| {
                    invalid_resource(
                        object,
                        format!(
                            "trafficPolicy.loadBalancer.localityLbSetting.failover[{idx}].to is required"
                        ),
                    )
                })?
                .to_string();
            if !is_valid_failover_region(&to) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failover[{idx}].to \
                         {to:?} is not a valid region name"
                    ),
                ));
            }
            if from == to {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failover[{idx}] cannot fail \
                         over a region to itself ({from:?})"
                    ),
                ));
            }
            out.push(MeshLocalityFailover { from, to });
        }
        out
    } else {
        Vec::new()
    };

    let failover_priority = if let Some(entries) = value.get("failoverPriority") {
        let arr = entries.as_array().ok_or_else(|| {
            invalid_resource(
                object,
                "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority must be an array",
            )
        })?;
        if arr.is_empty() {
            return Err(invalid_resource(
                object,
                "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority must not be empty",
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        let mut seen = std::collections::BTreeSet::new();
        for (idx, entry) in arr.iter().enumerate() {
            let Some(raw) = entry.as_str() else {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority[{idx}] \
                         must be a string"
                    ),
                ));
            };
            let Some((key, _override)) = crate::config::types::parse_failover_priority_entry(raw)
            else {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority[{idx}] \
                         is not a valid label key or key=value entry with exactly one '='"
                    ),
                ));
            };
            // Duplicate *identical* raw strings are accepted (Istio keeps every
            // list position as a match step) but surface a deterministic warning
            // so operators notice accidental repetition. Rejecting would silently
            // diverge from Istio admission of the same YAML. Ranking still
            // resolves expected values through one override map (last key=value
            // wins for that key at every position, including bare-key entries) —
            // distinct forms of the same key (`version=v1` vs `version`) do not
            // trip this raw-string dedupe.
            if !seen.insert(raw.to_string()) {
                tracing::warn!(
                    resource = %sanitize_startup_cause(
                        format!("{:?}", object.metadata.name.to_string()),
                        &[]
                    ),
                    namespace = %sanitize_startup_cause(
                        format!("{:?}", object.metadata.namespace.to_string()),
                        &[]
                    ),
                    key = %sanitize_startup_cause(format!("{:?}", key.to_string()), &[]),
                    index = idx,
                    "DestinationRule localityLbSetting.failoverPriority contains a duplicate \
                     identical entry; each list position remains a match step (expected values \
                     still follow Istio's last-wins override map for that key)"
                );
            }
            // Key must be a non-empty Kubernetes-style label key fragment.
            if key.chars().any(|c| c.is_whitespace()) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority[{idx}] \
                         key must not contain whitespace"
                    ),
                ));
            }
            out.push(raw.to_string());
        }
        out
    } else {
        Vec::new()
    };

    Ok(MeshLocalityLbSetting {
        enabled,
        distribute,
        failover,
        failover_priority,
    })
}

fn is_valid_locality_pattern(raw: &str) -> bool {
    if !has_valid_locality_segments(raw) {
        return false;
    }
    let Some(locality) = crate::config::types::LocalityPreference::parse(raw) else {
        return false;
    };
    if locality.region == "*" {
        return locality.zone.is_none() && locality.sub_zone.is_none();
    }
    if locality.zone.as_deref() == Some("*") {
        return locality.sub_zone.is_none();
    }
    true
}

fn has_valid_locality_segments(raw: &str) -> bool {
    let mut count = 0usize;
    for segment in raw.split('/') {
        count += 1;
        if count > 3 || segment.is_empty() || segment != segment.trim() {
            return false;
        }
    }
    count > 0
}

fn is_valid_failover_region(raw: &str) -> bool {
    let Some(locality) = crate::config::types::LocalityPreference::parse(raw) else {
        return false;
    };
    raw == raw.trim()
        && !raw.contains('/')
        && locality.region != "*"
        && locality.zone.is_none()
        && locality.sub_zone.is_none()
}

/// Translate Istio `DestinationRule.trafficPolicy.tls` (a.k.a.
/// `ClientTLSSettings`) into a `MeshTrafficPolicyTls`.
///
/// `mode` maps:
/// - `DISABLE` -> `MtlsMode::Disable`
/// - `SIMPLE` -> `MtlsMode::Simple`
/// - `MUTUAL` -> `MtlsMode::Mutual`
/// - `ISTIO_MUTUAL` -> `MtlsMode::IstioMutual`
///
/// Validation:
/// - `ISTIO_MUTUAL` rejects explicit `clientCertificate`/`privateKey`/
///   `caCertificates` — Istio reuses the workload's SPIFFE identity material.
/// - `MUTUAL` requires both `clientCertificate` AND `privateKey` (matches
///   Istio's `pilot-validation`).
fn translate_client_tls_settings(
    object: &K8sObject,
    value: &Value,
    root_namespace: &str,
) -> Result<MeshTrafficPolicyTls, K8sTranslateError> {
    let mode_raw = string_field(value, "mode").unwrap_or("SIMPLE");
    let mode = match mode_raw {
        "DISABLE" => MtlsMode::Disable,
        "SIMPLE" => MtlsMode::Simple,
        "MUTUAL" => MtlsMode::Mutual,
        "ISTIO_MUTUAL" => MtlsMode::IstioMutual,
        other => {
            return Err(invalid_resource(
                object,
                format!(
                    "trafficPolicy.tls.mode {other:?} is unsupported (expected one of \
                     DISABLE, SIMPLE, MUTUAL, ISTIO_MUTUAL)"
                ),
            ));
        }
    };

    let sni = string_field(value, "sni").map(ToOwned::to_owned);
    let ca_certificates = string_field(value, "caCertificates").map(ToOwned::to_owned);
    let client_certificate = string_field(value, "clientCertificate").map(ToOwned::to_owned);
    let private_key = string_field(value, "privateKey").map(ToOwned::to_owned);
    let subject_alt_names = string_array(value, "subjectAltNames");
    if subject_alt_names.len() > MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES {
        return Err(invalid_resource(
            object,
            format!(
                "trafficPolicy.tls.subjectAltNames must not have more than {} entries (got \"{}\")",
                MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES,
                subject_alt_names.len()
            ),
        ));
    }
    for (idx, san) in subject_alt_names.iter().enumerate() {
        if san.len() > MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH {
            return Err(invalid_resource(
                object,
                format!(
                    "trafficPolicy.tls.subjectAltNames[{idx}] must not exceed {} characters (got \
                     \"{}\")",
                    MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH,
                    san.len()
                ),
            ));
        }
        if let Err(e) = validate_backend_tls_san_allow_list_entry(san) {
            return Err(invalid_resource(
                object,
                format!("trafficPolicy.tls.subjectAltNames[{idx}]: {e}"),
            ));
        }
    }
    if let Some(ref sni_value) = sni
        && let Err(e) = validate_backend_tls_sni(sni_value)
    {
        return Err(invalid_resource(
            object,
            format!("trafficPolicy.tls.sni: {e}"),
        ));
    }
    let insecure_skip_verify = value
        .get("insecureSkipVerify")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(ca_certificates) = ca_certificates.as_deref()
        && let Err(error) = validate_tls_material_source_field(
            "trafficPolicy.tls.caCertificates",
            ca_certificates,
            crate::tls::source::MaterialKind::CaBundle,
        )
    {
        return Err(invalid_resource(object, error));
    }
    let client_material = [
        (
            "trafficPolicy.tls.clientCertificate",
            client_certificate.as_deref(),
            crate::tls::source::MaterialKind::Cert,
        ),
        (
            "trafficPolicy.tls.privateKey",
            private_key.as_deref(),
            crate::tls::source::MaterialKind::Key,
        ),
    ];
    for (field, value, kind) in client_material {
        if let Some(value) = value
            && let Err(error) = validate_tls_material_source_field(field, value, kind)
        {
            return Err(invalid_resource(object, error));
        }
    }
    if let Some(error) = validate_system_trust_roots_skip_verify_pairing(
        "trafficPolicy.tls.caCertificates",
        "trafficPolicy.tls.insecureSkipVerify",
        ca_certificates.as_deref(),
        insecure_skip_verify,
    ) {
        return Err(invalid_resource(object, error));
    }

    match mode {
        MtlsMode::IstioMutual => {
            if client_certificate.is_some() || private_key.is_some() || ca_certificates.is_some() {
                return Err(invalid_resource(
                    object,
                    "trafficPolicy.tls.mode=ISTIO_MUTUAL must not set \
                     clientCertificate/privateKey/caCertificates — Istio reuses the \
                     workload's SPIFFE identity material",
                ));
            }
        }
        MtlsMode::Mutual => {
            if client_certificate.is_none() || private_key.is_none() {
                return Err(invalid_resource(
                    object,
                    "trafficPolicy.tls.mode=MUTUAL requires both clientCertificate and \
                     privateKey",
                ));
            }
        }
        MtlsMode::Disable | MtlsMode::Simple => {}
        // PeerAuthentication-side modes can't be set via DR.tls.mode in Istio;
        // translation above only emits the four client-side modes.
        MtlsMode::Strict | MtlsMode::Permissive | MtlsMode::Unset => {
            return Err(invalid_resource(
                object,
                format!("trafficPolicy.tls.mode {mode_raw:?} is not a client-side TLS mode"),
            ));
        }
    }

    // The proxy resolves this material with its own identity, so a rule in a
    // tenant namespace may not name another namespace's Secret, a store only
    // the gateway can read, or a file outside the tenant file roots.
    let referenced_material = [
        (
            "trafficPolicy.tls.caCertificates",
            ca_certificates.as_deref(),
            crate::tls::source::MaterialKind::CaBundle,
        ),
        (
            "trafficPolicy.tls.clientCertificate",
            client_certificate.as_deref(),
            crate::tls::source::MaterialKind::Cert,
        ),
        (
            "trafficPolicy.tls.privateKey",
            private_key.as_deref(),
            crate::tls::source::MaterialKind::Key,
        ),
    ];
    for (field, value, kind) in referenced_material {
        if let Some(value) = value
            && let Some(error) = crate::modes::mesh::config::destination_rule_tls_reference_error(
                field,
                value,
                kind,
                &object.metadata.namespace,
                root_namespace,
            )
        {
            return Err(invalid_resource(object, error));
        }
    }

    Ok(MeshTrafficPolicyTls {
        mode,
        sni,
        ca_certificates,
        client_certificate,
        private_key,
        subject_alt_names,
        insecure_skip_verify,
    })
}

fn translate_outlier_detection(
    object: &K8sObject,
    value: &Value,
) -> Result<MeshOutlierDetection, K8sTranslateError> {
    use crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD;

    let parse_consecutive_threshold = |raw: &Value,
                                       field: &str|
     -> Result<u32, K8sTranslateError> {
        raw.as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value <= MAX_CONSECUTIVE_OUTLIER_THRESHOLD)
            .ok_or_else(|| {
                invalid_resource(
                    object,
                    format!(
                        "outlierDetection.{field} must be an integer from 0 through {MAX_CONSECUTIVE_OUTLIER_THRESHOLD}"
                    ),
                )
            })
    };

    let consecutive_errors = match value
        .get("consecutive5xxErrors")
        .or_else(|| value.get("consecutiveErrors"))
    {
        Some(raw) => Some(parse_consecutive_threshold(raw, "consecutive5xxErrors")?),
        None => None,
    };

    let consecutive_gateway_errors = match value.get("consecutiveGatewayErrors") {
        Some(raw) => Some(parse_consecutive_threshold(
            raw,
            "consecutiveGatewayErrors",
        )?),
        None => None,
    };

    let consecutive_local_origin_failures = match value.get("consecutiveLocalOriginFailures") {
        Some(raw) => Some(parse_consecutive_threshold(
            raw,
            "consecutiveLocalOriginFailures",
        )?),
        None => None,
    };

    let split_external_local_origin_errors = match value.get("splitExternalLocalOriginErrors") {
        Some(raw) => Some(raw.as_bool().ok_or_else(|| {
            invalid_resource(
                object,
                "outlierDetection.splitExternalLocalOriginErrors must be a boolean",
            )
        })?),
        None => None,
    };

    let interval_seconds = match value.get("interval") {
        Some(raw) => {
            let raw = raw.as_str().ok_or_else(|| {
                invalid_resource(
                    object,
                    "outlierDetection.interval must be a positive duration string",
                )
            })?;
            let seconds = parse_istio_duration_secs(raw)
                .filter(|seconds| *seconds > 0)
                .ok_or_else(|| {
                    invalid_resource(
                        object,
                        "outlierDetection.interval must be a positive duration string",
                    )
                })?;
            Some(seconds)
        }
        None => None,
    };

    let base_ejection_seconds = match value.get("baseEjectionTime") {
        Some(raw) => {
            let raw = raw.as_str().ok_or_else(|| {
                invalid_resource(
                    object,
                    "outlierDetection.baseEjectionTime must be a duration string",
                )
            })?;
            Some(parse_istio_duration_secs(raw).ok_or_else(|| {
                invalid_resource(
                    object,
                    "outlierDetection.baseEjectionTime must be a duration string",
                )
            })?)
        }
        None => None,
    };

    let max_ejection_percent = match value.get("maxEjectionPercent") {
        Some(raw) => {
            let percent = raw.as_u64().filter(|value| *value <= 100).ok_or_else(|| {
                invalid_resource(
                    object,
                    "outlierDetection.maxEjectionPercent must be an integer from 0 through 100",
                )
            })?;
            Some(percent as u8)
        }
        None => None,
    };

    let min_health_percent = match value.get("minHealthPercent") {
        Some(raw) => {
            let percent = raw.as_u64().filter(|value| *value <= 100).ok_or_else(|| {
                invalid_resource(
                    object,
                    "outlierDetection.minHealthPercent must be an integer from 0 through 100",
                )
            })?;
            Some(percent as u8)
        }
        None => None,
    };

    Ok(MeshOutlierDetection {
        consecutive_errors,
        consecutive_gateway_errors,
        consecutive_local_origin_failures,
        split_external_local_origin_errors,
        interval_seconds,
        base_ejection_seconds,
        max_ejection_percent,
        min_health_percent,
    })
}

fn translate_load_balancer(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    value: &Value,
) -> Result<MeshLoadBalancer, K8sTranslateError> {
    if let Some(simple) = string_field(value, "simple") {
        let algorithm = match simple {
            "ROUND_ROBIN" => MeshSimpleLb::RoundRobin,
            "LEAST_REQUEST" | "LEAST_CONN" => MeshSimpleLb::LeastRequest,
            "RANDOM" => MeshSimpleLb::Random,
            "PASSTHROUGH" => {
                acc.warnings.push(format!(
                    "DestinationRule {:?}/{:?} loadBalancer.simple=PASSTHROUGH dials the \
                     captured original destination when it matches a configured upstream target; \
                     requests with no captured original destination (e.g. non-mesh / \
                     non-captured paths) or one that matches no target fall back to round-robin",
                    object.metadata.namespace, object.metadata.name
                ));
                MeshSimpleLb::Passthrough
            }
            other => {
                return Err(invalid_resource(
                    object,
                    format!("loadBalancer.simple {other:?} is unsupported"),
                ));
            }
        };
        return Ok(MeshLoadBalancer::Simple(algorithm));
    }

    if let Some(ch) = value.get("consistentHash") {
        let http_header_name = string_field(ch, "httpHeaderName").map(ToOwned::to_owned);
        let http_cookie_name = ch
            .get("httpCookie")
            .and_then(|cookie| string_field(cookie, "name"))
            .map(ToOwned::to_owned);
        let use_source_ip = ch
            .get("useSourceIp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let set_count = u8::from(http_header_name.is_some())
            + u8::from(http_cookie_name.is_some())
            + u8::from(use_source_ip);
        if set_count > 1 {
            return Err(invalid_resource(
                object,
                "loadBalancer.consistentHash must set exactly one of httpHeaderName, httpCookie, or useSourceIp",
            ));
        }
        if set_count == 0 {
            return Err(invalid_resource(
                object,
                "loadBalancer.consistentHash requires one of httpHeaderName, httpCookie, or useSourceIp",
            ));
        }
        // Ring/table tuning is accepted but not applied: Ferrum hashes onto its
        // own consistent-hash ring (issue #7815). Keep the key list in sync
        // with `DEFERRED_CONSISTENT_HASH_FIELDS` in `istio_status.rs`, which
        // reports the same gap in `deferred_fields`.
        for key in ["maglev", "ringHash", "minimumRingSize"] {
            if ch.get(key).is_some_and(|v| !v.is_null()) {
                acc.warnings.push(format!(
                    "DestinationRule {:?}/{:?}: loadBalancer.consistentHash.{key} is accepted \
                     but not applied; Ferrum uses its own consistent-hash ring",
                    object.metadata.namespace, object.metadata.name
                ));
            }
        }
        return Ok(MeshLoadBalancer::ConsistentHash(MeshConsistentHash {
            http_header_name,
            http_cookie_name,
            use_source_ip,
        }));
    }

    // Default to RoundRobin when loadBalancer is present but empty
    Ok(MeshLoadBalancer::Simple(MeshSimpleLb::RoundRobin))
}

fn translate_subset(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    value: &Value,
) -> Result<MeshSubset, K8sTranslateError> {
    let name = string_field(value, "name")
        .ok_or_else(|| invalid_resource(object, "DestinationRule subset requires a name"))?
        .to_string();
    let labels = string_map(value.get("labels").unwrap_or(&Value::Null));

    // Subset-scoped `portLevelSettings` are not parsed or applied. Istio treats
    // them as the highest precedence tier; Ferrum only honors top-level
    // `trafficPolicy.portLevelSettings`. Surface a bounded, value-redacted
    // warning and keep the gap in `deferred_fields` (see `istio_status.rs`) so
    // operators are not told the DestinationRule applied in full.
    if value
        .get("trafficPolicy")
        .and_then(|tp| tp.get("portLevelSettings"))
        .and_then(Value::as_array)
        .is_some_and(|entries| !entries.is_empty())
    {
        acc.warnings.push(format!(
            "DestinationRule {:?}/{:?}: subsets[].trafficPolicy.portLevelSettings is not applied \
             (subset-scoped port-level settings are unsupported); express per-port policy at \
             top-level trafficPolicy.portLevelSettings or use subset connectionPool fields",
            object.metadata.namespace, object.metadata.name
        ));
    }

    let traffic_policy = value
        .get("trafficPolicy")
        .map(|tp| translate_traffic_policy(acc, object, tp, TrafficPolicyScope::Subset))
        .transpose()?
        .filter(traffic_policy_has_applied_fields);

    // A subset's `connectionPool.tcp.connectTimeout`, `tls`, and the full
    // `outlierDetection` (both the *thresholds* and the `maxEjectionPercent`
    // *cap*) are now applied per-subset by the cold-path apply in
    // `src/modes/mesh/mod.rs`: the thresholds via the subset passive-health
    // overlay consulted by `passive_health_for_target`, and the cap via
    // `LoadBalancerCache::max_ejection_percent_resolved_from` with the SAME
    // per-port > per-subset > upstream precedence. So no per-subset
    // outlier-detection field is deferred here anymore.

    Ok(MeshSubset {
        name,
        labels,
        traffic_policy,
    })
}

/// Translate an Istio PeerAuthentication `mtls.mode` string into [`MtlsMode`].
///
/// Istio defines exactly four values: `UNSET`, `DISABLE`, `PERMISSIVE`, and
/// `STRICT`. `UNSET` (also what an omitted mode decodes to) means "inherit from
/// the next-higher tier", so it maps to [`MtlsMode::Unset`] rather than a
/// concrete mode: `resolve_effective_mtls_mode` walks workload port override ->
/// workload mode -> namespace -> mesh-wide -> the `PERMISSIVE` default. Mapping
/// it to `PERMISSIVE` here would let a lower-tier policy that only sets
/// `portLevelMtls` (or an empty `mtls` block) override an inherited `STRICT`.
///
/// A genuinely unknown value (e.g. a typo like `STICT`) is **rejected** rather
/// than silently treated as `PERMISSIVE`. Otherwise a malformed
/// PeerAuthentication would quietly downgrade a workload's inbound mTLS from the
/// intended `STRICT` to `PERMISSIVE`; the error instead surfaces to the operator
/// as `FerrumAccepted=False`.
fn mtls_mode(value: &str) -> Result<MtlsMode, String> {
    match value {
        "STRICT" => Ok(MtlsMode::Strict),
        "PERMISSIVE" => Ok(MtlsMode::Permissive),
        "UNSET" => Ok(MtlsMode::Unset),
        "DISABLE" => Ok(MtlsMode::Disable),
        other => Err(format!(
            "unsupported value {other:?} (expected one of UNSET, DISABLE, PERMISSIVE, STRICT)"
        )),
    }
}

/// List the translated ServiceEntries oldest `creationTimestamp` first, then by
/// `namespace/name`: the order every Gateway API conflict uses.
///
/// `MeshConfig.service_entries` is a precedence list
/// (`service_entries_by_precedence`): when two entries need the same external
/// host, TCP port or UDP destination, the earlier one supplies it. Objects
/// arrive sorted by namespace, so without this step the namespace's name would
/// decide, and a new entry could displace one that is already in use. Slices
/// and carriers keep the order, so data planes reach the same answer.
pub(super) fn order_service_entries_by_age(acc: &mut K8sAccumulator, objects: &[&K8sObject]) {
    if acc.mesh.service_entries.len() < 2 {
        return;
    }
    let created_at: HashMap<(&str, &str), Option<UtcTimestamp>> = objects
        .iter()
        .filter(|object| object.kind == "ServiceEntry")
        .map(|object| {
            let created = object
                .metadata
                .creation_timestamp
                .as_deref()
                .and_then(parse_k8s_timestamp);
            (
                (
                    object.metadata.namespace.as_str(),
                    object.metadata.name.as_str(),
                ),
                created,
            )
        })
        .collect();
    let created = |entry: &ServiceEntry| {
        created_at
            .get(&(entry.namespace.as_str(), entry.name.as_str()))
            .copied()
            .flatten()
    };
    acc.mesh.service_entries.sort_by(|left, right| {
        compare_creation_timestamps(&created(left), &created(right))
            .then_with(|| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)))
    });
}

fn service_entry(object: &K8sObject) -> Result<ServiceEntry, K8sTranslateError> {
    let hosts = string_array(&object.spec, "hosts");
    if hosts.is_empty() {
        return Err(invalid_resource(object, "ServiceEntry requires spec.hosts"));
    }
    // Ferrum does not check server certificates against this list, so only an
    // absent or empty one is accepted.
    if !optional_string_array(
        object,
        &object.spec,
        "subjectAltNames",
        "ServiceEntry spec.subjectAltNames",
    )?
    .is_empty()
    {
        return Err(invalid_resource(
            object,
            "ServiceEntry spec.subjectAltNames is not supported: Ferrum does not check the \
             server certificate against it. Set trafficPolicy.tls.subjectAltNames in a \
             DestinationRule for the host instead",
        ));
    }

    // Istio's omitted or explicitly empty `spec.exportTo` is public. Preserve
    // that at the Kubernetes boundary as an explicit `["*"]`, because the native
    // mesh model intentionally interprets an empty list as namespace-local.
    // Parse strictly: silently dropping a malformed visibility constraint and
    // then substituting a default would either hide or expose the resource for
    // the wrong tenants.
    let export_to = {
        let declared = optional_string_array(
            object,
            &object.spec,
            "exportTo",
            "ServiceEntry spec.exportTo",
        )?;
        let mut errors = Vec::new();
        validate_mesh_export_to("ServiceEntry spec", &declared, &mut errors);
        if let Some(first) = errors.first() {
            return Err(invalid_resource(object, first.clone()));
        }
        if declared.is_empty() {
            vec!["*".to_string()]
        } else {
            let mut entries = declared;
            crate::modes::mesh::config::normalize_mesh_export_to(&mut entries);
            entries
        }
    };

    let mut endpoints = Vec::new();
    for endpoint in object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(address) = string_field(endpoint, "address") else {
            // Istio allows an address-less endpoint only when `network` names
            // the network whose gateway reaches it. Ferrum does not
            // materialize those (reported in `deferred_fields` through
            // `service_entry_endpoint_is_network_gateway_only`); without a
            // `network` the endpoint is malformed.
            if service_entry_endpoint_is_network_gateway_only(endpoint) {
                continue;
            }
            return Err(invalid_resource(
                object,
                "ServiceEntry endpoints[].address is required unless endpoints[].network is set",
            ));
        };
        let mut ports = HashMap::new();
        for (name, port) in endpoint
            .get("ports")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|ports| ports.iter())
        {
            let Some(raw_port) = port.as_u64() else {
                return Err(invalid_resource(
                    object,
                    "ServiceEntry endpoints[].ports values must be integer port numbers",
                ));
            };
            ports.insert(
                name.clone(),
                port_from_u64(object, raw_port, "endpoints[].ports")?,
            );
        }
        let weight = endpoint
            .get("weight")
            .map(|w| {
                let raw = w.as_u64().ok_or_else(|| {
                    invalid_resource(
                        object,
                        "ServiceEntry endpoints[].weight must be a non-negative integer",
                    )
                })?;
                if raw > u64::from(MAX_TARGET_WEIGHT) {
                    return Err(invalid_resource(
                        object,
                        format!("ServiceEntry endpoints[].weight must be 0..={MAX_TARGET_WEIGHT}"),
                    ));
                }
                Ok(raw as u32)
            })
            .transpose()?;
        let locality = string_field(endpoint, "locality")
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        endpoints.push(MeshEndpoint {
            address: address.to_string(),
            ports,
            labels: endpoint.get("labels").map(string_map).unwrap_or_default(),
            network: string_field(endpoint, "network").map(ToOwned::to_owned),
            weight,
            locality,
        });
    }

    let resolution = service_entry_resolution(&object.spec).ok_or_else(|| {
        invalid_resource(
            object,
            "ServiceEntry spec.resolution must be NONE, STATIC, DNS, or DNS_ROUND_ROBIN",
        )
    })?;

    let raw_endpoints_non_empty = object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    let workload_selector = match object.spec.get("workloadSelector") {
        None | Some(Value::Null) => None,
        Some(selector) => {
            let Some(selector_obj) = selector.as_object() else {
                return Err(invalid_resource(
                    object,
                    "ServiceEntry spec.workloadSelector must be an object",
                ));
            };
            for key in selector_obj.keys() {
                if key != "labels" {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "ServiceEntry spec.workloadSelector: unsupported field {key:?} (only `labels` is supported)"
                        ),
                    ));
                }
            }
            let labels = match selector_obj.get("labels") {
                None | Some(Value::Null) => HashMap::new(),
                Some(labels_val) => {
                    let Some(labels_obj) = labels_val.as_object() else {
                        return Err(invalid_resource(
                            object,
                            "ServiceEntry spec.workloadSelector.labels must be an object",
                        ));
                    };
                    let mut parsed = HashMap::with_capacity(labels_obj.len());
                    for (k, v) in labels_obj {
                        let Some(val) = v.as_str() else {
                            return Err(invalid_resource(
                                object,
                                format!(
                                    "ServiceEntry spec.workloadSelector.labels[{k:?}] must be a string"
                                ),
                            ));
                        };
                        parsed.insert(k.clone(), val.to_string());
                    }
                    parsed
                }
            };
            // Legacy compatibility: 1.1.1 accepted a `ServiceEntry` declaring
            // both `spec.workloadSelector` and `spec.endpoints[]`, keeping
            // explicit `endpoints[]` authoritative. When all declared endpoints
            // were skipped (e.g. network-gateway-only entries without
            // addresses), drop `workload_selector` here so the entry does not
            // unexpectedly switch to workload selection; when materialized
            // `endpoints` is non-empty, `core::resolve_service_entry_workload_selectors`
            // keeps them authoritative and emits the deprecation warning.
            if raw_endpoints_non_empty && endpoints.is_empty() {
                None
            } else {
                Some(WorkloadSelector {
                    namespace: Some(object.metadata.namespace.clone()),
                    labels,
                })
            }
        }
    };

    Ok(ServiceEntry {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        hosts,
        endpoints,
        resolution,
        location: match string_field(&object.spec, "location").unwrap_or("MESH_EXTERNAL") {
            "MESH_EXTERNAL" => ServiceEntryLocation::MeshExternal,
            "MESH_INTERNAL" => ServiceEntryLocation::MeshInternal,
            _ => {
                return Err(invalid_resource(
                    object,
                    "ServiceEntry spec.location must be MESH_EXTERNAL or MESH_INTERNAL",
                ));
            }
        },
        ports: service_ports(object)?,
        export_to,
        workload_selector,
    })
}

fn workload_entry(acc: &K8sAccumulator, object: &K8sObject) -> Result<Workload, K8sTranslateError> {
    // Treat empty-string `serviceAccount` as missing (Istio semantics: missing
    // or empty → fall back to `"default"` for SVID issuance). Without this
    // collapse, an empty string would propagate into the SPIFFE path
    // `ns/{ns}/sa/`, which the SPIFFE parser rejects as a trailing-slash error
    // and surfaces a confusing translation failure to operators.
    let service_account_raw =
        string_field(&object.spec, "serviceAccount").filter(|s| !s.is_empty());
    let path = format!(
        "ns/{}/sa/{}",
        object.metadata.namespace,
        service_account_raw.unwrap_or("default")
    );
    let spiffe_id = SpiffeId::from_parts(&acc.options.trust_domain, &path)
        .map_err(|_| invalid_resource(object, "invalid workload SPIFFE ID"))?;

    let weight = object
        .spec
        .get("weight")
        .map(|w| {
            let raw = w.as_u64().ok_or_else(|| {
                invalid_resource(
                    object,
                    "WorkloadEntry.weight must be a non-negative integer",
                )
            })?;
            if raw > u64::from(MAX_TARGET_WEIGHT) {
                return Err(invalid_resource(
                    object,
                    format!("WorkloadEntry.weight must be 0..={MAX_TARGET_WEIGHT}"),
                ));
            }
            Ok(raw as u32)
        })
        .transpose()?;

    // Empty-string `locality` is operator intent for "unset"; collapse to
    // None so downstream consumers don't need to special-case empty strings.
    let locality = string_field(&object.spec, "locality")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let service_raw = object
        .spec
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or(&object.metadata.name);
    let service_key = resolve_workload_entry_service_attachment(acc, object, service_raw)?;
    let service_namespace = service_key.as_ref().and_then(|key| {
        (key.namespace != object.metadata.namespace).then(|| key.namespace.clone())
    });
    let service_name = service_key
        .map(|key| key.name)
        .unwrap_or_else(|| service_raw.to_string());

    Ok(Workload {
        spiffe_id: spiffe_id.clone(),
        selector: WorkloadSelector {
            labels: object
                .spec
                .get("labels")
                .map(string_map)
                .unwrap_or_default(),
            namespace: Some(object.metadata.namespace.clone()),
        },
        service_name,
        service_namespace,
        addresses: string_field(&object.spec, "address")
            .map(|address| vec![address.to_string()])
            .unwrap_or_default(),
        ports: workload_ports(object)?,
        trust_domain: acc.options.trust_domain.clone(),
        namespace: object.metadata.namespace.clone(),
        // An empty string is "unset", as for `locality` above.
        network: string_field(&object.spec, "network")
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned),
        cluster: string_field(&object.spec, "cluster")
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned),
        weight,
        locality,
        service_account: service_account_raw.map(ToOwned::to_owned),
        // WorkloadEntry is a VM/static workload with no Kubernetes pod UID;
        // node-waypoint scope falls back to SPIFFE keying for these.
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    })
}

type VsRouteResult = (
    Vec<crate::config::types::Proxy>,
    Vec<crate::config::types::Upstream>,
    Vec<PluginConfig>,
);

struct PendingRouteDispatch {
    proxy: Proxy,
    route_plugins: Vec<PluginConfig>,
    rules: Vec<Value>,
    is_uri_less_catch_all: bool,
    force_terminate: bool,
}

fn stash_pending_route_dispatch(
    pending: &mut Vec<(Option<String>, PendingRouteDispatch)>,
    listen_path: Option<String>,
    proxy: Proxy,
    route_plugins: Vec<PluginConfig>,
    rules: Vec<Value>,
    is_uri_less_catch_all: bool,
    force_terminate: bool,
) {
    if let Some((_, bucket)) = pending.iter_mut().find(|(key, _)| *key == listen_path) {
        bucket.proxy = proxy;
        bucket.route_plugins = route_plugins;
        bucket.rules.extend(rules);
        bucket.is_uri_less_catch_all = is_uri_less_catch_all;
        bucket.force_terminate |= force_terminate;
    } else {
        pending.push((
            listen_path,
            PendingRouteDispatch {
                proxy,
                route_plugins,
                rules,
                is_uri_less_catch_all,
                force_terminate,
            },
        ));
    }
}

fn take_collapsible_pending_route_dispatches(
    pending: &mut Vec<(Option<String>, PendingRouteDispatch)>,
    target_listen_path: &Option<String>,
) -> Vec<(Option<String>, PendingRouteDispatch)> {
    let mut matches = Vec::new();
    let mut index = 0;
    while index < pending.len() {
        if can_collapse_listen_path_into(&pending[index].0, target_listen_path) {
            matches.push(pending.remove(index));
        } else {
            index += 1;
        }
    }
    matches
}

fn add_uri_guard_to_collapsed_rules(
    rules: &mut [Value],
    source_listen_path: &Option<String>,
    target_listen_path: &Option<String>,
) {
    if source_listen_path == target_listen_path {
        return;
    }
    let Some(uri_match) = uri_match_for_literal_listen_path(source_listen_path) else {
        return;
    };
    for rule in rules {
        let Some(match_obj) = rule.get_mut("match").and_then(Value::as_object_mut) else {
            continue;
        };
        match_obj.entry("uri").or_insert_with(|| uri_match.clone());
    }
}

fn uri_match_for_literal_listen_path(listen_path: &Option<String>) -> Option<Value> {
    let listen_path = listen_path.as_deref()?;
    if let Some(path) = listen_path.strip_prefix('=') {
        return Some(serde_json::json!({ "exact": path }));
    }
    if listen_path.starts_with('~') {
        return None;
    }
    Some(serde_json::json!({ "prefix": listen_path }))
}

/// Header names Ferrum refuses as a VirtualService `headers.*.set` / `.add`
/// target: framing and hop-by-hop fields are owned by the transports, and a
/// route transform that rewrote one would corrupt message framing rather than
/// carry operator intent. `remove` is unrestricted by this list — stripping a
/// header is exactly the operation this issue exists to make reliable
/// (`headers.request.remove: [x-internal-auth]`). The gateway-owned request
/// headers are refused separately, by the generated plugin's own rule
/// ([`ensure_vs_request_header_not_gateway_owned`]).
const VS_UNWRITABLE_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Fail closed on a VirtualService header transform Ferrum cannot represent
/// (issue #4304).
///
/// The transforms are carried on the emitted `mesh_route_dispatch` rules and
/// parsed by `parse_route_header_transforms` when the plugin is constructed. A
/// malformed name or value would fail THERE, at plugin construction, after the
/// resource already reported `FerrumAccepted=True` — and a failed dispatch
/// plugin takes the whole route's transform set down with it, including a
/// security-relevant `remove`. Rejecting at translation makes the loss visible
/// on the resource instead.
///
/// Diagnostics name the header and the field, never the operator-supplied
/// VALUE: a `headers.request.set` value can carry a credential.
fn validate_vs_header_transforms(
    object: &K8sObject,
    http: &Value,
    index: usize,
) -> Result<(), K8sTranslateError> {
    validate_vs_header_block(
        object,
        http.get("headers"),
        &format!("http[{index}].headers"),
    )?;
    for (destination_index, destination) in http
        .get("route")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        validate_vs_header_block(
            object,
            destination.get("headers"),
            &format!("http[{index}].route[{destination_index}].headers"),
        )?;
    }
    Ok(())
}

fn validate_vs_header_block(
    object: &K8sObject,
    headers: Option<&Value>,
    path: &str,
) -> Result<(), K8sTranslateError> {
    let Some(headers) = headers else {
        return Ok(());
    };
    let headers = headers.as_object().ok_or_else(|| {
        invalid_resource(object, format!("VirtualService {path} must be an object"))
    })?;
    for key in headers.keys() {
        if key != "request" && key != "response" {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {path} does not support field {:?}",
                    crate::modes::mesh::config::sanitize_mesh_ext_authz_diagnostic(key)
                ),
            ));
        }
    }
    for direction in ["request", "response"] {
        let Some(block) = headers.get(direction) else {
            continue;
        };
        let block = block.as_object().ok_or_else(|| {
            invalid_resource(
                object,
                format!("VirtualService {path}.{direction} must be an object"),
            )
        })?;
        for key in block.keys() {
            if key != "set" && key != "add" && key != "remove" {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService {path}.{direction} does not support field {:?}",
                        crate::modes::mesh::config::sanitize_mesh_ext_authz_diagnostic(key)
                    ),
                ));
            }
        }
        let mut has_request_authority_set = false;
        for operation in ["set", "add"] {
            let Some(entries) = block.get(operation) else {
                continue;
            };
            let entries = entries.as_object().ok_or_else(|| {
                invalid_resource(
                    object,
                    format!("VirtualService {path}.{direction}.{operation} must be an object"),
                )
            })?;
            for (name, value) in entries {
                let field = format!("{path}.{direction}.{operation}");
                let authority_header = is_vs_authority_header(name);
                let normalized = if authority_header {
                    "host".to_string()
                } else {
                    validate_vs_header_name(object, &field, name)?
                };
                if authority_header && (direction != "request" || operation != "set") {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "VirtualService {field} cannot write framing or hop-by-hop header \
                             {normalized:?}"
                        ),
                    ));
                }
                if authority_header && has_request_authority_set {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "VirtualService {field} must declare at most one Host/:authority set"
                        ),
                    ));
                }
                has_request_authority_set |= authority_header;
                if VS_UNWRITABLE_HEADERS.contains(&normalized.as_str())
                    || (direction == "response"
                        && crate::proxy::headers::is_protocol_managed_plugin_response_destination(
                            &normalized,
                        ))
                {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "VirtualService {field} cannot write framing or hop-by-hop header \
                             {normalized:?}"
                        ),
                    ));
                }
                if direction == "request" {
                    ensure_vs_request_header_not_gateway_owned(object, &field, &normalized, false)?;
                }
                let value = value.as_str().ok_or_else(|| {
                    invalid_resource(
                        object,
                        format!("VirtualService {field}[{normalized:?}] must be a string"),
                    )
                })?;
                if crate::util::http_headers::header_value_from_text(value).is_err() {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "VirtualService {field}[{normalized:?}] is not a valid HTTP header \
                             value"
                        ),
                    ));
                }
                if authority_header && (value.is_empty() || value.chars().any(char::is_whitespace))
                {
                    return Err(invalid_resource(
                        object,
                        format!(
                            "VirtualService {field}[{normalized:?}] must be a non-empty authority \
                             without whitespace"
                        ),
                    ));
                }
            }
        }
        let Some(remove) = block.get("remove") else {
            continue;
        };
        let remove = remove.as_array().ok_or_else(|| {
            invalid_resource(
                object,
                format!("VirtualService {path}.{direction}.remove must be an array of strings"),
            )
        })?;
        for entry in remove {
            let field = format!("{path}.{direction}.remove");
            let name = entry.as_str().ok_or_else(|| {
                invalid_resource(
                    object,
                    format!("VirtualService {field}[] entries must be strings"),
                )
            })?;
            let normalized = validate_vs_header_name(object, &field, name)?;
            if direction == "request" {
                ensure_vs_request_header_not_gateway_owned(object, &field, &normalized, true)?;
            }
        }
    }
    Ok(())
}

/// Refuse a VirtualService request-header transform that names a header the
/// gateway owns. `mesh_route_dispatch` refuses these `request_transform`
/// targets at construction, so the VirtualService is refused here by the same
/// classification instead of emitting a plugin config that fails later.
fn ensure_vs_request_header_not_gateway_owned(
    object: &K8sObject,
    field: &str,
    name: &str,
    removes: bool,
) -> Result<(), K8sTranslateError> {
    use crate::plugins::mesh_route_dispatch::{
        GatewayOwnedRequestHeader, gateway_owned_request_transform_header,
    };

    let Some(owned) = gateway_owned_request_transform_header(name, removes) else {
        return Ok(());
    };
    let (verb, reason) = match owned {
        GatewayOwnedRequestHeader::ProxyHops => (
            "set, add or remove",
            "`x-ferrum-hops` is the gateway-owned proxy hop count",
        ),
        GatewayOwnedRequestHeader::ConsumerAssertion | GatewayOwnedRequestHeader::PathParameter => {
            (
                "write",
                "the `x-path-param-*` route-capture and `x-consumer-*` consumer assertion namespaces \
             are gateway-owned",
            )
        }
    };
    Err(invalid_resource(
        object,
        format!(
            "VirtualService {field} cannot {verb} gateway-owned request header {name:?}: {reason}"
        ),
    ))
}

fn validate_vs_header_name(
    object: &K8sObject,
    field: &str,
    name: &str,
) -> Result<String, K8sTranslateError> {
    http::header::HeaderName::from_bytes(name.as_bytes())
        .map(|header| header.as_str().to_string())
        .map_err(|_| {
            invalid_resource(
                object,
                format!(
                    "VirtualService {field} header name {:?} is not a valid HTTP header name",
                    crate::modes::mesh::config::sanitize_mesh_ext_authz_diagnostic(name)
                ),
            )
        })
}

fn ensure_virtual_service_listen_path_admissible(
    object: &K8sObject,
    route_index: usize,
    match_index: usize,
    listen_path: &str,
) -> Result<(), K8sTranslateError> {
    let reasons = route_listen_path_admission_errors(listen_path);
    if reasons.is_empty() {
        return Ok(());
    }
    Err(invalid_resource(
        object,
        format!(
            "VirtualService http[{route_index}].match[{match_index}] URI yields a listen_path \
             the data plane would refuse ({})",
            reasons.join("; ")
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
fn materialize_route_candidate(
    object: &K8sObject,
    proxies: &mut Vec<Proxy>,
    plugins: &mut Vec<PluginConfig>,
    deferred_uri_less_proxies: &mut Vec<Proxy>,
    deferred_uri_less_plugins: &mut Vec<PluginConfig>,
    mut proxy: Proxy,
    mut route_plugins: Vec<PluginConfig>,
    dispatch_rules: Vec<Value>,
    reject_unmatched: bool,
    is_uri_less_catch_all: bool,
    force_terminate: bool,
) -> Result<(), K8sTranslateError> {
    let namespace = object.metadata.namespace.as_str();
    let terminate_unconditionally = force_terminate && dispatch_rules.is_empty();
    if terminate_unconditionally {
        route_plugins.push(request_termination_plugin_for_proxy(
            &proxy.id,
            namespace,
            404,
            super::VIRTUAL_SERVICE_UNSUPPORTED_MATCH_TERMINATION_MESSAGE,
        ));
    }

    // Auto-emit request_/response_transformer instances when any dispatch
    // rule carries route-level header transforms and this route does not
    // already carry an operator-configured request_transformer /
    // response_transformer. The mesh_route_dispatch plugin publishes the
    // per-rule transforms onto `RequestContext` at match time; without a
    // consumer plugin on the proxy, those overrides would never apply.
    //
    // Operator-configured proxy-scoped plugins win because we only emit when
    // none exists in `route_plugins`. The exact translator-owned empty
    // consumer is additive to any same-name global transformer: global static
    // rules remain active and the selected VirtualService route transform is
    // applied once in the authoritative route-header final phase.
    let dispatch_rules_have_request_transform =
        dispatch_rules_carry_transform(&dispatch_rules, "request_transform");
    let dispatch_rules_have_response_transform =
        dispatch_rules_carry_transform(&dispatch_rules, "response_transform");
    if dispatch_rules_have_request_transform
        && !route_plugins
            .iter()
            .any(|p| p.plugin_name == "request_transformer")
    {
        route_plugins.push(route_request_transformer_plugin_for_proxy(
            &proxy.id, namespace,
        ));
    }
    if dispatch_rules_have_response_transform
        && !route_plugins
            .iter()
            .any(|p| p.plugin_name == "response_transformer")
    {
        route_plugins.push(route_response_transformer_plugin_for_proxy(
            &proxy.id, namespace,
        ));
    }

    let reject_unmatched = reject_unmatched || force_terminate;
    if !dispatch_rules.is_empty() {
        let config_bytes =
            mesh_route_dispatch_published_config_bytes(&dispatch_rules, reject_unmatched);
        if config_bytes > MAX_PLUGIN_CONFIG_SIZE {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService HTTP route mesh_route_dispatch configuration is {config_bytes} \
                     bytes, exceeding the {MAX_PLUGIN_CONFIG_SIZE}-byte plugin config size limit"
                ),
            ));
        }
    }
    if let Some(plugin) = mesh_route_dispatch_plugin_from_rules(
        &proxy.id,
        namespace,
        dispatch_rules,
        reject_unmatched,
    ) {
        route_plugins.push(plugin);
    }

    attach_route_plugins_to_proxy(&mut proxy, &route_plugins);
    if is_uri_less_catch_all {
        deferred_uri_less_plugins.extend(route_plugins);
        deferred_uri_less_proxies.push(proxy);
    } else {
        plugins.extend(route_plugins);
        proxies.push(proxy);
    }
    Ok(())
}

/// Returns `true` if any rule in `dispatch_rules` carries a non-empty array
/// under `field` (`"request_transform"` or `"response_transform"`). Used to
/// decide whether the translator must auto-emit a transformer plugin
/// instance on the proxy.
fn dispatch_rules_carry_transform(dispatch_rules: &[Value], field: &str) -> bool {
    dispatch_rules.iter().any(|rule| {
        rule.get(field)
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    })
}

/// Parse one VirtualService L4 (`tcp[]`/`tls[]`) match object's optional
/// identity / CIDR / gateway predicates into a single [`StreamMatchArm`].
/// Invalid shapes fail closed with field-specific diagnostics — never silently
/// drop or broaden a route. `sniHosts` / `port` are consumed by the caller.
fn parse_l4_match_arm(
    object: &K8sObject,
    m: &Value,
    kind: &str,
    vs_gateways: &[String],
) -> Result<crate::proxy::stream_match::StreamMatchArm, K8sTranslateError> {
    use crate::proxy::stream_match::{
        MAX_STREAM_MATCH_GATEWAY_LENGTH, MAX_STREAM_MATCH_GATEWAYS, MAX_STREAM_MATCH_LABELS,
        StreamMatchArm, canonicalize_gateway_name, valid_kubernetes_label_key,
        valid_kubernetes_label_value,
    };

    let mut arm = StreamMatchArm::default();

    if let Some(labels_val) = m.get("sourceLabels") {
        let Some(labels) = labels_val.as_object() else {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[] match.sourceLabels must be an object of string label keys to string values"
                ),
            ));
        };
        if labels.is_empty() {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.sourceLabels must not be empty when set"),
            ));
        }
        if labels.len() > MAX_STREAM_MATCH_LABELS {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[] match.sourceLabels must contain at most {MAX_STREAM_MATCH_LABELS} entries"
                ),
            ));
        }
        for (index, (key, value)) in labels.iter().enumerate() {
            if !valid_kubernetes_label_key(key) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService {kind}[] match.sourceLabels entry {index} has an invalid Kubernetes label key"
                    ),
                ));
            }
            let Some(value) = value.as_str() else {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService {kind}[] match.sourceLabels entry {index} must have a string value"
                    ),
                ));
            };
            if !valid_kubernetes_label_value(value) {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService {kind}[] match.sourceLabels entry {index} has an invalid Kubernetes label value"
                    ),
                ));
            }
            arm.source_labels.insert(key.clone(), value.to_string());
        }
    }

    if let Some(ns_val) = m.get("sourceNamespace") {
        let Some(ns) = ns_val.as_str() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.sourceNamespace must be a string"),
            ));
        };
        if ns.is_empty() || ns.chars().all(char::is_whitespace) {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.sourceNamespace must not be empty"),
            ));
        }
        crate::proxy::stream_match::validate_kubernetes_namespace(ns).map_err(|e| {
            invalid_resource(
                object,
                format!("VirtualService {kind}[] match.sourceNamespace: {e}"),
            )
        })?;
        arm.source_namespace = Some(ns.to_string());
    }

    if let Some(subnets_val) = m.get("sourceSubnets") {
        arm.source_subnets = parse_l4_cidr_list(object, kind, "sourceSubnets", subnets_val)?;
    }

    if let Some(subnets_val) = m.get("destinationSubnets") {
        arm.destination_subnets =
            parse_l4_cidr_list(object, kind, "destinationSubnets", subnets_val)?;
    }

    // Effective gateways: match-level overrides VS-level; omitted match-level
    // inherits VS-level; omitted VS-level defaults to mesh (Istio).
    let match_gateways = m.get("gateways");
    arm.gateways = if let Some(g) = match_gateways {
        let Some(arr) = g.as_array() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.gateways must be an array of strings"),
            ));
        };
        if arr.is_empty() {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.gateways must not be empty when set"),
            ));
        }
        if arr.len() > MAX_STREAM_MATCH_GATEWAYS {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[] match.gateways must contain at most {MAX_STREAM_MATCH_GATEWAYS} entries"
                ),
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        for (i, entry) in arr.iter().enumerate() {
            let Some(raw) = entry.as_str() else {
                return Err(invalid_resource(
                    object,
                    format!("VirtualService {kind}[] match.gateways[{i}] must be a string"),
                ));
            };
            if raw.len() > MAX_STREAM_MATCH_GATEWAY_LENGTH {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService {kind}[] match.gateways[{i}] must be at most {MAX_STREAM_MATCH_GATEWAY_LENGTH} characters"
                    ),
                ));
            }
            let canonical =
                canonicalize_gateway_name(raw, &object.metadata.namespace).map_err(|e| {
                    invalid_resource(
                        object,
                        format!("VirtualService {kind}[] match.gateways[{i}]: {e}"),
                    )
                })?;
            out.push(canonical);
        }
        out
    } else {
        // The top-level field was strictly parsed and canonicalized once by
        // `parse_l4_virtual_service_gateways`; omission alone produced mesh.
        vs_gateways.to_vec()
    };

    Ok(arm)
}

fn parse_l4_cidr_list(
    object: &K8sObject,
    kind: &str,
    field: &str,
    value: &Value,
) -> Result<Vec<String>, K8sTranslateError> {
    let Some(arr) = value.as_array() else {
        return Err(invalid_resource(
            object,
            format!("VirtualService {kind}[] match.{field} must be an array of CIDR strings"),
        ));
    };
    if arr.is_empty() {
        return Err(invalid_resource(
            object,
            format!("VirtualService {kind}[] match.{field} must not be empty when set"),
        ));
    }
    if arr.len() > crate::proxy::stream_match::MAX_STREAM_MATCH_SUBNETS {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService {kind}[] match.{field} must contain at most {} entries",
                crate::proxy::stream_match::MAX_STREAM_MATCH_SUBNETS
            ),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, entry) in arr.iter().enumerate() {
        let Some(raw) = entry.as_str() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.{field}[{i}] must be a string CIDR or IP"),
            ));
        };
        if raw.trim().is_empty() {
            return Err(invalid_resource(
                object,
                format!("VirtualService {kind}[] match.{field}[{i}] must not be empty"),
            ));
        }
        if raw.len() > crate::proxy::stream_match::MAX_STREAM_MATCH_CIDR_LENGTH {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[] match.{field}[{i}] must be at most {} characters",
                    crate::proxy::stream_match::MAX_STREAM_MATCH_CIDR_LENGTH
                ),
            ));
        }
        crate::util::cidr::CidrSet::parse_strict(raw).map_err(|_| {
            invalid_resource(
                object,
                format!("VirtualService {kind}[] match.{field}[{i}] is not a valid CIDR or IP"),
            )
        })?;
        out.push(raw.to_string());
    }
    Ok(out)
}

/// Resolve L4 (`tcp[]`/`tls[]`) route destinations into Ferrum backends.
///
/// Single-destination routes keep a direct `backend_host`/`backend_port` on the
/// stream proxy. Multi-destination weighted splits materialize an upstream-backed
/// stream proxy (same WRR/health/locality selection path HTTP uses). Zero-weight
/// legs in a multi-destination split are skipped with a translator warning; an
/// all-zero multi-destination split materializes a fail-closed blackhole backend
/// so the L4 match remains traffic-capturing (a disappeared block would let a
/// later broader rule/proxy capture the same traffic). Invalid weights, missing
/// ports, and `destination.subset` (unrepresentable on L4 weighted upstreams)
/// fail closed with field-specific diagnostics.
fn l4_route_backends(
    object: &K8sObject,
    block: &Value,
    kind: &str,
    block_index: usize,
    acc: &mut K8sAccumulator,
) -> Result<Vec<RouteBackend>, K8sTranslateError> {
    let routes = block
        .get("route")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid_resource(
                object,
                format!("VirtualService {kind}[] block requires a route destination"),
            )
        })?;
    if routes.is_empty() {
        return Err(invalid_resource(
            object,
            format!("VirtualService {kind}[] block requires a route destination"),
        ));
    }
    // Bound the CRD-controlled route array before capacity allocation / iteration.
    // Weighted L4 materializes one upstream target per active destination, so the
    // shared upstream target ceiling is the authoritative limit.
    if routes.len() > MAX_TARGETS_PER_UPSTREAM {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService {kind}[].route has {} destinations; at most {} are allowed",
                routes.len(),
                MAX_TARGETS_PER_UPSTREAM
            ),
        ));
    }
    let preserve_single_destination = routes.len() == 1;
    let mut backends = Vec::with_capacity(routes.len());
    let mut skipped_zero = 0usize;
    for (route_index, route) in routes.iter().enumerate() {
        let weight = optional_target_weight_field(
            object,
            route,
            &format!("VirtualService {kind}[].route[{route_index}].weight"),
            0,
        )?;
        let dest = route.get("destination").ok_or_else(|| {
            invalid_resource(
                object,
                format!("VirtualService {kind}[] route[{route_index}] requires a destination"),
            )
        })?;
        if dest.get("subset").is_some() {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.subset is not supported for L4 routing; \
                     model subset selection with DestinationRule subsets on a single destination host"
                ),
            ));
        }
        let host = string_field(dest, "host").ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.host is required"
                ),
            )
        })?;
        let port = resolve_destination_port(object, dest, host, acc)?.ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.port is required for stream routing"
                ),
            )
        })?;
        // Zero weight disables selection, not admission. Validate the complete
        // destination first so an ignored leg cannot hide an unsupported
        // subset, a missing port, or another malformed destination in an
        // otherwise-active split.
        if weight == 0 && !preserve_single_destination {
            skipped_zero += 1;
            continue;
        }
        // A short Istio destination is resolved relative to the VirtualService's
        // namespace, not the namespace of a sidecar/gateway that consumes an
        // exported route. Qualify recognized Kubernetes service forms before L4
        // visibility projection changes `Proxy.namespace`; external hosts remain
        // byte-for-byte unchanged.
        let service_identity = service_host_components(
            host,
            &object.metadata.namespace,
            &acc.options.cluster_domain,
        )
        .and_then(|(svc, ns)| {
            acc.service_port_exists(ns, svc, port)
                .then(|| (ns.to_string(), svc.to_string(), port))
        });
        let backend_host = service_host_components(
            host,
            &object.metadata.namespace,
            &acc.options.cluster_domain,
        )
        .map(|(service, namespace)| {
            format!(
                "{service}.{namespace}.svc.{}",
                acc.options.cluster_domain.trim_end_matches('.')
            )
        })
        .unwrap_or_else(|| host.to_string());
        backends.push(RouteBackend {
            host: backend_host,
            port,
            weight,
            service_namespace: service_identity
                .as_ref()
                .map(|(namespace, _, _)| namespace.clone()),
            service_name: service_identity
                .as_ref()
                .map(|(_, service, _)| service.clone()),
            service_port: service_identity.map(|(_, _, port)| port),
        });
    }
    if skipped_zero > 0 {
        if backends.is_empty() {
            // All-zero multi-destination split: keep the match traffic-capturing
            // with a deterministic unreachable backend (Gateway API parity).
            let blackhole = l4_all_zero_blackhole_backends(object, routes, kind, acc)?;
            acc.warnings.push(format!(
                "VirtualService {:?} {kind}[] route {block_index} has only zero-weight split \
                 destinations; materializing blackhole backend",
                object.metadata.name
            ));
            return Ok(blackhole);
        }
        acc.warnings.push(format!(
            "VirtualService {:?} {kind}[] route {block_index} skipped {skipped_zero} zero-weight \
             split destination(s)",
            object.metadata.name
        ));
    }
    Ok(backends)
}

/// Build fail-closed blackhole backends for an all-zero L4 weighted split.
///
/// Retains each destination's resolved port so omitted `match.port` listen-port
/// inference stays honest: agreeing ports collapse to one blackhole backend on
/// that port; disagreeing ports keep one blackhole leg per destination port so
/// `l4_destination_port_agreement` still requires an explicit `match.port`.
fn l4_all_zero_blackhole_backends(
    object: &K8sObject,
    routes: &[Value],
    kind: &str,
    acc: &mut K8sAccumulator,
) -> Result<Vec<RouteBackend>, K8sTranslateError> {
    let mut ports = Vec::with_capacity(routes.len());
    for (route_index, route) in routes.iter().enumerate() {
        let dest = route.get("destination").ok_or_else(|| {
            invalid_resource(
                object,
                format!("VirtualService {kind}[] route[{route_index}] requires a destination"),
            )
        })?;
        if dest.get("subset").is_some() {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.subset is not supported for L4 routing; \
                     model subset selection with DestinationRule subsets on a single destination host"
                ),
            ));
        }
        let host = string_field(dest, "host").ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.host is required"
                ),
            )
        })?;
        let port = resolve_destination_port(object, dest, host, acc)?.ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "VirtualService {kind}[].route[{route_index}].destination.port is required for stream routing"
                ),
            )
        })?;
        ports.push(port);
    }
    let Some(first) = ports.first().copied() else {
        return Err(invalid_resource(
            object,
            format!("VirtualService {kind}[] block requires a route destination"),
        ));
    };
    if ports.iter().all(|port| *port == first) {
        return Ok(vec![RouteBackend {
            host: L4_ZERO_WEIGHT_BACKEND_HOST.to_string(),
            port: first,
            weight: 0,
            service_namespace: None,
            service_name: None,
            service_port: None,
        }]);
    }
    Ok(ports
        .into_iter()
        .map(|port| RouteBackend {
            host: L4_ZERO_WEIGHT_BACKEND_HOST.to_string(),
            port,
            // Non-zero so a multi-port blackhole upstream remains schedulable;
            // every dial still targets the reserved unreachable hostname.
            weight: 1,
            service_namespace: None,
            service_name: None,
            service_port: None,
        })
        .collect())
}

/// Listen-port fallback when `match.port` is omitted: prefer a unanimous
/// destination port. Differing destination ports without an explicit match
/// port are unrepresentable on a Ferrum stream listener.
fn l4_destination_port_agreement(backends: &[RouteBackend]) -> Option<u16> {
    let first = backends.first()?;
    backends
        .iter()
        .all(|backend| backend.port == first.port)
        .then_some(first.port)
}

fn l4_route_backend_binding(
    object: &K8sObject,
    kind: &str,
    block_index: usize,
    backends: Vec<RouteBackend>,
) -> Result<
    (
        String,
        u16,
        Option<String>,
        Option<crate::config::types::Upstream>,
    ),
    K8sTranslateError,
> {
    match backends.len() {
        0 => Err(invalid_resource(
            object,
            format!("VirtualService {kind}[] route requires a destination"),
        )),
        1 => {
            let Some(backend) = backends.into_iter().next() else {
                return Err(invalid_resource(
                    object,
                    format!("VirtualService {kind}[] route requires a destination"),
                ));
            };
            Ok((backend.host, backend.port, None, None))
        }
        _ => {
            let upstream_id = virtual_service_l4_upstream_id(
                kind,
                &object.metadata.namespace,
                &object.metadata.name,
                block_index,
            );
            let Some(first) = backends.first() else {
                return Err(invalid_resource(
                    object,
                    format!("VirtualService {kind}[] route requires a destination"),
                ));
            };
            let fallback_host = first.host.clone();
            let fallback_port = first.port;
            let upstream = upstream_for_route(
                upstream_id.clone(),
                object.metadata.namespace.clone(),
                backends,
            );
            Ok((
                fallback_host,
                fallback_port,
                Some(upstream_id),
                Some(upstream),
            ))
        }
    }
}

/// Reconciler-managed prefix for generated weighted-L4 upstreams. Must stay
/// listed in `K8S_MANAGED_UPSTREAM_ID_PREFIXES` (`src/k8s_controller/reconciler.rs`)
/// — that list is the only withdrawal mechanism for translator-generated
/// upstreams, so a prefix missing from it makes every compose append another
/// copy instead of replacing it.
const L4_UPSTREAM_ID_PREFIX: &str = crate::proxy::stream_match::ISTIO_VS_L4_UPSTREAM_ID_PREFIX;

fn virtual_service_l4_upstream_id(
    route_kind: &str,
    namespace: &str,
    vs_name: &str,
    block_index: usize,
) -> String {
    // Two different `(namespace, name)` pairs must never derive one id.
    // `exportTo` copies the projected upstream into the CONSUMER namespace, so
    // a collision there lets one tenant's VirtualService silently REPLACE
    // another tenant's L4 destination. `resource_id`'s `-` join is lossy in
    // exactly that way: namespace `team-a` + name `db` and namespace `team` +
    // name `a-db` both render `istio-vs-l4-upstream-team-a-db-tcp-0`.
    //
    // Uniqueness rests on the trailing digest, NOT on the readable body. The
    // digest is taken over the LENGTH-FRAMED, UNSANITIZED components, so it
    // survives both the `/`/`.` sanitization below and the length trim. Neither
    // a separator nor a length prefix can carry uniqueness on its own here:
    // that sanitization is length-preserving, so a VirtualService named
    // `my.app` and one named `my-app` (both legal DNS-1123 subdomains) collapse
    // to the same bytes and the same component lengths. The `__` separators are
    // kept only so the common case stays readable — Kubernetes namespaces and
    // object names cannot contain `_`.
    let kind_len = route_kind.len();
    let ns_len = namespace.len();
    let name_len = vs_name.len();
    let identity =
        format!("{kind_len}|{route_kind}|{ns_len}|{namespace}|{name_len}|{vs_name}|{block_index}");
    let readable =
        format!("{L4_UPSTREAM_ID_PREFIX}{route_kind}__{namespace}__{vs_name}__{block_index}")
            .replace(['/', '.'], "-");
    digest_bound_resource_id(readable, &identity, 0)
}

fn virtual_service_l4_proxy_id(
    route_kind: &str,
    namespace: &str,
    vs_name: &str,
    block_index: usize,
    match_index: usize,
) -> String {
    // Keep the reconciler-managed `istio-vs-` prefix while reserving an
    // underscore-delimited L4 namespace. Kubernetes object names cannot contain
    // underscores, and the generated numeric suffix does not either, so HTTP
    // VirtualService IDs built as `istio-vs-<namespace>-<name>-<suffix>` cannot
    // collide with L4 IDs for hyphenated names such as `foo-tls`.
    let id = format!(
        "{}{route_kind}__{namespace}__{vs_name}__{block_index}-{match_index}",
        crate::proxy::stream_match::ISTIO_VS_L4_PROXY_ID_PREFIX
    )
    .replace(['/', '.'], "-");
    if id.len() <= MAX_ID_LENGTH {
        return id;
    }
    // A name too long for the id keeps the same prefix. The digest it ends in
    // has no `-`, so it never equals an id that fits.
    let identity = format!(
        "{}|{route_kind}|{}|{namespace}|{}|{vs_name}|{block_index}|{match_index}",
        route_kind.len(),
        namespace.len(),
        vs_name.len()
    );
    digest_bound_resource_id(id, &identity, 0)
}

/// Strictly parse top-level `spec.gateways` for the L4 translation path.
/// Presence is materially different from omission: malformed, mixed, or empty
/// values must never collapse to the empty result that means Istio's `mesh`
/// default.
fn parse_l4_virtual_service_gateways(object: &K8sObject) -> Result<Vec<String>, K8sTranslateError> {
    use crate::proxy::stream_match::{MESH_GATEWAY_TOKEN, canonicalize_gateway_name};

    let Some(value) = object.spec.get("gateways") else {
        return Ok(vec![MESH_GATEWAY_TOKEN.to_string()]);
    };
    let Some(entries) = value.as_array() else {
        return Err(invalid_resource(
            object,
            "VirtualService spec.gateways must be a non-empty array of strings for L4 routing",
        ));
    };
    if entries.is_empty() {
        return Err(invalid_resource(
            object,
            "VirtualService spec.gateways must not be empty when set for L4 routing",
        ));
    }
    if entries.len() > crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAYS {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService spec.gateways must contain at most {} entries for L4 routing",
                crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAYS
            ),
        ));
    }
    let mut gateways = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let Some(raw) = entry.as_str() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService spec.gateways[{index}] must be a string"),
            ));
        };
        if raw.len() > crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAY_LENGTH {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService spec.gateways[{index}] must be at most {} characters",
                    crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAY_LENGTH
                ),
            ));
        }
        gateways.push(
            canonicalize_gateway_name(raw, &object.metadata.namespace).map_err(|error| {
                invalid_resource(
                    object,
                    format!("VirtualService spec.gateways[{index}]: {error}"),
                )
            })?,
        );
    }
    Ok(gateways)
}

/// Count every materialized L4 match candidate before allocating proxies or
/// compiling matchers. A VirtualService route list is ordered as one semantic
/// unit, so the serialized matcher-arm bound also caps the number of generated
/// candidates an untrusted CRD can place on shared listeners.
fn virtual_service_l4_candidate_count(object: &K8sObject) -> Result<usize, K8sTranslateError> {
    let mut total = 0usize;
    for kind in ["tls", "tcp"] {
        let Some(value) = object.spec.get(kind) else {
            continue;
        };
        let Some(blocks) = value.as_array() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService spec.{kind} must be an array"),
            ));
        };
        for block in blocks {
            let count = match block.get("match") {
                Some(matches) => {
                    let Some(matches) = matches.as_array() else {
                        return Err(invalid_resource(
                            object,
                            format!("VirtualService {kind}[].match must be an array"),
                        ));
                    };
                    if matches.is_empty() { 1 } else { matches.len() }
                }
                None => 1,
            };
            total = total.checked_add(count).ok_or_else(|| {
                invalid_resource(object, "VirtualService L4 match candidate count overflow")
            })?;
            if total > MAX_L4_CANDIDATE_PROXIES {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService L4 routing may materialize at most {} candidate stream proxies",
                        MAX_L4_CANDIDATE_PROXIES
                    ),
                ));
            }
        }
    }
    Ok(total)
}

fn parse_l4_hosts(
    object: &K8sObject,
    value: Option<&Value>,
    field: &str,
    allow_global_wildcard: bool,
) -> Result<Vec<String>, K8sTranslateError> {
    let Some(entries) = value.and_then(Value::as_array) else {
        return Err(invalid_resource(
            object,
            format!("VirtualService {field} must be a non-empty array of hostnames"),
        ));
    };
    if entries.is_empty() {
        return Err(invalid_resource(
            object,
            format!("VirtualService {field} must not be empty"),
        ));
    }
    if entries.len() > crate::config::types::MAX_HOSTS_PER_PROXY {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService {field} must contain at most {} entries",
                crate::config::types::MAX_HOSTS_PER_PROXY
            ),
        ));
    }
    let mut hosts = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let Some(host) = entry.as_str() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService {field}[{index}] must be a string"),
            ));
        };
        if host.len() > crate::config::types::MAX_HOST_LENGTH {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService {field}[{index}] must be at most {} characters",
                    crate::config::types::MAX_HOST_LENGTH
                ),
            ));
        }
        let valid_virtual_service_scope =
            allow_global_wildcard && (host == "*" || host.parse::<std::net::IpAddr>().is_ok());
        if !valid_virtual_service_scope && crate::config::types::validate_host_entry(host).is_err()
        {
            return Err(invalid_resource(
                object,
                format!("VirtualService {field}[{index}] is not a valid hostname"),
            ));
        }
        hosts.push(host.to_string());
    }
    Ok(hosts)
}

fn sni_host_is_subset_of_virtual_service_host(sni_host: &str, vs_host: &str) -> bool {
    if vs_host == "*" || sni_host == vs_host {
        return true;
    }
    match (sni_host.strip_prefix("*."), vs_host.strip_prefix("*.")) {
        (None, Some(vs_suffix)) => {
            sni_host == vs_suffix || sni_host.ends_with(&format!(".{vs_suffix}"))
        }
        (Some(sni_suffix), Some(vs_suffix)) => {
            sni_suffix == vs_suffix || sni_suffix.ends_with(&format!(".{vs_suffix}"))
        }
        _ => false,
    }
}

fn expand_istio_sni_hosts(
    object: &K8sObject,
    sni_hosts: Vec<String>,
) -> Result<Vec<String>, K8sTranslateError> {
    let expanded_len = sni_hosts
        .iter()
        .try_fold(0usize, |count, host| {
            count.checked_add(1 + usize::from(host.starts_with("*.")))
        })
        .ok_or_else(|| invalid_resource(object, "VirtualService SNI host count overflow"))?;
    if expanded_len > crate::config::types::MAX_HOSTS_PER_PROXY {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService tls[].match.sniHosts expands to more than {} runtime entries",
                crate::config::types::MAX_HOSTS_PER_PROXY
            ),
        ));
    }
    let mut expanded = Vec::with_capacity(expanded_len);
    for host in sni_hosts {
        if let Some(suffix) = host.strip_prefix("*.") {
            // Istio's TLS wildcard includes the suffix apex, whereas Ferrum's
            // generic stream wildcard intentionally does not. Carry the apex
            // explicitly so VirtualService semantics remain exact without
            // changing hand-authored passthrough routing.
            expanded.push(suffix.to_string());
        }
        expanded.push(host);
    }
    Ok(expanded)
}

/// The namespaces `spec.exportTo` makes a VirtualService's L4 routes visible
/// in. `None` is public visibility (omitted, empty, or `*`).
fn l4_export_namespaces(object: &K8sObject) -> Result<Option<BTreeSet<String>>, K8sTranslateError> {
    let Some(value) = object.spec.get("exportTo") else {
        return Ok(None);
    };
    let Some(entries) = value.as_array() else {
        return Err(invalid_resource(
            object,
            "VirtualService spec.exportTo must be an array of namespace strings",
        ));
    };
    // Istio treats an omitted/empty exportTo as public. Keep that distinction
    // from the mesh model's native empty-list convention at this boundary.
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.len() > crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAYS {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService spec.exportTo must contain at most {} entries for L4 routing",
                crate::proxy::stream_match::MAX_STREAM_MATCH_GATEWAYS
            ),
        ));
    }
    let mut namespaces = BTreeSet::new();
    let mut public = false;
    for (index, entry) in entries.iter().enumerate() {
        let Some(namespace) = entry.as_str() else {
            return Err(invalid_resource(
                object,
                format!("VirtualService spec.exportTo[{index}] must be a string"),
            ));
        };
        match namespace {
            "*" => public = true,
            "." => {
                namespaces.insert(object.metadata.namespace.clone());
            }
            namespace => {
                if crate::proxy::stream_match::validate_kubernetes_namespace(namespace).is_err() {
                    return Err(invalid_resource(
                        object,
                        format!("VirtualService spec.exportTo[{index}] is not a valid namespace"),
                    ));
                }
                namespaces.insert(namespace.to_string());
            }
        }
    }
    Ok((!public).then_some(namespaces))
}

/// Upper bound on how many L4 stream-proxy *candidates* one VirtualService may
/// materialize from its `tcp[]` / `tls[]` routes **before** they are projected
/// into the namespaces that serve them.
///
/// The author of one VirtualService sets how many match ports / TLS matches it
/// expands into. Kept at 64 as a conservative per-VS candidate ceiling,
/// independently tunable from
/// [`crate::proxy::stream_match::MAX_STREAM_MATCH_ARMS`] (per-proxy arm
/// criteria) and from [`MAX_PROJECTED_L4_PROXIES`] (post-projection product).
pub const MAX_L4_CANDIDATE_PROXIES: usize = 64;

/// Upper bound on how many stream proxies one VirtualService may materialize
/// once each L4 candidate is projected into the namespaces that serve it: its
/// own for `mesh`, and the namespace of every named gateway.
///
/// How many namespaces are known or named in `exportTo` does not count: only a
/// namespace a route is projected into does. Both remaining factors (match
/// ports and named gateways) come from the one resource, so the product needs
/// its own ceiling. 1024 admits large but realistic multi-gateway routes while
/// remaining independently tunable from [`MAX_L4_CANDIDATE_PROXIES`].
pub const MAX_PROJECTED_L4_PROXIES: usize = 1024;

/// Project each L4 candidate (a stream proxy and the one match arm it was
/// built from) into the namespaces whose data planes serve it.
///
/// An L4 route opens a listener on its match port in every data plane it
/// reaches, so `spec.exportTo` alone does not decide where it goes:
///
/// * the `mesh` arm goes only into the VirtualService's **own** namespace, as
///   `http[]` routes do. Another namespace does not have to agree to a listener
///   in its sidecars, and `exportTo` cannot stand in for that agreement: it is
///   written by the exporting side;
/// * a named-gateway arm goes only into that gateway's namespace, where only
///   the data plane bound to that gateway opens it, and only when the Istio
///   `Gateway` of that name admits the route ([`super::istio_gateway`]). A
///   binding that is not served is recorded in `acc` and reported in the
///   VirtualService's status; the other bindings of the route keep applying.
///
/// `spec.exportTo` narrows both and widens neither.
fn project_l4_proxy_visibility(
    object: &K8sObject,
    vs_hosts: &[String],
    proxies: Vec<(Proxy, crate::proxy::stream_match::StreamMatchArm)>,
    upstream_templates: Vec<crate::config::types::Upstream>,
    acc: &mut K8sAccumulator,
) -> Result<(Vec<Proxy>, Vec<crate::config::types::Upstream>), K8sTranslateError> {
    use super::istio_gateway::{
        GatewayRouteHosts, GatewayRouteRefusal, GatewayRouteRefusalReason, TcpRouteHosts,
        VirtualServiceGatewayRefusals,
    };
    use crate::proxy::stream_match::{MESH_GATEWAY_TOKEN, StreamMatchArm, StreamMatchCriteria};

    let export_namespaces = l4_export_namespaces(object)?;
    let visible_in = |namespace: &str| {
        export_namespaces
            .as_ref()
            .is_none_or(|namespaces| namespaces.contains(namespace))
    };

    // Bound the CRD-controlled candidate fan-out before multiplying by the
    // serving namespaces. `virtual_service_l4_candidate_count` already enforces
    // the same ceiling pre-materialization; this is the projection-site
    // fail-closed backstop on `proxies.len()`.
    if proxies.len() > MAX_L4_CANDIDATE_PROXIES {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService L4 routing may materialize at most {} candidate stream proxies",
                MAX_L4_CANDIDATE_PROXIES
            ),
        ));
    }

    let own_namespace = object.metadata.namespace.as_str();
    let tcp_hosts = TcpRouteHosts::new(vs_hosts, own_namespace, &acc.options.cluster_domain);
    // Every `tcp[]` route of a VirtualService has the same hosts, so one answer
    // per gateway and port serves them all.
    let mut tcp_refusals: HashMap<(&str, u16), Option<GatewayRouteRefusalReason>> = HashMap::new();
    let mut refusals = BTreeSet::new();
    let mut projected = Vec::with_capacity(proxies.len());
    let mut projected_upstreams = Vec::new();
    let mut emitted_upstream_keys = HashSet::new();
    for (proxy, arm) in &proxies {
        // `BTreeMap` keeps the projected order deterministic, whatever order
        // the gateways are listed in.
        let mut arms_by_namespace: BTreeMap<&str, Vec<StreamMatchArm>> = BTreeMap::new();
        if visible_in(own_namespace)
            && arm
                .gateways
                .iter()
                .any(|gateway| gateway == MESH_GATEWAY_TOKEN)
        {
            let mut mesh_arm = arm.clone();
            mesh_arm.gateways = vec![MESH_GATEWAY_TOKEN.to_string()];
            arms_by_namespace
                .entry(own_namespace)
                .or_default()
                .push(mesh_arm);
        }
        let route_hosts = if proxy.passthrough {
            GatewayRouteHosts::Tls(&proxy.hosts)
        } else {
            GatewayRouteHosts::Tcp(&tcp_hosts)
        };
        // Always set on an L4 candidate; no server declares port 0.
        let listen_port = proxy.listen_port.unwrap_or_default();
        let mut named_gateways: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for gateway in &arm.gateways {
            let Some((gateway_namespace, _)) = gateway.split_once('/') else {
                continue;
            };
            let decide = || {
                acc.istio_gateways
                    .refusal(gateway, own_namespace, listen_port, &route_hosts)
            };
            let refusal = if !visible_in(gateway_namespace) {
                Some(GatewayRouteRefusalReason::NotExported)
            } else if proxy.passthrough {
                decide()
            } else {
                *tcp_refusals
                    .entry((gateway.as_str(), listen_port))
                    .or_insert_with(decide)
            };
            match refusal {
                None => named_gateways
                    .entry(gateway_namespace)
                    .or_default()
                    .push(gateway.clone()),
                Some(reason) => {
                    refusals.insert(GatewayRouteRefusal {
                        gateway: gateway.clone(),
                        route: route_hosts.kind(),
                        port: listen_port,
                        reason,
                    });
                }
            }
        }
        for (gateway_namespace, gateways) in named_gateways {
            let mut gateway_arm = arm.clone();
            gateway_arm.gateways = gateways;
            // Istio defines sourceLabels/sourceNamespace as workload
            // selectors, not runtime gateway predicates; match-level
            // gateways are explicitly independent of sourceLabels.
            // They remain enforced on the mesh arm above and are
            // removed only from this named-gateway projection.
            gateway_arm.source_labels.clear();
            gateway_arm.source_namespace = None;
            arms_by_namespace
                .entry(gateway_namespace)
                .or_default()
                .push(gateway_arm);
        }

        if projected.len().saturating_add(arms_by_namespace.len()) > MAX_PROJECTED_L4_PROXIES {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService L4 visibility may project at most {} stream proxies",
                    MAX_PROJECTED_L4_PROXIES
                ),
            ));
        }

        for (namespace, arms) in arms_by_namespace {
            let mut projected_proxy = proxy.clone();
            projected_proxy.namespace = namespace.to_string();
            projected_proxy.stream_match = Some(StreamMatchCriteria { arms });
            projected_proxy.compiled_stream_match = None;
            if let Some(upstream_id) = projected_proxy.upstream_id.as_deref() {
                let upstream_key = (namespace.to_string(), upstream_id.to_string());
                if emitted_upstream_keys.insert(upstream_key)
                    && let Some(template) = upstream_templates
                        .iter()
                        .find(|upstream| upstream.id == upstream_id)
                {
                    let mut projected_upstream = template.clone();
                    projected_upstream.namespace = namespace.to_string();
                    projected_upstreams.push(projected_upstream);
                }
            }
            projected.push(projected_proxy);
        }
    }
    if !refusals.is_empty() {
        acc.record_virtual_service_gateway_refusals(
            object,
            VirtualServiceGatewayRefusals {
                refusals,
                serves_other_l4_routes: !projected.is_empty(),
            },
        );
    }
    Ok((projected, projected_upstreams))
}

/// Translate VirtualService L4 routes into Ferrum stream proxies, reusing the
/// same stream + SNI machinery as gateway / east-west passthrough:
///   - `spec.tls[]` → a **passthrough** TCP proxy keyed by SNI (`hosts =
///     match.sniHosts`), forwarding the encrypted bytes to the destination (no
///     TLS termination).
///   - `spec.tcp[]` → a plain TCP proxy keyed by `listen_port`.
///
/// `match.port` selects the listen port (falling back to the destination port
/// when omitted). Optional L4 predicates (`sourceLabels`, `sourceSubnets`,
/// `destinationSubnets`, `gateways`, `sourceNamespace`) compile onto
/// `Proxy.stream_match` and are evaluated from trustworthy connection /
/// workload metadata before route selection. Weighted multi-destination splits
/// materialize an upstream-backed stream proxy via `l4_route_backends`.
fn virtual_service_l4_proxies(
    object: &K8sObject,
    acc: &mut K8sAccumulator,
) -> Result<(Vec<Proxy>, Vec<crate::config::types::Upstream>), K8sTranslateError> {
    let namespace = &object.metadata.namespace;
    let vs_name = &object.metadata.name;
    let candidate_count = virtual_service_l4_candidate_count(object)?;
    if candidate_count == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let vs_hosts = parse_l4_hosts(object, object.spec.get("hosts"), "spec.hosts", true)?;
    let vs_gateways = parse_l4_virtual_service_gateways(object)?;
    let mut proxies = Vec::with_capacity(candidate_count);
    let mut upstream_templates = Vec::new();

    if let Some(blocks) = object.spec.get("tls").and_then(Value::as_array) {
        for (bi, block) in blocks.iter().enumerate() {
            let backends = l4_route_backends(object, block, "tls", bi, acc)?;
            if backends.is_empty() {
                continue;
            }
            let agreed_destination_port = l4_destination_port_agreement(&backends);
            let (backend_host, backend_port, upstream_id, upstream) =
                l4_route_backend_binding(object, "tls", bi, backends)?;
            if let Some(upstream) = upstream {
                upstream_templates.push(upstream);
            }
            let matches = block
                .get("match")
                .and_then(Value::as_array)
                .filter(|matches| !matches.is_empty())
                .ok_or_else(|| {
                    invalid_resource(
                        object,
                        "VirtualService tls[] route requires a non-empty match with sniHosts",
                    )
                })?;
            for (mi, m) in matches.iter().enumerate() {
                let stream_arm = parse_l4_match_arm(object, m, "tls", &vs_gateways)?;
                let sni_hosts =
                    parse_l4_hosts(object, m.get("sniHosts"), "tls[].match.sniHosts", false)?;
                for (index, sni_host) in sni_hosts.iter().enumerate() {
                    if !vs_hosts.iter().any(|vs_host| {
                        sni_host_is_subset_of_virtual_service_host(sni_host, vs_host)
                    }) {
                        return Err(invalid_resource(
                            object,
                            format!(
                                "VirtualService tls[].match.sniHosts[{index}] must be a subset of spec.hosts"
                            ),
                        ));
                    }
                }
                let sni_hosts = expand_istio_sni_hosts(object, sni_hosts)?;
                let listen_port = match optional_port_field(object, m.get("port"), "tls[].match.port")?
                {
                    Some(port) => port,
                    None => agreed_destination_port.ok_or_else(|| {
                        invalid_resource(
                            object,
                            "VirtualService tls[] weighted destinations disagree on destination.port; \
                             set match.port explicitly to select the listen port",
                        )
                    })?,
                };
                let mut proxy = super::proxy_for_route(super::RouteProxySpec {
                    id: virtual_service_l4_proxy_id("tls", namespace, vs_name, bi, mi),
                    namespace: namespace.clone(),
                    hosts: sni_hosts,
                    listen_path: None,
                    strip_listen_path: false,
                    preserve_host_header: false,
                    backend_host: backend_host.clone(),
                    backend_port,
                    upstream_id: upstream_id.clone(),
                    backend_scheme: crate::config::types::BackendScheme::Tcp,
                    listen_port: Some(listen_port),
                    retry: None,
                    backend_read_timeout_ms: None,
                });
                proxy.passthrough = true;
                proxies.push((proxy, stream_arm));
            }
        }
    }

    if let Some(blocks) = object.spec.get("tcp").and_then(Value::as_array) {
        for (bi, block) in blocks.iter().enumerate() {
            let backends = l4_route_backends(object, block, "tcp", bi, acc)?;
            if backends.is_empty() {
                continue;
            }
            let agreed_destination_port = l4_destination_port_agreement(&backends);
            let (backend_host, backend_port, upstream_id, upstream) =
                l4_route_backend_binding(object, "tcp", bi, backends)?;
            if let Some(upstream) = upstream {
                upstream_templates.push(upstream);
            }
            let match_entries: Vec<&Value> = match block.get("match").and_then(Value::as_array) {
                Some(ms) if !ms.is_empty() => ms.iter().collect(),
                _ => Vec::new(),
            };
            if match_entries.is_empty() {
                let listen_port = agreed_destination_port.ok_or_else(|| {
                    invalid_resource(
                        object,
                        "VirtualService tcp[] weighted destinations disagree on destination.port; \
                         set match.port explicitly to select the listen port",
                    )
                })?;
                let proxy = super::proxy_for_route(super::RouteProxySpec {
                    id: virtual_service_l4_proxy_id("tcp", namespace, vs_name, bi, 0),
                    namespace: namespace.clone(),
                    hosts: Vec::new(),
                    listen_path: None,
                    strip_listen_path: false,
                    preserve_host_header: false,
                    backend_host: backend_host.clone(),
                    backend_port,
                    upstream_id: upstream_id.clone(),
                    backend_scheme: crate::config::types::BackendScheme::Tcp,
                    listen_port: Some(listen_port),
                    retry: None,
                    backend_read_timeout_ms: None,
                });
                // No match block: still inherit VS-level / default mesh gateways.
                let arm = parse_l4_match_arm(
                    object,
                    &Value::Object(serde_json::Map::new()),
                    "tcp",
                    &vs_gateways,
                )?;
                proxies.push((proxy, arm));
            } else {
                for (mi, m) in match_entries.into_iter().enumerate() {
                    let stream_arm = parse_l4_match_arm(object, m, "tcp", &vs_gateways)?;
                    if m.get("sniHosts").is_some() {
                        return Err(invalid_resource(
                            object,
                            "VirtualService tcp[] match must not set sniHosts; use tls[] for SNI routing",
                        ));
                    }
                    let listen_port =
                        match optional_port_field(object, m.get("port"), "tcp[].match.port")? {
                            Some(port) => port,
                            None => agreed_destination_port.ok_or_else(|| {
                                invalid_resource(
                                    object,
                                    "VirtualService tcp[] weighted destinations disagree on destination.port; \
                                     set match.port explicitly to select the listen port",
                                )
                            })?,
                        };
                    let proxy = super::proxy_for_route(super::RouteProxySpec {
                        id: virtual_service_l4_proxy_id("tcp", namespace, vs_name, bi, mi),
                        namespace: namespace.clone(),
                        hosts: Vec::new(),
                        listen_path: None,
                        strip_listen_path: false,
                        preserve_host_header: false,
                        backend_host: backend_host.clone(),
                        backend_port,
                        upstream_id: upstream_id.clone(),
                        backend_scheme: crate::config::types::BackendScheme::Tcp,
                        listen_port: Some(listen_port),
                        retry: None,
                        backend_read_timeout_ms: None,
                    });
                    proxies.push((proxy, stream_arm));
                }
            }
        }
    }

    project_l4_proxy_visibility(object, &vs_hosts, proxies, upstream_templates, acc)
}

/// The mesh `exportTo` of a VirtualService: the validated, normalized
/// `spec.exportTo`, or Istio's public `["*"]` when it is omitted (the mesh
/// model's EMPTY list is namespace-local). Shared by the CORS policy and the
/// HTTP route binding so both carry the same visibility.
///
/// `optional_string_array` (not the lossy `string_array`): a non-array
/// `exportTo`, or a non-string entry, would otherwise be dropped and the
/// resource would default to the PUBLIC `["*"]` — a fail-open on the one field
/// that bounds its blast radius.
fn virtual_service_mesh_export_to(object: &K8sObject) -> Result<Vec<String>, K8sTranslateError> {
    let declared = optional_string_array(
        object,
        &object.spec,
        "exportTo",
        "VirtualService spec.exportTo",
    )?;
    let mut errors = Vec::new();
    validate_mesh_export_to("VirtualService spec", &declared, &mut errors);
    if let Some(first) = errors.first() {
        return Err(invalid_resource(object, first.clone()));
    }
    if declared.is_empty() {
        Ok(vec!["*".to_string()])
    } else {
        let mut entries = declared;
        crate::modes::mesh::config::normalize_mesh_export_to(&mut entries);
        Ok(entries)
    }
}

/// The mesh export list of a VirtualService whose HTTP routes apply to mesh
/// data planes, or `None` when `spec.gateways` does not bind the mesh (issue
/// #7233). Only an OMITTED `gateways` defaults to `mesh`, as in Istio; the
/// value is read with the strict L4 parser, so a non-array, an empty array, or
/// a non-string entry never collapses to that default and binds nothing (the
/// gateway routes still translate).
fn virtual_service_mesh_http_route_export_to(
    object: &K8sObject,
) -> Result<Option<Vec<String>>, K8sTranslateError> {
    if !virtual_service_binds_mesh(object) {
        return Ok(None);
    }
    virtual_service_mesh_export_to(object).map(Some)
}

/// Whether a VirtualService's `spec.gateways` binds the mesh: omitted, or a
/// strictly parsed list naming `mesh` (issue #7233). Shared with the Istio
/// status writer, which reports where a mesh-bound VirtualService's `http[]`
/// routes are applied (issue #7390), so the binding the translator writes and
/// the status it reports cannot diverge.
pub(crate) fn virtual_service_binds_mesh(object: &K8sObject) -> bool {
    parse_l4_virtual_service_gateways(object).is_ok_and(|gateways| {
        gateways
            .iter()
            .any(|gateway| gateway == crate::proxy::stream_match::MESH_GATEWAY_TOKEN)
    })
}

/// Which data planes apply the `mesh` binding of a VirtualService's `tcp[]` /
/// `tls[]` routes: those of its own namespace, or none when `exportTo` leaves
/// that namespace out (see [`project_l4_proxy_visibility`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VirtualServiceMeshL4Scope {
    OwnNamespace,
    Nowhere,
}

/// The [`VirtualServiceMeshL4Scope`] of a VirtualService, or `None` when no
/// L4 route of it binds the mesh. Shared with the Istio status writer.
pub(crate) fn virtual_service_mesh_l4_scope(
    object: &K8sObject,
) -> Option<VirtualServiceMeshL4Scope> {
    // `match[].gateways` overrides `spec.gateways` for L4 routes as it does for
    // `http[]` ones.
    let vs_binds_mesh = virtual_service_binds_mesh(object);
    let binds_mesh = ["tls", "tcp"]
        .into_iter()
        .filter_map(|kind| object.spec.get(kind).and_then(Value::as_array))
        .flatten()
        .any(|route| http_entry_applies_to_sidecars(route, vs_binds_mesh));
    if !binds_mesh {
        return None;
    }
    let applies = l4_export_namespaces(object).is_ok_and(|namespaces| {
        namespaces.is_none_or(|namespaces| namespaces.contains(&object.metadata.namespace))
    });
    Some(if applies {
        VirtualServiceMeshL4Scope::OwnNamespace
    } else {
        VirtualServiceMeshL4Scope::Nowhere
    })
}

/// The phrase every cross-namespace VirtualService destination refusal
/// carries (issue #7499); see
/// [`message_is_virtual_service_cross_namespace_refusal`].
pub(crate) const VIRTUAL_SERVICE_CROSS_NAMESPACE_REFUSAL: &str =
    "cross-namespace VirtualService destination is not permitted";

/// Stable classification of a cross-namespace VirtualService destination
/// refusal. The Istio status writer reports it as
/// `FerrumAccepted=False`/`RefNotPermitted` instead of `Invalid`.
pub(crate) fn message_is_virtual_service_cross_namespace_refusal(message: &str) -> bool {
    message.contains(VIRTUAL_SERVICE_CROSS_NAMESPACE_REFUSAL)
}

/// A destination `host` of a VirtualService that names a Service in ANOTHER
/// namespace (issue #7499).
struct CrossNamespaceServiceReference {
    namespace: String,
    name: String,
    /// The host is a relative two-label name (`<svc>.<ns>`), which a
    /// resolver's cluster search suffix completes to that Service.
    relative_two_label: bool,
}

/// The Service in another namespace a destination `host` of a VirtualService
/// in `route_namespace` names, or `None` (issue #7499).
///
/// The `.svc` forms (`<svc>.<ns>.svc`, `<svc>.<ns>.svc.<cluster domain>`) are
/// always Service references. So is a RELATIVE two-label host (`<svc>.<ns>`),
/// whatever Services this control plane observes: a gateway proxy dials the
/// host as written, and the pod resolver's cluster search suffix completes it
/// to `<svc>.<ns>.svc.<cluster domain>` even when this control plane does not
/// watch `<ns>`, so treating it as external would let the gateway leg reach an
/// ungranted Service. Only an ABSOLUTE two-label name (a trailing dot,
/// `httpbin.org.`) is never completed by a search suffix and is an external
/// host here. Fail-closed by construction: an external host written as a
/// relative two-label name is refused like a missing Service.
fn virtual_service_cross_namespace_service(
    acc: &K8sAccumulator,
    host: &str,
    route_namespace: &str,
) -> Option<CrossNamespaceServiceReference> {
    let trimmed = host.trim();
    let absolute = trimmed.ends_with('.');
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.contains('*') {
        return None;
    }
    let cluster_domain = normalized_mesh_cluster_domain(&acc.options.cluster_domain);
    let (service, namespace) =
        service_host_components(&normalized, route_namespace, &cluster_domain)?;
    if namespace == route_namespace {
        return None;
    }
    let two_label = normalized.matches('.').count() == 1;
    if two_label && absolute {
        return None;
    }
    Some(CrossNamespaceServiceReference {
        namespace: namespace.to_string(),
        name: service.to_string(),
        relative_two_label: two_label,
    })
}

/// Whether a VirtualService binds the mesh and syntactically names a Service
/// in another namespace (issue #7499). Decides whether the EndpointSlice
/// attribution guard is built for a snapshot; over-matching only builds it
/// more often.
pub(super) fn virtual_service_may_name_cross_namespace_service(
    object: &K8sObject,
    cluster_domain: &str,
) -> bool {
    if object.kind != "VirtualService" || !virtual_service_binds_mesh(object) {
        return false;
    }
    let cluster_domain = normalized_mesh_cluster_domain(cluster_domain);
    virtual_service_destination_hosts(object).any(|host| {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        service_host_components(&normalized, &object.metadata.namespace, &cluster_domain)
            .is_some_and(|(_, namespace)| namespace != object.metadata.namespace)
    })
}

/// The cluster domain normalized the way the mesh data plane's host index
/// normalizes `FERRUM_MESH_CLUSTER_DOMAIN` (surrounding whitespace and dots
/// dropped, lowercase), so the translator and the data plane classify a
/// fully qualified host the same way when the two settings agree (issue #7499).
fn normalized_mesh_cluster_domain(cluster_domain: &str) -> String {
    cluster_domain.trim().trim_matches('.').to_ascii_lowercase()
}

/// Every `spec.http[].route[].destination.host` of a VirtualService.
fn virtual_service_destination_hosts(object: &K8sObject) -> impl Iterator<Item = &str> {
    object
        .spec
        .get("http")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|http| {
            http.get("route")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|route| route.get("destination"))
        .filter_map(|destination| string_field(destination, "host"))
}

/// Admit every destination of a mesh-bound VirtualService that names a
/// Service in another namespace, and return those Services (issue #7499).
///
/// A VirtualService in namespace `A` reaches Service `B/svc` only when:
///
/// 1. a Gateway API `ReferenceGrant` in `B` permits `from`
///    `networking.istio.io/VirtualService` in `A` `to` core `Service` (`name`
///    omitted or `svc`);
/// 2. `B/svc` exists in the translated inventory, so a control plane that does
///    not watch `B` (its namespace scope) never admits it;
/// 3. `B/svc` is not `type: ExternalName` (a DNS alias can name a third
///    namespace's Service or a loopback host, bypassing the grant);
/// 4. the destination port is one `B/svc` declares;
/// 5. the shared EndpointSlice attribution guard (issue #6108) finds no
///    `ForeignEndpoint`, `UnattributedEndpoint` or `Unverifiable` endpoint.
///    `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS` admits external
///    endpoints only for same-namespace references, so it never widens a
///    cross-namespace destination.
///
/// Every `http[].route[]` destination is checked, zero-weight legs included,
/// and the first refusal rejects the whole VirtualService: no partial or
/// ungranted route is emitted. A VirtualService that does not bind the mesh
/// is gateway-only (its routes never ride a mesh slice) and is not checked
/// here. A refusal message carries [`VIRTUAL_SERVICE_CROSS_NAMESPACE_REFUSAL`].
fn authorize_virtual_service_cross_namespace_destinations(
    acc: &K8sAccumulator,
    object: &K8sObject,
) -> Result<Vec<crate::modes::mesh::config::MeshWaypointServiceRef>, K8sTranslateError> {
    if !virtual_service_binds_mesh(object) {
        return Ok(Vec::new());
    }
    let route_namespace = object.metadata.namespace.as_str();
    let mut authorized: BTreeSet<(String, String)> = BTreeSet::new();
    let http_routes = object.spec.get("http").and_then(Value::as_array);
    for (route_index, http) in http_routes.into_iter().flatten().enumerate() {
        let destinations = http.get("route").and_then(Value::as_array);
        for (destination_index, route) in destinations.into_iter().flatten().enumerate() {
            let Some(destination) = route.get("destination") else {
                continue;
            };
            let Some(host) = string_field(destination, "host") else {
                continue;
            };
            let Some(reference) =
                virtual_service_cross_namespace_service(acc, host, route_namespace)
            else {
                continue;
            };
            let context = format!("`http[{route_index}].route[{destination_index}]`");
            check_virtual_service_cross_namespace_destination(
                acc,
                object,
                &context,
                destination,
                &reference,
            )?;
            let key = (reference.namespace, reference.name);
            if !authorized.contains(&key)
                && authorized.len()
                    >= crate::modes::mesh::config::MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGETS
            {
                // The mesh binding carries at most this many authorized
                // Services; refuse the VirtualService rather than publish a
                // binding mesh validation rejects.
                return Err(invalid_resource(
                    object,
                    format!(
                        "{VIRTUAL_SERVICE_CROSS_NAMESPACE_REFUSAL}: {context} would make this \
                         VirtualService reach more than {} distinct Services in other \
                         namespaces, the most one mesh route binding authorizes",
                        crate::modes::mesh::config::MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGETS
                    ),
                ));
            }
            authorized.insert(key);
        }
    }
    Ok(authorized
        .into_iter()
        .map(
            |(namespace, name)| crate::modes::mesh::config::MeshWaypointServiceRef {
                namespace,
                name,
            },
        )
        .collect())
}

/// The five admission checks of [`authorize_virtual_service_cross_namespace_destinations`]
/// for one destination. Supplied values are Debug-quoted.
fn check_virtual_service_cross_namespace_destination(
    acc: &K8sAccumulator,
    object: &K8sObject,
    context: &str,
    destination: &Value,
    reference: &CrossNamespaceServiceReference,
) -> Result<(), K8sTranslateError> {
    use super::backend_ref::EndpointSliceRefusal;

    let route_namespace = object.metadata.namespace.as_str();
    let namespace = reference.namespace.as_str();
    let name = reference.name.as_str();
    // Say which rule made the host a Service reference, so an operator who
    // meant an external host knows how to write it.
    let rule = if reference.relative_two_label {
        " (a relative two-label host `<svc>.<ns>` names that Service, since the cluster DNS \
         search suffix completes it; write an external host as an absolute name with a \
         trailing dot)"
    } else {
        ""
    };
    let refuse = |detail: String| {
        invalid_resource(
            object,
            format!(
                "{VIRTUAL_SERVICE_CROSS_NAMESPACE_REFUSAL}: {context} destination Service \
                 {namespace:?}/{name:?} {detail}{rule}"
            ),
        )
    };
    let from_group = super::k8s_api_group(&object.api_version);
    if !acc.reference_grant_allows(
        route_namespace,
        from_group,
        "VirtualService",
        namespace,
        "",
        "Service",
        Some(name),
    ) {
        return Err(refuse(format!(
            "is in another namespace; a ReferenceGrant in namespace {namespace:?} must permit \
             from group {from_group:?} kind \"VirtualService\" in namespace \
             {route_namespace:?} to core Service {name:?}"
        )));
    }
    if !acc.service_exists(namespace, name) {
        return Err(refuse(
            "is not in the control plane's Service inventory (it does not exist, or its \
             namespace is outside the control plane's watch scope)"
                .to_string(),
        ));
    }
    if acc.service_is_external_name(namespace, name) {
        return Err(refuse(
            "has type ExternalName, which can alias a Service in a third namespace or a \
             loopback host and is never a cross-namespace mesh destination"
                .to_string(),
        ));
    }
    // A named port resolves against the destination Service itself, and a
    // name it does not declare is the same reference failure as an undeclared
    // number.
    let port_value = destination.get("port");
    let port = match port_value.and_then(|port| port.get("name")) {
        Some(Value::String(port_name))
            if port_value.and_then(|port| port.get("number")).is_none() =>
        {
            match acc.lookup_service_port(namespace, name, port_name) {
                Some(port) => port,
                None => {
                    return Err(refuse(format!(
                        "does not declare a port named {port_name:?}"
                    )));
                }
            }
        }
        _ => {
            let port = match port_value.and_then(|port| port.get("number")) {
                Some(number) => {
                    optional_port_field(object, Some(number), "route.destination.port.number")?
                }
                None => None,
            };
            port.unwrap_or(80)
        }
    };
    if !acc.service_port_exists(namespace, name, port) {
        return Err(refuse(format!("does not declare port \"{port}\"")));
    }
    // Review F1 (round 5): the guard records an unverifiable finding only for
    // a selector-less Service, and admits a selector-backed one it cannot
    // check (Gateway API keeps that). A dual-bound VirtualService's gateway
    // leg dials the destination's DNS name, so Kubernetes Service routing
    // follows EVERY EndpointSlice labelled with it, selector or not; a
    // cross-namespace destination whose slices this controller cannot
    // attribute is refused whatever its selector.
    if !acc.options.pod_discovery_enabled || !acc.options.includes_pod_namespace(namespace) {
        return Err(refuse(
            "is refused by EndpointSlice attribution (Unverifiable): the controller observes \
             no Pods in its namespace (pod discovery is off, or the namespace is outside the \
             Pod watch scope), so it cannot attribute the Service's endpoints; enable \
             FERRUM_K8S_POD_DISCOVERY_ENABLED and watch that namespace"
                .to_string(),
        ));
    }
    if let Some(refusal) = acc
        .endpoint_slice_guard()
        .refusal(route_namespace, namespace, name)
    {
        let reason = match refusal {
            EndpointSliceRefusal::ForeignEndpoint => {
                "is refused by EndpointSlice attribution (ForeignEndpoint): an endpoint names or \
                 carries the IP of a Pod outside its namespace, or an address that is not a Pod \
                 of that namespace"
            }
            EndpointSliceRefusal::UnattributedEndpoint => {
                "is refused by EndpointSlice attribution (UnattributedEndpoint): an endpoint IP \
                 is not the IP of a Pod observed in its namespace; \
                 FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS never admits such an endpoint \
                 across namespaces"
            }
            EndpointSliceRefusal::Unverifiable => {
                "is refused by EndpointSlice attribution (Unverifiable): the Service has no \
                 selector and the controller observes no Pods in its namespace; enable \
                 FERRUM_K8S_POD_DISCOVERY_ENABLED and watch that namespace"
            }
        };
        return Err(refuse(reason.to_string()));
    }
    Ok(())
}

/// Refuse a VirtualService that cannot be routed as a whole.
fn require_routable_virtual_service(object: &K8sObject) -> Result<(), K8sTranslateError> {
    // A route needs at least one host.
    if string_array(&object.spec, "hosts").is_empty() {
        return Err(invalid_resource(
            object,
            "VirtualService spec.hosts is required: a VirtualService without hosts is only the \
             target of another one's http[].delegate, which Ferrum does not follow. Set \
             spec.hosts, or put its routes in the VirtualService that delegates to it",
        ));
    }
    let Some(action) = unsupported_http_action(object) else {
        return Ok(());
    };
    let mut message = format!("VirtualService {action} is not supported");
    if virtual_service_hosts(object).len() > MAX_HOSTS_PER_PROXY {
        message.push_str(&format!(
            ". Its hosts are not kept closed either: spec.hosts has more than \
             {MAX_HOSTS_PER_PROXY} entries, which no route can have"
        ));
    }
    Err(invalid_resource(object, message))
}

/// The first `http[]` action of a VirtualService that Ferrum does not carry
/// out, as `http[<index>].<field>`. The entries are matched in order, so one
/// such entry refuses the whole VirtualService.
fn unsupported_http_action(object: &K8sObject) -> Option<String> {
    let entries = object.spec.get("http")?.as_array()?;
    entries.iter().enumerate().find_map(|(index, entry)| {
        ["directResponse", "delegate"]
            .into_iter()
            .find(|field| entry.get(field).is_some_and(|value| !value.is_null()))
            .map(|field| format!("http[{index}].{field}"))
    })
}

/// The distinct `spec.hosts` of a VirtualService.
fn virtual_service_hosts(object: &K8sObject) -> BTreeSet<String> {
    string_array(&object.spec, "hosts")
        .into_iter()
        .map(|host| host.to_lowercase())
        .collect()
}

/// The hosts to keep closed while a VirtualService is refused for an
/// [`unsupported_http_action`]; none for any other VirtualService. A host that
/// no data plane accepts, such as `*`, never had a route and is left out, and
/// so are more hosts than a route can have.
fn hosts_to_close(object: &K8sObject) -> BTreeSet<String> {
    let mut hosts = virtual_service_hosts(object);
    if unsupported_http_action(object).is_none() || hosts.len() > MAX_HOSTS_PER_PROXY {
        return BTreeSet::new();
    }
    hosts.retain(|host| validate_host_entry(host).is_ok());
    hosts
}

/// Where the routes of a VirtualService apply: its gateways, and the `exportTo`
/// of its mesh binding.
#[derive(PartialEq, Eq, Hash)]
struct ClosedHostScope {
    gateways: Option<BTreeSet<String>>,
    mesh_export_to: Option<Vec<String>>,
}

impl ClosedHostScope {
    fn of(object: &K8sObject) -> Self {
        Self {
            gateways: parse_l4_virtual_service_gateways(object)
                .ok()
                .map(BTreeSet::from_iter),
            // An `exportTo` that cannot be read closes the hosts for the
            // VirtualService's own namespace.
            mesh_export_to: virtual_service_mesh_http_route_export_to(object)
                .unwrap_or_else(|_| Some(vec![".".to_string()])),
        }
    }
}

/// The broadest wildcard that `scope` keeps among `*.{suffix}` and those above it.
fn broadest_kept_wildcard<'a>(
    kept: &HashMap<(&str, &str), HashSet<&ClosedHostScope>>,
    namespace: &str,
    scope: &ClosedHostScope,
    suffix: &'a str,
) -> Option<&'a str> {
    std::iter::once(suffix)
        .chain(dot_ancestors(suffix))
        .filter(|wildcard| {
            kept.get(&(namespace, *wildcard))
                .is_some_and(|scopes| scopes.contains(scope))
        })
        .last()
}

/// Publish the routes that keep the [`hosts_to_close`] of the `refused`
/// VirtualServices closed, and record how many hosts of each are.
///
/// Each host gets one route on `/` that answers every request with 500, bound
/// to the mesh as the VirtualService is. The routes have no owner, so route
/// admission never refuses them: it refuses the object whose route claims the
/// same host and path instead.
///
/// Two wildcards of which one covers the other cannot share a path. In
/// different [`ClosedHostScope`]s one route for both would close hosts where no
/// VirtualService names them, so the older VirtualService keeps its route and
/// the other has none, as if both had been accepted. In one scope the broader
/// route, if there is one, closes both.
pub(super) fn close_refused_virtual_service_hosts(
    acc: &mut K8sAccumulator,
    refused: &[&K8sObject],
) {
    let mut closed: Vec<(&K8sObject, ClosedHostScope, BTreeSet<String>)> = refused
        .iter()
        .map(|object| (*object, ClosedHostScope::of(object), hosts_to_close(object)))
        .filter(|(_, _, hosts)| !hosts.is_empty())
        .collect();
    let created = |object: &K8sObject| {
        let created = object.metadata.creation_timestamp.as_deref();
        created.and_then(parse_k8s_timestamp)
    };
    closed.sort_by(|(left, ..), (right, ..)| {
        compare_creation_timestamps(&created(left), &created(right)).then_with(|| {
            (&left.metadata.namespace, &left.metadata.name)
                .cmp(&(&right.metadata.namespace, &right.metadata.name))
        })
    });

    // Wildcards are read as their suffix, so that the ones covering a host are
    // found among its `dot_ancestors`.
    let wildcards = || {
        closed.iter().flat_map(|(object, scope, hosts)| {
            hosts
                .iter()
                .filter_map(|host| host.strip_prefix("*."))
                .map(move |wildcard| (object.metadata.namespace.as_str(), scope, wildcard))
        })
    };

    // The scopes that keep each wildcard, judged by age against the wildcards of
    // other scopes only.
    let mut kept: HashMap<(&str, &str), HashSet<&ClosedHostScope>> = HashMap::new();
    let mut above_kept: HashMap<(&str, &str), HashSet<&ClosedHostScope>> = HashMap::new();
    for (namespace, scope, wildcard) in wildcards() {
        let other_scope =
            |scopes: &HashSet<&ClosedHostScope>| scopes.iter().any(|other| *other != scope);
        let conflicts = above_kept
            .get(&(namespace, wildcard))
            .is_some_and(other_scope)
            || dot_ancestors(wildcard)
                .any(|ancestor| kept.get(&(namespace, ancestor)).is_some_and(other_scope));
        if conflicts {
            continue;
        }
        kept.entry((namespace, wildcard)).or_default().insert(scope);
        for ancestor in dot_ancestors(wildcard) {
            above_kept
                .entry((namespace, ancestor))
                .or_default()
                .insert(scope);
        }
    }

    // A wildcard that gets a route is closed by it in every scope that names it,
    // also where it conflicted with an older one, which that route closes too.
    let routed: HashSet<(&str, &str)> = wildcards()
        .filter_map(|(namespace, scope, wildcard)| {
            broadest_kept_wildcard(&kept, namespace, scope, wildcard)
                .map(|broadest| (namespace, broadest))
        })
        .collect();
    for (namespace, scope, wildcard) in wildcards() {
        if routed.contains(&(namespace, wildcard)) {
            kept.entry((namespace, wildcard)).or_default().insert(scope);
        }
    }

    let mut published: HashSet<(&str, String)> = HashSet::new();
    for (object, scope, hosts) in &closed {
        let namespace = object.metadata.namespace.as_str();
        let mut closed_hosts = 0;
        let mut proxy_ids: BTreeSet<String> = BTreeSet::new();
        for host in hosts {
            let mut route_host = host.clone();
            if let Some(suffix) = host.strip_prefix("*.") {
                let Some(wildcard) = broadest_kept_wildcard(&kept, namespace, scope, suffix) else {
                    continue;
                };
                route_host = format!("*.{wildcard}");
            }
            closed_hosts += 1;
            let id = digest_bound_resource_id(
                super::resource_id(
                    "istio-vs-closed",
                    namespace,
                    route_host.trim_start_matches("*."),
                    "",
                ),
                &format!(
                    "closed|{}|{namespace}|{}|{route_host}",
                    namespace.len(),
                    route_host.len()
                ),
                super::gateway_api::GATEWAY_API_ROUTE_DERIVED_PLUGIN_ID_PREFIX_LEN,
            );
            if published.insert((namespace, route_host.clone())) {
                let mut proxy = proxy_for_route(RouteProxySpec {
                    id: id.clone(),
                    namespace: namespace.to_string(),
                    hosts: vec![route_host],
                    listen_path: Some("/".to_string()),
                    strip_listen_path: false,
                    preserve_host_header: false,
                    backend_host: VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST.to_string(),
                    backend_port: VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_PORT,
                    upstream_id: None,
                    backend_scheme: BackendScheme::Http,
                    listen_port: None,
                    retry: None,
                    backend_read_timeout_ms: None,
                });
                let plugin = request_termination_plugin_for_proxy(
                    &id,
                    namespace,
                    500,
                    super::VIRTUAL_SERVICE_REFUSED_TERMINATION_MESSAGE,
                );
                attach_route_plugins_to_proxy(&mut proxy, std::slice::from_ref(&plugin));
                acc.upsert_proxy(proxy, SourceKind::Istio);
                acc.config.plugin_configs.push(plugin);
            }
            proxy_ids.insert(id);
        }
        if closed_hosts == 0 {
            continue;
        }
        acc.closed_virtual_service_hosts
            .insert(super::K8sResourceKey::from_object(object), closed_hosts);
        if let Some(export_to) = &scope.mesh_export_to {
            acc.mesh.virtual_service_http_routes.push(
                crate::modes::mesh::config::MeshVirtualServiceHttpRoutes {
                    name: object.metadata.name.clone(),
                    namespace: namespace.to_string(),
                    export_to: export_to.clone(),
                    proxy_ids: proxy_ids.into_iter().collect(),
                    authorized_cross_namespace_targets: Default::default(),
                },
            );
        }
    }
}

fn virtual_service_routes(
    object: &K8sObject,
    acc: &mut K8sAccumulator,
) -> Result<VsRouteResult, K8sTranslateError> {
    // L4 routing: `spec.tls[]` (SNI passthrough) and `spec.tcp[]` (port) are
    // materialized into Ferrum stream proxies below, reusing the gateway /
    // east-west stream + SNI machinery. Optional L4 match predicates compile
    // onto `Proxy.stream_match`; weighted multi-destination splits materialize
    // upstream-backed stream proxies inside `virtual_service_l4_proxies`.
    let hosts = string_array(&object.spec, "hosts");
    let (mut proxies, mut upstreams) = virtual_service_l4_proxies(object, acc)?;
    let mut plugins = Vec::new();
    let mut deferred_uri_less_proxies = Vec::new();
    let mut deferred_uri_less_plugins = Vec::new();
    let mut pending_uri_less_route: Option<PendingRouteDispatch> = None;
    let mut pending_scoped_routes: Vec<(Option<String>, PendingRouteDispatch)> = Vec::new();
    let http_routes: Vec<&Value> = object
        .spec
        .get("http")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();

    // Issue #1973: ALSO carry a translatable `http[].corsPolicy` on the mesh
    // block (per VS host) so mesh sidecar DPs can synthesize the `cors` plugin
    // onto their materialized outbound routes — the gateway-proxy-scoped
    // plugin emitted below never rides the mesh slice. Rules (codex round 1):
    // - SIDECAR-BOUND ONLY, resolved PER `http[]` ENTRY: `spec.gateways`
    //   naming only ingress gateways (no reserved `mesh` entry) means the VS
    //   as a whole does not apply to sidecars (an omitted `gateways` defaults
    //   to mesh) — but Istio's `HTTPMatchRequest.gateways` OVERRIDES the
    //   top-level list per match, so an entry whose match names `mesh` still
    //   applies to sidecars (and, conversely, a mesh-bound VS's
    //   ingress-scoped matches do not). The VS-level default is therefore
    //   threaded into the per-entry predicate rather than short-circuiting
    //   the whole VS.
    // - Host-level application: the FIRST SIDECAR-APPLICABLE `http[]` entry
    //   decides everything (Istio evaluates `http[]` in order, first match
    //   wins). If it is host-wide-representable (no match, or a catch-all
    //   `/` prefix — see `http_entry_cors_applies_host_wide`) its
    //   translatable corsPolicy is carried; if it carries no corsPolicy, its
    //   policy is untranslatable, or it is PREDICATE-SCOPED (narrower uri,
    //   headers, …), NOTHING is carried — a scoped entry wins part of the
    //   host's traffic with its own (possibly absent) CORS, so promoting a
    //   LATER host-wide policy would enforce CORS (preflight answering,
    //   disallowed-Origin rejects) on traffic whose winning route has none.
    //   Entries invisible to sidecars (non-mesh match gateways under a
    //   mesh-bound VS, or no mesh override under an ingress-only VS)
    //   neither donate nor suppress.
    // - `spec.exportTo` visibility is carried for slice narrowing; an omitted
    //   exportTo becomes an explicit `["*"]` so Istio's public default is
    //   preserved (the mesh model's EMPTY export_to is namespace-local by
    //   Ferrum convention, matching ServiceEntry).
    // The extraction reuses the SAME `cors_policy_translatable` +
    // `cors_allowed_origins` gates as `route_cors_plugin`, so slice-carried
    // and gateway-projected CORS can never disagree on representability.
    let vs_gateways = string_array(&object.spec, "gateways");
    let vs_applies_to_sidecars =
        vs_gateways.is_empty() || vs_gateways.iter().any(|gateway| gateway == "mesh");
    if let Some(mesh_cors) = http_routes
        .iter()
        .find(|http| http_entry_applies_to_sidecars(http, vs_applies_to_sidecars))
        .filter(|http| http_entry_cors_applies_host_wide(http, vs_applies_to_sidecars))
        .and_then(|http| http.get("corsPolicy"))
        .and_then(mesh_cors_policy_from_value)
    {
        // Same fail-closed boundary the DestinationRule path applies: this
        // list is the only thing keeping a namespace-local CORS policy off
        // another tenant's outbound routes, and
        // `virtual_service_cors_policy_exported_to_namespace` interprets it
        // through the shared `export_visibility_admits` evaluator rather than
        // re-validating it. Rejecting HERE keeps a malformed VirtualService a
        // per-resource `FerrumAccepted=False` instead of letting it reach the
        // mesh-config backstop and refuse the whole config.
        //
        // `optional_string_array` (not the lossy `string_array`) for the same
        // reason the DestinationRule path uses it: a non-array `exportTo`, or
        // a non-string entry, would otherwise be silently dropped and the
        // policy would default to Istio's PUBLIC `["*"]` — a fail-open on the
        // one field that bounds the policy's blast radius.
        let export_to = virtual_service_mesh_export_to(object)?;
        for host in &hosts {
            acc.mesh
                .virtual_service_cors_policies
                .push(MeshVirtualServiceCorsPolicy {
                    name: object.metadata.name.clone(),
                    namespace: object.metadata.namespace.clone(),
                    host: host.clone(),
                    export_to: export_to.clone(),
                    cors: mesh_cors.clone(),
                });
        }
    }

    let mut materialized_unconditional_paths: HashSet<Option<String>> = HashSet::new();
    for (index, http) in http_routes.iter().copied().enumerate() {
        // Validate header transforms BEFORE the no-candidate `continue`: an
        // unrepresentable transform must reject the resource wherever it
        // appears, not only on routes that materialize (issue #4304).
        validate_vs_header_transforms(object, http, index)?;
        let route_candidates = route_candidate_paths(http);
        if route_candidates.is_empty() {
            continue;
        }

        // Per-http[] traffic-management actions projected onto every emitted
        // dispatch rule (or, for mirror, attached as a proxy-scoped plugin).
        // Extracted before the backend check because a `redirect` route is
        // valid with NO backend — Istio forbids `route` + `redirect` together.
        let route_rewrite_value = route_rewrite_value(object, http)?;
        let route_redirect_value = route_redirect_value(object, http)?;

        let backends = route_backends(object, http, acc, index)?;
        if backends.is_empty() {
            // A redirect answers the request itself, so a backend-less redirect
            // route is materialized as a proxy whose dispatch rule short-
            // circuits. Any other backend-less route (including a stray mirror
            // with no primary `route`) is skipped as before — there is nothing
            // to forward to.
            if route_redirect_value.is_none() {
                continue;
            }
        };

        let is_redirect_only = backends.is_empty();
        let (backend_host, backend_port, upstream_id, requires_node_waypoint_authz) =
            if is_redirect_only {
                // Redirect-only route: no backend. The dispatch rule omits the
                // destination and the redirect fires before backend dispatch.
                (String::new(), 0, None, false)
            } else if backends.len() == 1 {
                let Some(backend) = backends.into_iter().next() else {
                    continue;
                };
                let requires_node_waypoint_authz =
                    route_backends_require_node_waypoint_authz(std::slice::from_ref(&backend));
                (
                    backend.host,
                    backend.port,
                    None,
                    requires_node_waypoint_authz,
                )
            } else {
                let requires_node_waypoint_authz =
                    route_backends_require_node_waypoint_authz(&backends);
                let upstream_id = super::gateway_api::route_resource_id(
                    "istio-vs-upstream",
                    object,
                    &object.metadata.namespace,
                    &index.to_string(),
                    0,
                );
                upstreams.push(upstream_for_route(
                    upstream_id.clone(),
                    object.metadata.namespace.clone(),
                    backends,
                ));
                (
                    String::new(),
                    0,
                    Some(upstream_id),
                    requires_node_waypoint_authz,
                )
            };

        let retry = route_retry_config(object, http)?;
        let timeout_ms = route_timeout_ms(object, http)?;

        let match_count = route_candidates.len();
        for (match_index, (listen_path, force_terminate_current)) in
            route_candidates.into_iter().enumerate()
        {
            if let Some(path) = listen_path.as_deref() {
                ensure_virtual_service_listen_path_admissible(object, index, match_index, path)?;
            }
            let is_uri_less_catch_all = listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH);
            let mut route_plugins = Vec::new();
            let suffix = if match_count == 1 {
                index.to_string()
            } else {
                format!("{index}-{match_index}")
            };
            let proxy_id = super::gateway_api::route_resource_id(
                "istio-vs",
                object,
                &object.metadata.namespace,
                &suffix,
                super::gateway_api::GATEWAY_API_ROUTE_DERIVED_PLUGIN_ID_PREFIX_LEN,
            );

            // Istio `http[].mirror`: attach a proxy-scoped `request_mirror`
            // plugin. Mirror is a per-route action; making it a route-local
            // plugin means a route that must be collapsed with siblings fails
            // closed (a non-empty `route_plugins` blocks collapse) rather than
            // silently mirroring the siblings' traffic too. This reuses the
            // battle-tested `request_mirror` plugin instead of duplicating its
            // fire-and-forget task plumbing on the dispatch hot path.
            if let Some(mirror_plugin) = route_mirror_plugin(object, http, acc, &proxy_id)? {
                route_plugins.push(mirror_plugin);
            }

            // Istio `http[].corsPolicy`: translate to a proxy-scoped `cors`
            // plugin when the origins are representable — `allowOrigins[]`
            // exact/prefix/regex `StringMatch` (exact projected LITERALLY, regex
            // compiled under explicit bounds) or the legacy `allowOrigin` list.
            // A matcher outside those bounds is left unprojected (warned +
            // reported as a deferred field) rather than silently approximated
            // or widened. Like mirror this is a route-local plugin, so a route
            // that must collapse with siblings fails closed (a non-empty
            // `route_plugins` blocks collapse) — route-local CORS never
            // leaks onto a sibling route.
            if let Some(cors_plugin) = route_cors_plugin(object, http, &proxy_id) {
                route_plugins.push(cors_plugin);
            }

            // Project the VirtualService `http[].fault` (if any) onto every
            // emitted dispatch rule rather than spinning up a separate
            // proxy-scoped `fault_injection` plugin. The per-rule
            // representation collapses cleanly with sibling routes — the
            // historical fail-closed escape hatch (a route-local plugin
            // blocking collapse of a fault-carrying merged route) is no
            // longer needed for fault.
            if let Some(delay) = http
                .get("fault")
                .and_then(route_local_fault_delay_for_rule)
                .filter(|delay| delay.was_clamped())
            {
                let warning = format!(
                    "VirtualService {:?}/{:?} http[{index}].fault.delay.fixedDelay is \"{}\" ms; \
                     clamping to the Ferrum {} ms fault-delay cap",
                    object.metadata.namespace,
                    object.metadata.name,
                    delay.requested_ms,
                    delay.applied_ms,
                );
                tracing::warn!(
                    resource = %sanitize_startup_cause(
                        format!("{:?}", object.metadata.name.to_string()),
                        &[]
                    ),
                    namespace = %sanitize_startup_cause(
                        format!("{:?}", object.metadata.namespace.to_string()),
                        &[]
                    ),
                    http_route_index = index,
                    requested_delay_ms = %sanitize_startup_cause(
                        format!("{:?}", delay.requested_ms.to_string()),
                        &[]
                    ),
                    applied_delay_ms = %sanitize_startup_cause(
                        format!("{:?}", delay.applied_ms.to_string()),
                        &[]
                    ),
                    "{}",
                    sanitize_startup_cause(&warning, &[])
                );
                acc.warnings.push(warning);
            }
            let route_fault_value = http.get("fault").and_then(route_local_fault_value_for_rule);

            let consumes_pending_uri_less = pending_uri_less_route.is_some();
            let overlaps_pending_scoped = pending_scoped_routes
                .iter()
                .any(|(key, _)| listen_paths_overlap_for_route_order(key, &listen_path));
            let dispatch_listen_path = if overlaps_pending_scoped {
                collapsed_listen_path_for_route_order(
                    listen_path.clone(),
                    pending_scoped_routes.iter().filter_map(|(key, _)| {
                        listen_paths_overlap_for_route_order(key, &listen_path).then_some(key)
                    }),
                )
                .or_else(|| listen_path.clone())
            } else {
                listen_path.clone()
            };
            if dispatch_listen_path != listen_path
                && let Some(path) = dispatch_listen_path.as_deref()
            {
                ensure_virtual_service_listen_path_admissible(object, index, match_index, path)?;
            }
            let consumes_pending_scoped = pending_scoped_routes
                .iter()
                .any(|(key, _)| can_collapse_listen_path_into(key, &dispatch_listen_path));

            // Istio evaluates `http[]` in order (first match wins). When an
            // earlier route of this same VirtualService already materialized an
            // unconditional proxy on this exact `listen_path`, a later route on
            // the same `listen_path` is unreachable and must not emit a
            // duplicate proxy that data planes would reject for overlapping
            // `host+listen_path`.
            if materialized_unconditional_paths.contains(&dispatch_listen_path) {
                continue;
            }

            let (current_route_rules, has_uri_only_match) = mesh_route_dispatch_rules_for_proxy(
                http,
                dispatch_listen_path.as_deref(),
                MeshRouteDispatchDestination {
                    backend_host: backend_host.as_str(),
                    backend_port,
                    upstream_id: upstream_id.as_deref(),
                    requires_node_waypoint_authz,
                },
                MeshRouteDispatchPolicy {
                    timeout_ms,
                    timeout_disabled: timeout_ms.is_none(),
                    retry: retry.as_ref(),
                    retry_disabled: retry.is_none(),
                    fault: route_fault_value.as_ref(),
                    rewrite: route_rewrite_value.as_ref(),
                    redirect: route_redirect_value.as_ref(),
                },
            );

            // A redirect-only proxy never dials its default backend (the
            // dispatch plugin short-circuits), but ConfigSync data planes
            // require every Proxy without `upstream_id` to carry a non-empty
            // `backend_host` and non-zero `backend_port`. Use the unreachable
            // RFC 2606 `.invalid.` placeholder while leaving the dispatch rule
            // destination-less.
            let (proxy_backend_host, proxy_backend_port) = if is_redirect_only {
                (
                    VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST.to_string(),
                    VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_PORT,
                )
            } else {
                (backend_host.clone(), backend_port)
            };
            let mut proxy = proxy_for_route(RouteProxySpec {
                id: proxy_id,
                namespace: object.metadata.namespace.clone(),
                hosts: hosts.clone(),
                listen_path: dispatch_listen_path.clone(),
                strip_listen_path: false,
                preserve_host_header: false,
                backend_host: proxy_backend_host,
                backend_port: proxy_backend_port,
                upstream_id: upstream_id.clone(),
                backend_scheme: BackendScheme::Http,
                listen_port: None,
                retry: retry.clone(),
                backend_read_timeout_ms: timeout_ms,
            });

            // `mesh_route_dispatch` candidates whose every in-scope match entry
            // is guarded by method/header/queryParam predicates cannot stand as
            // independent proxies when a later route has the same listen_path:
            // a predicate miss must fall through to the later route, but Ferrum's
            // hot router selects exactly one proxy. Stash those guarded rules and
            // prepend them to the later materialized proxy. URI-less guarded
            // rules are stashed globally and decorate every later concrete route;
            // a synthetic `~.*` catch-all is emitted at the end for paths no later
            // route handles.
            let current_route_has_rules = !current_route_rules.is_empty();
            let guarded_route =
                force_terminate_current || (current_route_has_rules && !has_uri_only_match);
            let has_later_same_path = guarded_route
                && !is_uri_less_catch_all
                && http_routes.iter().skip(index + 1).any(|later| {
                    route_candidate_paths(later).iter().any(|(later_path, _)| {
                        listen_paths_overlap_for_route_order(&dispatch_listen_path, later_path)
                    })
                });
            let has_later_any_path = is_uri_less_catch_all
                && http_routes
                    .iter()
                    .skip(index + 1)
                    .any(|later| !route_candidate_paths(later).is_empty());
            let collapse_required = has_later_same_path
                || consumes_pending_scoped
                || (is_uri_less_catch_all
                    && (has_later_any_path || pending_uri_less_route.is_some()));
            // Any route-local plugin (mirror, CORS) is policy that cannot be
            // collapsed with sibling routes without leaking onto them.
            if !route_plugins.is_empty()
                && (consumes_pending_uri_less
                    || overlaps_pending_scoped
                    || (guarded_route && collapse_required))
            {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService HTTP route {index} uses a route-local plugin (e.g. traffic mirror) on a route that must be merged with another route; Ferrum cannot apply that proxy-scoped plugin per mesh_route_dispatch rule"
                    ),
                ));
            }

            if guarded_route && (is_uri_less_catch_all || has_later_same_path) {
                if is_uri_less_catch_all {
                    if let Some(bucket) = pending_uri_less_route.as_mut() {
                        bucket.proxy = proxy;
                        bucket.route_plugins = route_plugins;
                        bucket.rules.extend(current_route_rules);
                        bucket.is_uri_less_catch_all = true;
                        bucket.force_terminate |= force_terminate_current;
                    } else {
                        pending_uri_less_route = Some(PendingRouteDispatch {
                            proxy,
                            route_plugins,
                            rules: current_route_rules,
                            is_uri_less_catch_all: true,
                            force_terminate: force_terminate_current,
                        });
                    }
                } else {
                    stash_pending_route_dispatch(
                        &mut pending_scoped_routes,
                        dispatch_listen_path.clone(),
                        proxy,
                        route_plugins,
                        current_route_rules,
                        false,
                        force_terminate_current,
                    );
                }
                continue;
            }

            let mut dispatch_rules = Vec::new();
            let mut force_terminate = force_terminate_current;
            if let Some(bucket) = pending_uri_less_route.as_ref() {
                dispatch_rules.extend(bucket.rules.iter().cloned());
                force_terminate |= bucket.force_terminate;
            }
            for (bucket_path, bucket) in pending_scoped_routes.iter().filter(|(key, _)| {
                listen_paths_overlap_for_route_order(key, &listen_path)
                    && !can_collapse_listen_path_into(key, &dispatch_listen_path)
            }) {
                let mut rules = bucket.rules.clone();
                add_uri_guard_to_collapsed_rules(&mut rules, bucket_path, &dispatch_listen_path);
                dispatch_rules.extend(rules);
                force_terminate |= bucket.force_terminate;
            }
            let scoped_buckets = take_collapsible_pending_route_dispatches(
                &mut pending_scoped_routes,
                &dispatch_listen_path,
            );
            if !scoped_buckets.is_empty() {
                proxy.listen_path = dispatch_listen_path.clone();
            }
            for (bucket_path, bucket) in scoped_buckets {
                let mut rules = bucket.rules;
                add_uri_guard_to_collapsed_rules(&mut rules, &bucket_path, &dispatch_listen_path);
                dispatch_rules.extend(rules);
                force_terminate |= bucket.force_terminate;
            }

            dispatch_rules.extend(current_route_rules);
            let reject_unmatched = guarded_route && !force_terminate;

            materialize_route_candidate(
                object,
                &mut proxies,
                &mut plugins,
                &mut deferred_uri_less_proxies,
                &mut deferred_uri_less_plugins,
                proxy,
                route_plugins,
                dispatch_rules,
                reject_unmatched,
                is_uri_less_catch_all,
                force_terminate,
            )?;
            if !reject_unmatched {
                materialized_unconditional_paths.insert(dispatch_listen_path);
            }
        }
    }

    for (_, bucket) in pending_scoped_routes {
        materialize_route_candidate(
            object,
            &mut proxies,
            &mut plugins,
            &mut deferred_uri_less_proxies,
            &mut deferred_uri_less_plugins,
            bucket.proxy,
            bucket.route_plugins,
            bucket.rules,
            true,
            bucket.is_uri_less_catch_all,
            bucket.force_terminate,
        )?;
    }
    if let Some(bucket) = pending_uri_less_route {
        materialize_route_candidate(
            object,
            &mut proxies,
            &mut plugins,
            &mut deferred_uri_less_proxies,
            &mut deferred_uri_less_plugins,
            bucket.proxy,
            bucket.route_plugins,
            bucket.rules,
            true,
            true,
            bucket.force_terminate,
        )?;
    }

    plugins.extend(deferred_uri_less_plugins);
    proxies.extend(deferred_uri_less_proxies);

    Ok((proxies, upstreams, plugins))
}

fn route_candidate_paths(http: &Value) -> Vec<(Option<String>, bool)> {
    let supported_paths = match_paths(http);
    let mut seen_paths: HashSet<Option<String>> = HashSet::with_capacity(supported_paths.len());
    let mut candidates = Vec::with_capacity(supported_paths.len());
    for path in supported_paths {
        seen_paths.insert(path.clone());
        candidates.push((path, false));
    }

    for path in unsupported_match_paths(http) {
        if seen_paths.insert(path.clone()) {
            candidates.push((path, true));
        } else if let Some((_, force_terminate)) = candidates
            .iter_mut()
            .find(|(candidate_path, _)| candidate_path == &path)
        {
            *force_terminate = true;
        }
    }

    candidates
}

fn match_paths(http: &Value) -> Vec<Option<String>> {
    let Some(matches) = http.get("match").and_then(Value::as_array) else {
        return vec![Some("/".to_string())];
    };
    if matches.is_empty() {
        return vec![Some("/".to_string())];
    }

    let mut seen_paths: HashSet<Option<String>> = HashSet::new();
    let mut paths: Vec<Option<String>> = matches
        .iter()
        // Istio forbids empty HTTPMatchRequest blocks; URI-less entries depend on
        // unsupported predicates such as headers/method/queryParams, so do not
        // broaden them into Ferrum catch-all routes.
        .filter(|m| !mesh_route_dispatch_has_unsupported_predicate(m))
        // `entry_listen_path` widens to a case-insensitive regex listen_path
        // when `ignoreUriCase: true` is set on the entry; for the default
        // case-sensitive shape it returns the same value as `path_match`.
        // Going through this shared helper keeps proxy materialization and
        // dispatch-rule scoping in lock-step (T1-B.5).
        .filter_map(|m| entry_listen_path(m).map(Some))
        .filter(|listen_path| seen_paths.insert(listen_path.clone()))
        .collect();

    // Materialize a regex catch-all listen_path when at least one match entry
    // has NO URI predicate but DOES carry a fully-supported non-URI predicate
    // (`method.exact`, `headers.X.exact`, `queryParams.X.exact`).
    // Without this, an `http.match[]` consisting only of header/method/
    // queryParam predicates produces no listen_path → no proxy → the
    // operator's predicates are silently dropped and traffic that should
    // have been routed by header is unroutable. The mesh_route_dispatch
    // plugin scopes match entries to the listen_path it's installed on,
    // so any URI-bearing siblings stay on their own proxy and do not
    // bleed onto the catch-all. The synthetic path is regex (`~.*`) rather
    // than prefix `/` so Ferrum's prefix-before-regex router does not let
    // a URI-less sibling shadow real prefix URI routes. The translator
    // defers these catch-all proxies until after all URI-derived proxies so
    // they also do not shadow later regex URI routes.
    if !seen_paths.contains(&Some(URI_LESS_MATCH_LISTEN_PATH.to_string()))
        && matches
            .iter()
            .any(|m| m.get("uri").is_none() && mesh_route_dispatch_can_emit_rule(m))
    {
        paths.push(Some(URI_LESS_MATCH_LISTEN_PATH.to_string()));
    }

    paths
}

fn unsupported_match_paths(http: &Value) -> Vec<Option<String>> {
    let Some(matches) = http.get("match").and_then(Value::as_array) else {
        return Vec::new();
    };
    if matches.is_empty() {
        return Vec::new();
    }

    let mut seen_paths: HashSet<Option<String>> = HashSet::new();
    let mut paths = Vec::new();
    for entry in matches
        .iter()
        .filter(|entry| mesh_route_dispatch_has_unsupported_predicate(entry))
    {
        // T1-B.5: `ignoreUriCase: true` is no longer classified as
        // unsupported, so the dedicated broadening branch is gone. Any
        // remaining unsupported entry stays scoped to its URI when one
        // is present; URI-less unsupported entries fail closed on the
        // synthetic catch-all proxy. A non-bool `ignoreUriCase` value
        // (operator misconfiguration that escapes CRD validation) keeps
        // failing closed via `mesh_route_dispatch_has_unsupported_predicate`,
        // and `entry_listen_path` will simply ignore the malformed flag
        // and produce the case-sensitive listen_path — the request
        // termination plugin still applies on that scoped proxy.
        let listen_path = entry_listen_path(entry)
            .map(Some)
            .unwrap_or_else(|| Some(URI_LESS_MATCH_LISTEN_PATH.to_string()));
        if seen_paths.insert(listen_path.clone()) {
            paths.push(listen_path);
        }
    }

    paths
}

/// Whether an `http[]` route names a DestinationRule subset on any of its
/// destinations (issue #7862).
///
/// Ferrum does not select a subset from an HTTP route: every destination
/// resolves to the whole Service, so a subset split or a header match to a
/// subset is served by all of the Service's endpoints. The translator warns
/// and the status writer reports the field in `deferred_fields` from this one
/// predicate, so the omission is never silent.
pub(crate) fn virtual_service_route_subset_is_deferred(http: &Value) -> bool {
    http.get("route")
        .and_then(Value::as_array)
        .is_some_and(|routes| {
            routes.iter().any(|route| {
                route
                    .get("destination")
                    .and_then(|destination| destination.get("subset"))
                    .is_some_and(|subset| !subset.is_null())
            })
        })
}

fn route_backends(
    object: &K8sObject,
    http: &Value,
    acc: &mut K8sAccumulator,
    route_index: usize,
) -> Result<Vec<RouteBackend>, K8sTranslateError> {
    if virtual_service_route_subset_is_deferred(http) {
        // Reported in `deferred_fields` by the status writer.
        crate::warn_sampled!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", object.metadata.namespace.to_string()),
                &[]
            ),
            name = %sanitize_startup_cause(format!("{:?}", object.metadata.name.to_string()), &[]),
            "VirtualService http[].route[].destination.subset is not translated; the route is \
             served by every endpoint of the destination Service, not only the subset's"
        );
    }
    let mut backends = Vec::new();
    let routes: Vec<_> = http
        .get("route")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let preserve_single_destination = routes.len() == 1;
    let binds_mesh = virtual_service_binds_mesh(object);
    let mut skipped_zero = 0usize;
    for route in routes {
        let weight = route_weight(object, route)?;
        // `HTTPRouteDestination.destination` is required in Istio. Refuse a
        // missing one even on a zero-weight leg, like the L4 path, instead of
        // silently dropping that share of the split.
        let Some(destination) = route.get("destination") else {
            return Err(invalid_resource(
                object,
                "VirtualService http[].route[] requires a destination",
            ));
        };
        if weight == 0 && !preserve_single_destination {
            skipped_zero += 1;
            continue;
        }
        let Some(host) = string_field(destination, "host") else {
            return Err(invalid_resource(
                object,
                "VirtualService route.destination.host is required",
            ));
        };
        let port = resolve_destination_port(object, destination, host, acc)?.unwrap_or(80);
        // An absolute two-label name (`httpbin.org.`) is external, whatever
        // Service its relative spelling would name (issue #7499).
        let absolute_two_label = {
            let trimmed = host.trim();
            trimmed.ends_with('.') && trimmed.trim_end_matches('.').matches('.').count() == 1
        };
        // The Service identity is parsed the way cross-namespace admission
        // parses it (review F7, round 5): host folded and stripped of its root
        // dot, cluster domain normalized like the data plane's.
        let normalized_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let cluster_domain = normalized_mesh_cluster_domain(&acc.options.cluster_domain);
        let service_identity = service_host_components(
            &normalized_host,
            &object.metadata.namespace,
            &cluster_domain,
        )
        .filter(|_| !absolute_two_label)
        .and_then(|(svc, ns)| {
            acc.service_port_exists(ns, svc, port)
                .then(|| (ns.to_string(), svc.to_string(), port))
        });
        if backends.len() >= MAX_TARGETS_PER_UPSTREAM {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService http[{route_index}].route has more than \
                     {MAX_TARGETS_PER_UPSTREAM} active destinations; at most \
                     {MAX_TARGETS_PER_UPSTREAM} targets per upstream are allowed"
                ),
            ));
        }
        // Only a mesh-bound VirtualService needs a grant to leave its
        // namespace; its gateway leg dials the same Service (issue #7499).
        if binds_mesh
            && let Some(service) =
                virtual_service_cross_namespace_service(acc, host, &object.metadata.namespace)
        {
            acc.record_granted_backends(
                object,
                super::backend_ref::BackendKind::Service,
                &service.namespace,
                &service.name,
                [(host, port)],
            );
        }
        backends.push(RouteBackend {
            host: host.to_string(),
            port,
            weight,
            service_namespace: service_identity
                .as_ref()
                .map(|(namespace, _, _)| namespace.clone()),
            service_name: service_identity
                .as_ref()
                .map(|(_, service, _)| service.clone()),
            service_port: service_identity.map(|(_, _, port)| port),
        });
    }
    if skipped_zero > 0 {
        if backends.is_empty() {
            acc.warnings.push(format!(
                "VirtualService {:?} HTTP route {} has only zero-weight split destinations; no \
                 proxy was materialized",
                object.metadata.name, route_index
            ));
        } else {
            acc.warnings.push(format!(
                "VirtualService {:?} HTTP route {} skipped {} zero-weight split destination(s)",
                object.metadata.name, route_index, skipped_zero
            ));
        }
    }
    Ok(backends)
}

/// Resolve `destination.port` to a numeric port. Accepts either
/// `port.number` (integer) or `port.name` (string), with the latter looked
/// up against the `Service.spec.ports[].name` index built in the
/// translator pre-pass. Hosts that point at a service outside the loaded
/// namespace set (cluster-external hosts, foreign namespaces) and lack a
/// numeric port fall back to the caller's default — matching today's
/// behavior of "no port specified".
fn resolve_destination_port(
    object: &K8sObject,
    destination: &Value,
    host: &str,
    acc: &K8sAccumulator,
) -> Result<Option<u16>, K8sTranslateError> {
    let Some(port_value) = destination.get("port") else {
        return Ok(None);
    };
    if let Some(numeric) = port_value.get("number") {
        return optional_port_field(object, Some(numeric), "route.destination.port.number");
    }
    let Some(name) = string_field(port_value, "name") else {
        return Ok(None);
    };
    // Review F7 (round 5): resolve the Service the way cross-namespace
    // admission does (host folded, cluster domain normalized like the data
    // plane's, and an absolute two-label name like `ratings.other.` treated as
    // external rather than a Service), so a host admission accepted never
    // fails here on case or a trailing dot and an external two-label host
    // never resolves a Kubernetes Service's named port.
    let cluster_domain = normalized_mesh_cluster_domain(&acc.options.cluster_domain);
    let trimmed_host = host.trim();
    let normalized_host = trimmed_host.trim_end_matches('.').to_ascii_lowercase();
    let is_absolute_two_label =
        trimmed_host.ends_with('.') && normalized_host.split('.').count() == 2;
    let Some((svc, ns)) = (!is_absolute_two_label)
        .then(|| {
            service_host_components(
                &normalized_host,
                &object.metadata.namespace,
                &cluster_domain,
            )
        })
        .flatten()
    else {
        return Err(invalid_resource(
            object,
            format!(
                "VirtualService route.destination.host {:?} is not a recognized in-cluster \
                 service form; \
                 port.name resolution only supports <svc>, <svc>.<ns> (relative; no trailing dot), \
                 <svc>.<ns>.svc, or <svc>.<ns>.svc.{:?} (optional trailing dot on single-label \
                 and .svc forms)",
                host, cluster_domain
            ),
        ));
    };
    match acc.lookup_service_port(ns, svc, name) {
        Some(port) => Ok(Some(port)),
        None => Err(invalid_resource(
            object,
            format!(
                "VirtualService route.destination.port.name {:?} did not match any port on \
                 Service {:?}/{:?}",
                name, ns, svc
            ),
        )),
    }
}

/// Parse an Istio destination host into `(service_name, namespace)` as borrowed
/// slices of either `host` or `default_namespace` — no allocation.
///
/// Accepted shapes (all may carry an optional trailing `.` root anchor):
///   - `<svc>` — short form; inherits the caller's default namespace
///   - `<svc>.<ns>` — two-label form
///   - `<svc>.<ns>.svc` — three-label form (final label MUST be `svc`)
///   - `<svc>.<ns>.svc.<cluster_domain>` — FQDN form (cluster_domain is
///     configurable via `FERRUM_K8S_CLUSTER_DOMAIN`, default `cluster.local`)
///
/// Any other shape — including external hosts (`api.example.com`), foreign
/// FQDNs (`foo.bar.tld.invalid`), partial suffixes (`<svc>.<ns>.cluster.local`,
/// `<svc>.<ns>.svc.cluster`), or hosts whose FQDN suffix doesn't match the
/// configured cluster domain — returns `None`. Empty labels (leading/trailing
/// dots that aren't the root anchor, consecutive dots) are also rejected.
/// Callers MUST treat `None` as "this host is not a Kubernetes service
/// reference" and surface a clear error instead of attempting a service lookup.
pub(crate) fn service_host_components<'a>(
    host: &'a str,
    default_namespace: &'a str,
    cluster_domain: &str,
) -> Option<(&'a str, &'a str)> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    // Reject empty strings, leading/trailing dots, and consecutive dots in one
    // pass over the borrowed slice — avoids the Vec<&str> allocation the old
    // `split('.').collect()` + `any(empty)` shape required.
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return None;
    }
    // Limit to four splits: <svc>.<ns>.svc.<domain-rest>. The fourth split
    // captures the entire cluster-domain suffix verbatim so we can compare it
    // against `cluster_domain` with `eq_ignore_ascii_case` and no `join(".")`.
    let mut labels = trimmed.splitn(4, '.');
    let svc = labels.next()?;
    let Some(ns) = labels.next() else {
        return Some((svc, default_namespace));
    };
    let Some(third) = labels.next() else {
        return Some((svc, ns));
    };
    if third != "svc" {
        return None;
    }
    let Some(domain) = labels.next() else {
        return Some((svc, ns));
    };
    if domain.eq_ignore_ascii_case(cluster_domain) {
        Some((svc, ns))
    } else {
        None
    }
}

fn route_weight(object: &K8sObject, route: &Value) -> Result<u32, K8sTranslateError> {
    optional_target_weight_field(object, route, "VirtualService route.weight", 0)
}

/// `HTTPRetry.retryOn` policies Istio's validation admits that Ferrum does not
/// enforce. They are reported in `deferred_fields` rather than refused, because
/// the resource is valid Istio; the enforced retry policy is built from the
/// remaining tokens.
const UNENFORCED_RETRY_ON_POLICIES: &[&str] = &[
    "retriable-4xx",
    "retriable-headers",
    "envoy-ratelimited",
    "reset-before-request",
    "http3-post-connect-failure",
    "cancelled",
    "deadline-exceeded",
    "internal",
    "resource-exhausted",
    "unavailable",
];

/// `HTTPRetry` fields Ferrum parses past without enforcing, with the
/// `deferred_fields` text the Istio status writer reports for each.
const UNENFORCED_RETRY_FIELDS: &[(&str, &str)] = &[
    (
        "perTryTimeout",
        "http[].retries.perTryTimeout (not enforced; the route-level timeout bounds the \
         backend read)",
    ),
    (
        "retryRemoteLocalities",
        "http[].retries.retryRemoteLocalities (not enforced)",
    ),
    (
        "backoff",
        "http[].retries.backoff (not enforced; Ferrum's default retry backoff applies)",
    ),
    (
        "retryIgnorePreviousHosts",
        "http[].retries.retryIgnorePreviousHosts (not enforced; Ferrum's own retry target \
         rotation applies)",
    ),
];

/// How Ferrum treats one `retryOn` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryOnToken {
    /// Enforced by the emitted [`RetryConfig`].
    Enforced,
    /// Valid Istio policy Ferrum does not enforce (see
    /// [`UNENFORCED_RETRY_ON_POLICIES`]).
    Unenforced,
    /// Neither an Istio retry policy nor an HTTP status code; Istio's own
    /// validation refuses it.
    Invalid,
}

fn classify_retry_on_token(token: &str) -> RetryOnToken {
    match token {
        "5xx"
        | "gateway-error"
        | "connect-failure"
        | "reset"
        | "refused-stream"
        | "retriable-status-codes" => RetryOnToken::Enforced,
        _ if UNENFORCED_RETRY_ON_POLICIES.contains(&token) => RetryOnToken::Unenforced,
        _ if token.bytes().all(|byte| byte.is_ascii_digit())
            && token
                .parse::<u16>()
                .is_ok_and(|code| (100..=599).contains(&code)) =>
        {
            RetryOnToken::Enforced
        }
        _ => RetryOnToken::Invalid,
    }
}

fn retry_on_tokens(retries: &Value) -> impl Iterator<Item = &str> {
    string_field(retries, "retryOn")
        .into_iter()
        .flat_map(|retry_on| retry_on.split(','))
        .map(str::trim)
}

/// `deferred_fields` entries for one VirtualService `http[].retries` block:
/// Istio-valid retry settings the translator accepts but does not enforce.
/// Shared with `istio_status` so the report cannot diverge from translation.
pub(crate) fn virtual_service_retry_deferred_fields(retries: &Value) -> Vec<&'static str> {
    let mut deferred = Vec::new();
    if retry_on_tokens(retries)
        .any(|token| classify_retry_on_token(token) == RetryOnToken::Unenforced)
    {
        deferred.push(
            "http[].retries.retryOn policies Ferrum does not enforce (retriable-4xx, \
             retriable-headers, envoy-ratelimited, reset-before-request, \
             http3-post-connect-failure, gRPC status policies)",
        );
    }
    for (field, description) in UNENFORCED_RETRY_FIELDS {
        if retries.get(*field).is_some_and(|value| !value.is_null()) {
            deferred.push(*description);
        }
    }
    deferred
}

/// Extract Istio VirtualService `http[].retries` into a Ferrum [`RetryConfig`].
///
/// Maps:
///   - `retries.attempts` -> `max_retries`
///   - `retries.retryOn` -> `retryable_status_codes` (from `5xx`, `gateway-error`,
///     or bare numeric codes) and `retry_on_connect_failure` (from `connect-failure`,
///     `reset`, `refused-stream`)
///
/// Envoy also applies `5xx` and `gateway-error` when the upstream does not
/// respond. Here they leave `retry_on_connect_failure` off: it makes the gateway
/// collect the whole upload before dispatch, which would stall a bidirectional
/// gRPC stream on a route that only asked for status-code retries.
///
/// A `retryOn` token that is neither an Istio retry policy nor an HTTP status
/// code (`100..=599`) refuses the resource, as Istio's validation does; Istio
/// policies Ferrum does not enforce are reported via
/// [`virtual_service_retry_deferred_fields`].
///
/// Returns `None` when no `retries` block is present or when `attempts` is zero.
fn route_retry_config(
    object: &K8sObject,
    http: &Value,
) -> Result<Option<RetryConfig>, K8sTranslateError> {
    let Some(retries) = http.get("retries") else {
        return Ok(None);
    };
    if retry_on_tokens(retries).any(|token| classify_retry_on_token(token) == RetryOnToken::Invalid)
    {
        return Err(invalid_resource(
            object,
            "VirtualService http[].retries.retryOn contains a value that is neither an Istio \
             retry policy nor an HTTP status code (100-599)",
        ));
    }
    let attempts = retries.get("attempts").and_then(Value::as_u64).unwrap_or(0);
    if attempts == 0 {
        return Ok(None);
    }

    let mut retry = RetryConfig {
        max_retries: attempts.min(u64::from(MAX_RETRIES)) as u32,
        ..RetryConfig::default()
    };

    if string_field(retries, "retryOn").is_some() {
        let mut status_codes = Vec::new();
        let mut connect_failure = false;

        for token in retry_on_tokens(retries) {
            match token {
                "5xx" => {
                    status_codes.extend(500..=599);
                }
                "retriable-status-codes" => {
                    status_codes.extend(retriable_status_codes(retries));
                }
                "connect-failure" | "reset" | "refused-stream" => {
                    connect_failure = true;
                }
                "gateway-error" => {
                    status_codes.extend_from_slice(&[502, 503, 504]);
                }
                other => {
                    if let Ok(code @ 100..=599) = other.parse::<u16>() {
                        status_codes.push(code);
                    }
                }
            }
        }

        status_codes.sort_unstable();
        status_codes.dedup();
        if !status_codes.is_empty() {
            retry.retryable_status_codes = status_codes;
        }
        retry.retry_on_connect_failure = connect_failure;
    }

    Ok(Some(retry))
}

fn retriable_status_codes(retries: &Value) -> impl Iterator<Item = u16> + '_ {
    retries
        .get("retriableStatusCodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .filter(|code| (100..=599).contains(code))
        .map(|code| code as u16)
}

/// `http[].timeout`, clamped to `MAX_TIMEOUT_MS`. An absent timeout leaves the
/// route timeout disabled (Istio's default); a present value that is not a
/// valid Istio duration is refused, because treating it as absent would turn a
/// typo into a disabled route timeout while reporting the resource Accepted.
fn route_timeout_ms(object: &K8sObject, http: &Value) -> Result<Option<u64>, K8sTranslateError> {
    let Some(raw) = http.get("timeout").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let ms = raw
        .as_str()
        .and_then(parse_istio_duration_ms)
        .ok_or_else(|| {
            invalid_resource(
                object,
                "VirtualService http[].timeout is not a valid Istio duration",
            )
        })?;
    Ok(Some(ms.min(MAX_TIMEOUT_MS)))
}

/// Project an Istio `VirtualService.http[].rewrite` block into the per-rule
/// `RouteRewriteConfig` JSON shape consumed by `mesh_route_dispatch`.
///
/// Maps `rewrite.uri` -> `uri` and `rewrite.authority` -> `authority`. An Istio
/// `headers.request.set` entry for `Host` / `:authority` uses the same typed
/// authority projection when no explicit `rewrite.authority` is present; it is
/// removed from the generic transformer rule list. The
/// `match_prefix` field is filled per emitted rule by
/// `mesh_route_dispatch_rules_for_proxy` from each match entry's URI prefix —
/// it is NOT derived here. Returns `None` when neither field is present so a
/// `rewrite: {}` block does not emit an inert action.
fn route_rewrite_value(
    object: &K8sObject,
    http: &Value,
) -> Result<Option<Value>, K8sTranslateError> {
    let rewrite = http.get("rewrite").and_then(Value::as_object);
    let mut out = serde_json::Map::new();
    if let Some(uri) = rewrite
        .and_then(|value| value.get("uri"))
        .and_then(Value::as_str)
        && !uri.is_empty()
    {
        // The dispatch plugin refuses a relative, query-bearing or
        // non-canonical rewrite path at construction; refusing it here keeps
        // the failure scoped to this VirtualService.
        if let Some(reason) = crate::plugins::mesh_route_dispatch::rewrite_uri_operand_error(uri) {
            return Err(invalid_resource(
                object,
                format!("VirtualService http[].rewrite.uri {reason}"),
            ));
        }
        out.insert("uri".to_string(), Value::String(uri.to_string()));
    }
    let authority = rewrite
        .and_then(|value| value.get("authority"))
        .and_then(Value::as_str)
        .filter(|authority| !authority.is_empty())
        .or_else(|| route_request_header_authority(http));
    if let Some(authority) = authority
        && !authority.is_empty()
    {
        // The dispatch plugin writes this verbatim into the forwarded `Host`
        // and refuses a non-`host[:port]` operand at construction; refusing it
        // here keeps the failure scoped to this VirtualService.
        if let Some(reason) =
            crate::plugins::mesh_route_dispatch::route_authority_operand_error(authority)
        {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService http[].rewrite.authority (or headers.request.set host) must be `host` or `host:port`: {reason}"
                ),
            ));
        }
        out.insert(
            "authority".to_string(),
            Value::String(authority.to_string()),
        );
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(Value::Object(out)))
}

fn route_request_header_authority(http: &Value) -> Option<&str> {
    fn from_headers(headers: Option<&Value>) -> Option<&str> {
        headers?
            .get("request")?
            .get("set")?
            .as_object()?
            .iter()
            .find(|(name, _)| is_vs_authority_header(name))
            .and_then(|(_, value)| value.as_str())
    }

    from_headers(http.get("headers")).or_else(|| {
        let destinations = http.get("route")?.as_array()?;
        if destinations.len() != 1 {
            return None;
        }
        from_headers(destinations[0].get("headers"))
    })
}

/// Project an Istio `VirtualService.http[].redirect` block into the per-rule
/// `RouteRedirectConfig` JSON shape consumed by `mesh_route_dispatch`.
///
/// Maps `redirect.uri` -> `uri`, `redirect.authority` -> `authority`,
/// `redirect.scheme` -> `scheme`, `redirect.port` -> `port`,
/// `redirect.derivePort` -> `derive_port`, and `redirect.redirectCode` ->
/// `redirect_code` (default 301). `port` and `derivePort` are mutually
/// exclusive (Istio oneof); invalid or unrepresentable values fail closed with
/// field-specific diagnostics. Returns `None` when the block has no
/// target-changing field so an inert `redirect: {}` does not short-circuit
/// every request with an unchanged Location.
fn route_redirect_value(
    object: &K8sObject,
    http: &Value,
) -> Result<Option<Value>, K8sTranslateError> {
    let Some(redirect) = http.get("redirect").and_then(Value::as_object) else {
        return Ok(None);
    };
    let has_port = redirect.get("port").is_some_and(|v| !v.is_null());
    let has_derive_port = redirect.get("derivePort").is_some_and(|v| !v.is_null());
    if has_port && has_derive_port {
        return Err(invalid_resource(
            object,
            "VirtualService http[].redirect.port and derivePort are mutually exclusive",
        ));
    }

    let mut out = serde_json::Map::new();
    if let Some(uri) = redirect.get("uri").and_then(Value::as_str)
        && !uri.is_empty()
    {
        // Same admission the dispatch plugin applies at construction: a
        // relative, fragment-bearing, or non-canonical URI would compose a
        // corrupted `Location`, so refuse it as this resource's failure.
        if let Some(reason) =
            crate::plugins::mesh_route_dispatch::redirect_uri_operand_error(uri, false)
        {
            return Err(invalid_resource(
                object,
                format!("VirtualService http[].redirect.uri {reason}"),
            ));
        }
        out.insert("uri".to_string(), Value::String(uri.to_string()));
    }
    if let Some(authority) = redirect.get("authority").and_then(Value::as_str)
        && !authority.is_empty()
    {
        if let Some(reason) =
            crate::plugins::mesh_route_dispatch::route_authority_operand_error(authority)
        {
            return Err(invalid_resource(
                object,
                format!(
                    "VirtualService http[].redirect.authority must be `host` or `host:port`: {reason}"
                ),
            ));
        }
        out.insert(
            "authority".to_string(),
            Value::String(authority.to_string()),
        );
    }
    if let Some(scheme) = redirect.get("scheme").and_then(Value::as_str)
        && !scheme.is_empty()
    {
        if !crate::plugins::mesh_route_dispatch::is_redirect_scheme(scheme) {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.scheme must be `http` or `https`",
            ));
        }
        out.insert("scheme".to_string(), Value::String(scheme.to_string()));
    }
    if let Some(port_value) = redirect.get("port").filter(|v| !v.is_null()) {
        let Some(port) = port_value.as_u64() else {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.port must be an integer in the 1-65535 range",
            ));
        };
        if port == 0 || port > u64::from(u16::MAX) {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.port must be in the 1-65535 range",
            ));
        }
        out.insert("port".to_string(), serde_json::json!(port));
    }
    if has_derive_port {
        let Some(derive) = redirect.get("derivePort").and_then(Value::as_str) else {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.derivePort must be \
                 FROM_PROTOCOL_DEFAULT or FROM_REQUEST_PORT",
            ));
        };
        match derive {
            "FROM_PROTOCOL_DEFAULT" | "FROM_REQUEST_PORT" => {
                out.insert("derive_port".to_string(), Value::String(derive.to_string()));
            }
            other => {
                return Err(invalid_resource(
                    object,
                    format!(
                        "VirtualService http[].redirect.derivePort must be \
                         FROM_PROTOCOL_DEFAULT or FROM_REQUEST_PORT, got {other:?}"
                    ),
                ));
            }
        }
    }
    // `redirectCode` defaults to 301 in Istio. Carry it explicitly only when
    // the operator set a value; the plugin defaults the field otherwise.
    if let Some(code_value) = redirect.get("redirectCode") {
        let Some(code) = code_value.as_u64() else {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.redirectCode must be an integer in the 300-399 range",
            ));
        };
        if !(300..=399).contains(&code) {
            return Err(invalid_resource(
                object,
                "VirtualService http[].redirect.redirectCode must be in the 300-399 range"
                    .to_string(),
            ));
        }
        out.insert("redirect_code".to_string(), serde_json::json!(code));
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(Value::Object(out)))
}

/// Build a proxy-scoped `request_mirror` plugin config for an Istio
/// `VirtualService.http[].mirror` (+ `mirrorPercentage` / legacy
/// `mirrorPercent`). Returns `None` when no `mirror` destination is present.
/// Returns `Err` when the mirror destination is malformed (missing host, or a
/// `port.name` that does not resolve) so the bug is surfaced rather than the
/// mirror silently dropped. A well-formed non-zero mirror to anything but a
/// loopback IP literal returns `None` and is reported in `deferred_fields`
/// ([`virtual_service_route_mirror_is_deferred`]).
fn route_mirror_plugin(
    object: &K8sObject,
    http: &Value,
    acc: &K8sAccumulator,
    proxy_id: &str,
) -> Result<Option<PluginConfig>, K8sTranslateError> {
    if virtual_service_route_mirrors_are_deferred(http) {
        // `http[].mirrors` is never projected; the status writer reports it in
        // `deferred_fields` (`virtual_service_route_mirrors_are_deferred`).
        crate::warn_sampled!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", object.metadata.namespace.to_string()),
                &[]
            ),
            name = %sanitize_startup_cause(format!("{:?}", object.metadata.name.to_string()), &[]),
            "VirtualService http[].mirrors is not translated; no mirror traffic is sent for it"
        );
    }
    let Some(mirror) = http.get("mirror") else {
        return Ok(None);
    };
    let Some(host) = string_field(mirror, "host") else {
        return Err(invalid_resource(
            object,
            "VirtualService http[].mirror.host is required",
        ));
    };
    let port = resolve_destination_port(object, mirror, host, acc)?.unwrap_or(80);

    let percentage = route_mirror_percentage(http);

    // A 0% mirror is a no-op; skip emitting the plugin entirely so the proxy
    // does not carry an inert instance (and the route can still collapse).
    if percentage == 0.0 {
        return Ok(None);
    }

    // GHSA-gcwp-xp94-4pcv: never opt in to cleartext silently. The mirror is
    // a best-effort side effect, so it is omitted (and reported in
    // `deferred_fields`) while the rest of the VirtualService translates.
    if virtual_service_route_mirror_is_deferred(http) {
        crate::warn_sampled!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", object.metadata.namespace.to_string()),
                &[]
            ),
            name = %sanitize_startup_cause(format!("{:?}", object.metadata.name.to_string()), &[]),
            "VirtualService http[].mirror is not translated for a destination other than a \
             loopback IP literal: Ferrum would send the mirror request directly over cleartext \
             HTTP, outside the mesh's mTLS, and a VirtualService cannot express the \
             request_mirror allow_plaintext opt-in; the route is translated without the mirror. \
             Configure a request_mirror plugin with mirror_protocol https instead."
        );
        return Ok(None);
    }

    let now = crate::time_compat::UtcTimestamp::now();
    Ok(Some(PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-mirror-{proxy_id}"),
        plugin_name: "request_mirror".to_string(),
        namespace: object.metadata.namespace.clone(),
        config: serde_json::json!({
            "mirror_host": host,
            "mirror_port": port,
            "percentage": percentage,
        }),
        scope: crate::config::types::PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    }))
}

/// `mirrorPercentage.value` is a float 0-100; the legacy `mirrorPercent` is an
/// integer. Default (neither present) is 100% per Istio.
fn route_mirror_percentage(http: &Value) -> f64 {
    if let Some(value) = http
        .get("mirrorPercentage")
        .and_then(|m| m.get("value"))
        .and_then(Value::as_f64)
    {
        value.clamp(0.0, 100.0)
    } else if let Some(percent) = http.get("mirrorPercent").and_then(Value::as_u64) {
        percent.min(100) as f64
    } else {
        100.0
    }
}

/// Whether an `http[]` route's `mirror` is valid Istio that Ferrum does not
/// project (GHSA-gcwp-xp94-4pcv). Istio carries a mirror over the sidecar's
/// mesh mTLS; Ferrum's `request_mirror` dials the destination directly from
/// the proxy process with the plugin HTTP client (the proxy UID is excluded
/// from capture), so the shadow request, which replays the request body,
/// would travel in cleartext. Cleartext is admitted without an explicit
/// `allow_plaintext` opt-in only to a loopback IP literal, and a
/// VirtualService cannot express that opt-in, so a non-zero mirror to any
/// other destination is omitted rather than silently opted in. Shared by the
/// translator and the status writer's `deferred_fields` so the two never
/// disagree. A mirror without a host is malformed, not deferred.
pub(crate) fn virtual_service_route_mirror_is_deferred(http: &Value) -> bool {
    let Some(host) = http
        .get("mirror")
        .and_then(|mirror| string_field(mirror, "host"))
    else {
        return false;
    };
    route_mirror_percentage(http) != 0.0
        && !crate::plugins::utils::socket_host::is_loopback_ip_literal_host(host.trim())
}

/// Whether an `http[]` route carries Istio's `mirrors[]` list, which Ferrum
/// never projects (only the single `mirror` is translated).
pub(crate) fn virtual_service_route_mirrors_are_deferred(http: &Value) -> bool {
    http.get("mirrors")
        .and_then(Value::as_array)
        .is_some_and(|mirrors| !mirrors.is_empty())
}

fn parse_istio_duration_secs(raw: &str) -> Option<u64> {
    parse_istio_duration_ms(raw).map(|ms| if ms == 0 { 0 } else { ms.div_ceil(1000) })
}

/// Collect a present list of strings from a `corsPolicy` array field while
/// preserving explicit emptiness. Missing and malformed fields return `None`;
/// [`cors_string_arrays_plugin_valid`] distinguishes those cases before any
/// projection occurs.
fn cors_string_array(cors: &Value, key: &str) -> Option<Vec<String>> {
    cors.get(key)
        .and_then(Value::as_array)?
        .iter()
        .map(|value| value.as_str().map(str::to_string))
        .collect()
}

#[derive(Clone, Copy)]
enum IstioUnmatchedPreflights {
    Forward,
    Ignore,
}

fn cors_unmatched_preflights(cors: &Value) -> Result<IstioUnmatchedPreflights, ()> {
    match cors.get("unmatchedPreflights") {
        None => Ok(IstioUnmatchedPreflights::Forward),
        Some(Value::String(value)) if value.eq_ignore_ascii_case("UNSPECIFIED") => {
            Ok(IstioUnmatchedPreflights::Forward)
        }
        Some(Value::String(value)) if value.eq_ignore_ascii_case("FORWARD") => {
            Ok(IstioUnmatchedPreflights::Forward)
        }
        Some(Value::String(value)) if value.eq_ignore_ascii_case("IGNORE") => {
            Ok(IstioUnmatchedPreflights::Ignore)
        }
        _ => Err(()),
    }
}

/// Extract CORS allowed origins from an Istio `corsPolicy`, mapped to the
/// `cors` plugin's `allowed_origins` form (a JSON array). Supports the full
/// Istio `allowOrigins[]` `StringMatch` set — `exact` (emitted as
/// `{"exact": ...}`, the plugin's LITERAL matcher), `prefix` (emitted as
/// `{"prefix": ...}`), and `regex` (emitted as `{"regex": ...}`) — plus the
/// legacy `allowOrigin` string list (exact strings, projected through the same
/// literal `{"exact": ...}` matcher). The `cors` plugin matches these the same
/// way Ferrum matches Istio `StringMatch` elsewhere: byte-literal exact,
/// literal prefix, RE2 full match for regex.
///
/// Every exact is emitted as the OBJECT matcher, never as the plugin's
/// plain-string form (issue #3254): the plain-string form is native syntax that
/// canonicalizes the value and reads a leading `*` as wildcard-subdomain
/// syntax, so projecting `*.example.com` or `https://Example.com:443` through
/// it would authorize origins the source never matched. The object matcher
/// preserves the source string byte-for-byte, which is why those shapes are now
/// translatable at all instead of being deferred.
///
/// Returns `None` (policy left unprojected, surfaced as a `deferred_fields`
/// entry by the status writer) when there is no origin list, when the list
/// exceeds the shared matcher-count bound, when any entry is not a single-key
/// `exact`/`prefix`/`regex` `StringMatch` (an unknown or multi-key matcher is
/// fail-closed, not approximated), or when any matcher fails the plugin's own
/// bounded admission (empty/whitespace-only exact, empty prefix, over-budget
/// value, un-compilable or over-complex regex) — so a policy this returns
/// `Some` for is ALWAYS projectable into a valid `cors` plugin config (no
/// translate-then-silently-drop gap). `cors_policy_translatable` and the actual
/// projection both go through here, so the predicate and the emitted config can
/// never disagree on which shapes are representable.
fn cors_allowed_origins(cors: &Value) -> Option<Vec<Value>> {
    if let Some(arr) = cors.get("allowOrigins").and_then(Value::as_array) {
        crate::plugins::cors::validate_origin_matcher_count(arr.len()).ok()?;
        let mut origins = Vec::with_capacity(arr.len());
        for entry in arr {
            origins.push(cors_origin_matcher_value(entry)?);
        }
        (!origins.is_empty()).then_some(origins)
    } else if let Some(arr) = cors.get("allowOrigin").and_then(Value::as_array) {
        // Deprecated Istio field: a plain list of exact origin strings with the
        // SAME literal semantics as the StringMatch `exact` arm — the two forms
        // project into the identical `{"exact": ...}` plugin shape.
        crate::plugins::cors::validate_origin_matcher_count(arr.len()).ok()?;
        let mut origins = Vec::with_capacity(arr.len());
        for entry in arr {
            origins.push(cors_exact_origin_matcher_value(entry.as_str()?)?);
        }
        (!origins.is_empty()).then_some(origins)
    } else {
        None
    }
}

/// Project one Istio exact origin (`allowOrigins[].exact` or a legacy
/// `allowOrigin` list entry) onto the `cors` plugin's LITERAL `{"exact": ...}`
/// matcher, preserving the source string byte-for-byte.
///
/// Exact `*` is Istio's documented allow-all value and is emitted verbatim; the
/// plugin maps that one value to its wildcard policy. Every other value stays a
/// literal — including one that looks like native wildcard syntax
/// (`*.example.com`) and one that is not the canonical browser serialization
/// (`https://Example.com:443`). Returns `None` only for values the plugin
/// itself refuses (empty/whitespace-only, or over the shared byte bound), so
/// the deferred verdict and the emitted config cannot diverge.
fn cors_exact_origin_matcher_value(exact: &str) -> Option<Value> {
    if exact != "*" {
        crate::plugins::cors::validate_literal_exact_origin(exact).ok()?;
    }
    Some(serde_json::json!({ "exact": exact }))
}

/// Map one Istio `allowOrigins[]` `StringMatch` entry to the `cors` plugin's
/// `allowed_origins` entry form. Returns `None` (unrepresentable → policy stays
/// deferred) when the entry is not an object carrying EXACTLY ONE
/// `exact` / `prefix` / `regex` string, or when the matcher fails the plugin's
/// own bounded admission (`plugins::cors::{validate_literal_exact_origin,
/// validate_origin_prefix, compile_origin_regex}` — do not fork).
/// `regex` is compiled here (cold path) purely to gate translatability under
/// the same byte/complexity bounds — the plugin re-compiles it at config time
/// as the runtime matcher; an invalid pattern is never reflected into a header.
fn cors_origin_matcher_value(entry: &Value) -> Option<Value> {
    let obj = entry.as_object()?;
    // Istio `StringMatch` contract: EXACTLY ONE recognized key with a string
    // value, nothing else. A malformed matcher (extra/unknown key, a non-string
    // value, or multiple keys — e.g. `{"prefix":"x","regex":123}`) is NOT
    // representable, so return None and leave the policy DEFERRED (fail-closed)
    // rather than silently dropping the bad key and approximating it. Mirrors
    // `CorsPlugin::parse_origin_matcher` via the shared StringMatch validator, so
    // the translator, the plugin, and the deferred-field status writer agree.
    if !super::string_match_has_exactly_one_supported_operator(entry, &["exact", "prefix", "regex"])
    {
        return None;
    }
    let exact = obj.get("exact").and_then(Value::as_str);
    let prefix = obj.get("prefix").and_then(Value::as_str);
    let regex = obj.get("regex").and_then(Value::as_str);

    match (exact, prefix, regex) {
        (Some(exact), None, None) => cors_exact_origin_matcher_value(exact),
        (None, Some(prefix), None) => {
            crate::plugins::cors::validate_origin_prefix(prefix).ok()?;
            Some(serde_json::json!({ "prefix": prefix }))
        }
        (None, None, Some(regex)) => {
            // Only translatable if it compiles WITHIN the plugin's explicit
            // byte/complexity bounds — otherwise the projected plugin config
            // would fail validation and be silently dropped, defeating the
            // route's CORS policy. Keep it deferred instead.
            crate::plugins::cors::compile_origin_regex(regex).ok()?;
            Some(serde_json::json!({ "regex": regex }))
        }
        _ => None,
    }
}

/// Whether a VirtualService `http[].corsPolicy` can be faithfully translated to
/// a `cors` plugin. Shared by the translator (emit vs. warn-and-skip), the
/// mesh-slice carry, and the Istio status writer (deferred-field reporting) so
/// they never disagree on whether a given policy is projected. A policy is
/// translatable when it has at least one representable origin
/// (`allowOrigins[]` `exact`/`prefix`/`regex` `StringMatch` — `regex` must
/// compile within the shared bounds — or the legacy `allowOrigin` exact list),
/// any `maxAge` parses as a duration, and every
/// `allowMethods`/`allowHeaders`/`exposeHeaders` entry passes the plugin's own
/// method/header-name admission. Credentialed exact `*` is deferred because the
/// native wildcard representation cannot emit the concrete request origin
/// required for credentialed CORS. Credentialed opaque exact `null` and
/// effectively universal prefix/regex matchers are likewise deferred (issue
/// #4269): they would
/// reflect an arbitrary origin with credentials, and plugin construction
/// refuses that combination rather than silently dropping credentials. A
/// malformed/unknown origin matcher, an
/// un-compilable or over-complex `regex`, an over-budget matcher list, or an
/// invalid method/header token likewise makes the policy non-translatable so it
/// is left unprojected (deferred) rather than silently approximated or failing
/// `CorsPlugin` construction after translation. Exact origins are projected
/// LITERALLY (issue #3254), so a wildcard-shaped or non-canonical exact is
/// representable and no longer deferred — it simply keeps the source's literal
/// matching.
pub(crate) fn cors_policy_translatable(cors: &Value) -> bool {
    let allowed_origins = cors_allowed_origins(cors);
    let origins_ok = allowed_origins.is_some();
    let max_age_ok = match cors.get("maxAge") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => parse_istio_duration_secs(s).is_some(),
        _ => false,
    };
    let allow_credentials_ok = matches!(
        cors.get("allowCredentials"),
        None | Some(Value::Null) | Some(Value::Bool(_))
    );
    // Exact `*`, opaque exact `null`, effectively universal prefixes and
    // probe-universal regexes are screened here (issue #4269). A credentialed
    // regex that only fails the host-pinning proof is projected on purpose:
    // `cors` construction refuses it, which refuses the VirtualService instead
    // of publishing a route without CORS ownership. Credentialed
    // exact `*` stays deferred because projecting it would drop credentials;
    // credentialed opaque/universal matcher is refused at construction, so it
    // must be deferred here rather than failing plugin construction later.
    let credentialed_wildcard_ok = !matches!(cors.get("allowCredentials"), Some(Value::Bool(true)))
        || !allowed_origins.as_ref().is_some_and(|origins| {
            origins
                .iter()
                .any(crate::plugins::cors::allowed_origin_entry_is_non_strict)
        });
    origins_ok
        && max_age_ok
        && allow_credentials_ok
        && credentialed_wildcard_ok
        && cors_unmatched_preflights(cors).is_ok()
        && cors_string_arrays_plugin_valid(cors)
}

/// Whether the projected `allowMethods`/`allowHeaders`/`exposeHeaders` lists
/// would be accepted by `CorsPlugin` construction: the plugin rejects padded
/// or empty values, invalid HTTP methods, and invalid
/// header names (shared `plugins::cors::{validate_method,validate_header_name}`
/// admission — do not fork), plus the shared per-list entry bound
/// (`plugins::cors::validate_token_list_count`). `cors_string_array` emits the collected strings
/// verbatim, so a bad token would otherwise fail plugin construction AFTER
/// translation instead of deferring the policy here. An absent list is
/// projected as explicit empty so Istio omission is preserved.
fn cors_string_arrays_plugin_valid(cors: &Value) -> bool {
    fn list_ok(cors: &Value, key: &str, validate: fn(&str, &str) -> Result<(), String>) -> bool {
        match cors.get(key) {
            None => true,
            Some(Value::Array(_)) => cors_string_array(cors, key).is_some_and(|values| {
                crate::plugins::cors::validate_token_list_count(key, values.len()).is_ok()
                    && values.iter().all(|value| {
                        let trimmed = value.trim();
                        !trimmed.is_empty()
                            && trimmed.len() == value.len()
                            && validate(key, value).is_ok()
                    })
            }),
            _ => false,
        }
    }
    list_ok(cors, "allowMethods", crate::plugins::cors::validate_method)
        && list_ok(
            cors,
            "allowHeaders",
            crate::plugins::cors::validate_header_name,
        )
        && list_ok(
            cors,
            "exposeHeaders",
            crate::plugins::cors::validate_header_name,
        )
}

/// Whether ONE `match[]` block applies to sidecars. Istio's
/// `HTTPMatchRequest.gateways` OVERRIDES the top-level `spec.gateways` list:
/// a match carrying `gateways` applies to sidecars iff it names the reserved
/// `mesh` gateway, regardless of the VS-level scope; a match without them
/// inherits `vs_applies_to_sidecars` (the VS-level `spec.gateways` scope).
fn match_entry_applies_to_sidecars(
    predicates: &serde_json::Map<String, Value>,
    vs_applies_to_sidecars: bool,
) -> bool {
    match predicates.get("gateways") {
        None => vs_applies_to_sidecars,
        Some(value) => value
            .as_array()
            .map(|gateways| {
                gateways
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|gateway| gateway == "mesh")
            })
            .unwrap_or(false),
    }
}

/// Whether a VirtualService `http[]` entry is part of the SIDECAR's route
/// table at all: its `match[]` is omitted/empty (inheriting the VS-level
/// scope), or SOME match block applies to sidecars per
/// `match_entry_applies_to_sidecars`. Entries this rejects are invisible to
/// sidecars — they neither donate a CORS policy nor suppress a later one.
fn http_entry_applies_to_sidecars(http: &Value, vs_applies_to_sidecars: bool) -> bool {
    let Some(matches) = http.get("match").and_then(Value::as_array) else {
        return vs_applies_to_sidecars;
    };
    if matches.is_empty() {
        return vs_applies_to_sidecars;
    }
    matches.iter().any(|entry| {
        entry.as_object().is_some_and(|predicates| {
            match_entry_applies_to_sidecars(predicates, vs_applies_to_sidecars)
        })
    })
}

/// Whether a VirtualService `http[]` entry's CORS policy can honestly be
/// applied HOST-WIDE on materialized mesh routes (which are host-routed `/`):
/// its `match[]` is omitted/empty (inheriting `vs_applies_to_sidecars`), or
/// SOME match both applies to sidecars (`match_entry_applies_to_sidecars`)
/// and constrains nothing beyond a catch-all `/` uri prefix (`name` and
/// `ignoreUriCase` are non-scoping metadata). An entry scoped by any other
/// predicate — a narrower uri, `headers`, `port`, `sourceLabels`, `method`,
/// `queryParams`, `withoutHeaders`, … — is route-scoped: promoting its CORS
/// host-wide would enforce it (including disallowed-Origin 403s) on traffic
/// the predicates never matched. Implies `http_entry_applies_to_sidecars`.
fn http_entry_cors_applies_host_wide(http: &Value, vs_applies_to_sidecars: bool) -> bool {
    let Some(matches) = http.get("match").and_then(Value::as_array) else {
        return vs_applies_to_sidecars;
    };
    if matches.is_empty() {
        return vs_applies_to_sidecars;
    }
    matches.iter().any(|entry| {
        let Some(predicates) = entry.as_object() else {
            return false;
        };
        if !match_entry_applies_to_sidecars(predicates, vs_applies_to_sidecars) {
            return false;
        }
        for (key, value) in predicates {
            match key.as_str() {
                // Sidecar applicability already established above.
                "gateways" => {}
                "uri" => {
                    let catch_all = value
                        .get("prefix")
                        .and_then(Value::as_str)
                        .map(|prefix| prefix == "/" || prefix.is_empty())
                        .unwrap_or(false);
                    if !catch_all {
                        return false;
                    }
                }
                // Route-name metadata, not a routing predicate.
                "name" => {}
                // URI-comparison semantics, not a routing predicate: with a
                // catch-all `/` prefix (the only uri this predicate accepts),
                // case-insensitive comparison narrows nothing.
                "ignoreUriCase" => {}
                // Any other predicate is route scoping — fail closed to
                // "not host-wide" for unknown/future predicates too.
                _ => return false,
            }
        }
        true
    })
}

/// Build the mesh-slice-carried CORS policy from a `http[].corsPolicy` value
/// (issue #1973). Returns `None` for a non-translatable policy — the SAME
/// verdict `route_cors_plugin` reaches, because both funnel through
/// `cors_policy_translatable` / `cors_allowed_origins`; a projection-
/// equivalence unit test pins the two emissions against each other.
fn mesh_cors_policy_from_value(cors: &Value) -> Option<MeshCorsPolicy> {
    if !cors_policy_translatable(cors) {
        return None;
    }
    let mut allowed_origins = Vec::new();
    for origin in cors_allowed_origins(cors)? {
        let matcher = match &origin {
            Value::Object(map) => {
                if let Some(exact) = map.get("exact").and_then(Value::as_str) {
                    MeshCorsOriginMatch::Exact(exact.to_string())
                } else if let Some(prefix) = map.get("prefix").and_then(Value::as_str) {
                    MeshCorsOriginMatch::Prefix(prefix.to_string())
                } else {
                    // `cors_allowed_origins` only emits these matcher objects
                    // (every exact as `{"exact": ...}`); anything else is a
                    // translatability bug upstream — stay fail-closed rather
                    // than approximate.
                    let regex = map.get("regex").and_then(Value::as_str)?;
                    MeshCorsOriginMatch::Regex(regex.to_string())
                }
            }
            _ => return None,
        };
        allowed_origins.push(matcher);
    }
    Some(MeshCorsPolicy {
        allowed_origins,
        allowed_methods: cors_string_array(cors, "allowMethods").unwrap_or_default(),
        allowed_headers: cors_string_array(cors, "allowHeaders").unwrap_or_default(),
        exposed_headers: cors_string_array(cors, "exposeHeaders").unwrap_or_default(),
        max_age_seconds: cors
            .get("maxAge")
            .and_then(Value::as_str)
            .and_then(parse_istio_duration_secs),
        allow_credentials: cors.get("allowCredentials").and_then(Value::as_bool),
        unmatched_preflights: match cors.get("unmatchedPreflights") {
            None => None,
            Some(_) => Some(match cors_unmatched_preflights(cors).ok()? {
                IstioUnmatchedPreflights::Forward => {
                    crate::modes::mesh::config::MeshCorsUnmatchedPreflights::Forward
                }
                IstioUnmatchedPreflights::Ignore => {
                    crate::modes::mesh::config::MeshCorsUnmatchedPreflights::Ignore
                }
            }),
        },
    })
}

/// Build a proxy-scoped `cors` plugin for an Istio `VirtualService.http[].corsPolicy`.
/// Returns `None` when there is no `corsPolicy`, or when the policy is not
/// faithfully representable (a malformed/unknown origin matcher, an
/// un-compilable `regex`, or an unparseable `maxAge`) — in that case it is left
/// unprojected (warned, and reported as a deferred field by the status writer)
/// rather than failing the whole VirtualService or silently approximating.
/// `allowOrigins[]` `exact`/`prefix`/`regex` `StringMatch` and the legacy
/// `allowOrigin` exact list are all projected. This reuses the existing `cors`
/// plugin instead of duplicating preflight/header logic, mirroring the
/// `request_mirror` approach for `http[].mirror`.
fn route_cors_plugin(object: &K8sObject, http: &Value, proxy_id: &str) -> Option<PluginConfig> {
    let cors = http.get("corsPolicy")?;
    // `cors_policy_translatable` is the single shared gate; the actual origin
    // projection below goes through the SAME `cors_allowed_origins`, so the
    // predicate and the emitted config can never disagree on representability.
    if !cors_policy_translatable(cors) {
        tracing::warn!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", object.metadata.namespace.to_string()),
                &[]
            ),
            name = %sanitize_startup_cause(format!("{:?}", object.metadata.name.to_string()), &[]),
            "VirtualService http[].corsPolicy is not faithfully translatable (allowOrigins[] \
             must be exact/prefix/regex StringMatch, or the legacy allowOrigin exact list, \
             within the bounded matcher count/size and with a compilable, bounded-complexity \
             regex, plus well-typed methods, headers, credentials, unmatched-preflight mode, \
             and maxAge; credentialed exact '*' / opaque exact 'null' or an \
             effectively universal prefix/regex cannot be represented safely); leaving it \
             unprojected. Configure the `cors` plugin directly."
        );
        return None;
    }
    // Guaranteed non-empty `Some` by `cors_policy_translatable`.
    let origins = cors_allowed_origins(cors).unwrap_or_default();

    let mut config = serde_json::Map::new();
    config.insert("allowed_origins".to_string(), serde_json::json!(origins));
    config.insert(
        "allowed_methods".to_string(),
        serde_json::json!(cors_string_array(cors, "allowMethods").unwrap_or_default()),
    );
    config.insert(
        "allowed_headers".to_string(),
        serde_json::json!(cors_string_array(cors, "allowHeaders").unwrap_or_default()),
    );
    config.insert(
        "exposed_headers".to_string(),
        serde_json::json!(cors_string_array(cors, "exposeHeaders").unwrap_or_default()),
    );
    if let Some(max_age) = cors
        .get("maxAge")
        .and_then(Value::as_str)
        .and_then(parse_istio_duration_secs)
    {
        config.insert("max_age".to_string(), serde_json::json!(max_age));
    }
    if let Some(allow_creds) = cors.get("allowCredentials").and_then(Value::as_bool) {
        config.insert(
            "allow_credentials".to_string(),
            serde_json::json!(allow_creds),
        );
    }
    let unmatched = match cors_unmatched_preflights(cors).ok()? {
        IstioUnmatchedPreflights::Forward => "forward",
        IstioUnmatchedPreflights::Ignore => "ignore",
    };
    config.insert(
        "unmatched_preflights".to_string(),
        serde_json::json!(unmatched),
    );

    let now = crate::time_compat::UtcTimestamp::now();
    Some(PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-cors-{proxy_id}"),
        plugin_name: "cors".to_string(),
        namespace: object.metadata.namespace.clone(),
        config: Value::Object(config),
        scope: crate::config::types::PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    })
}

pub(super) fn path_match(uri: &Value) -> Option<String> {
    if let Some(prefix) = string_field(uri, "prefix") {
        // An empty prefix matches every request path, just like `/`. Proxy
        // validation rejects `listen_path: Some("")`, so project it onto `/`
        // while `mesh_route_dispatch` still reads the raw `uri.prefix` (`""`)
        // for rewrite prefix matching.
        return Some(if prefix.is_empty() {
            "/".to_string()
        } else {
            prefix.to_string()
        });
    }
    if let Some(exact) = string_field(uri, "exact") {
        return Some(exact_path_listen_path(exact));
    }
    string_field(uri, "regex").map(|pattern| format!("~{pattern}"))
}

/// Whether an Istio match entry's `ignoreUriCase: true` changes how its URI
/// is matched.
///
/// The flag has no effect on an empty `exact` / `prefix` operand: there is no
/// letter to fold. An empty prefix matches every path, so the entry is treated
/// exactly like the same entry without the flag. The dispatch plugin refuses an
/// empty `uri` operand, so no predicate is emitted for it either.
pub(super) fn entry_folds_uri_case(entry: &Value) -> bool {
    let flagged = entry
        .get("ignoreUriCase")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    flagged
        && entry.get("uri").is_none_or(|uri| {
            string_field(uri, "prefix")
                .or_else(|| string_field(uri, "exact"))
                .is_none_or(|operand| !operand.is_empty())
        })
}

/// Compute the listen_path that an Istio match entry contributes to.
///
/// For `ignoreUriCase: false` (the default), this returns the same value as
/// [`path_match`] — the existing prefix / exact / regex listen_path
/// representations are case-sensitive by construction.
///
/// For `ignoreUriCase: true` (T1-B.5), widens exact/prefix URI matches to a
/// case-insensitive regex listen_path so the proxy router admits both casings:
///
/// - `prefix: "/Api"`  →  `~(?i:/Api.*)`
/// - `exact: "/Api"`   →  `~(?i:/Api)` (auto-anchored to `^(?i:/Api)$`)
/// - `regex: "<pat>"`  →  `~<pat>` (`ignoreUriCase` is exact/prefix-only
///   in Istio and therefore does not rewrite regex matches)
///
/// Literal exact/prefix operands are regex-escaped before widening. Istio
/// `StringMatch.exact` / `.prefix` are literal strings, so `/v1.0` must not
/// behave like `/v1<any>0` after it moves into Ferrum's regex router tier.
///
/// Both [`match_paths`] and [`mesh_route_dispatch_rules_for_proxy`] route
/// through this helper so the listen_path used at proxy materialization and
/// the listen_path used at dispatch-rule scoping stay in lock-step — without
/// the shared helper, a widened proxy would never get its dispatch rule
/// emitted because the bare `path_match` value (`/Api`) would never equal
/// the widened key (`~(?i:/Api.*)`).
pub(super) fn entry_listen_path(entry: &Value) -> Option<String> {
    let uri = entry.get("uri")?;
    if !entry_folds_uri_case(entry) {
        return path_match(uri);
    }
    if let Some(prefix) = string_field(uri, "prefix") {
        // `prefix` semantics in Istio = "string prefix" (matches `/api`,
        // `/api/foo`, AND `/apixyz`). Ferrum's prefix listen_path has the
        // same semantics, so the case-insensitive regex must end with `.*`
        // to NOT be auto-anchored to `$` (which would degrade prefix to
        // exact). `anchor_regex_pattern` won't re-add a trailing `$` when
        // the pattern already ends with one — `.*` covers both anchoring
        // and the optional path-tail.
        return Some(format!("~(?i:{}.*)", regex::escape(prefix)));
    }
    if let Some(exact) = string_field(uri, "exact") {
        // No trailing `.*` here — the auto-anchoring (`^...$`) gives us
        // exact-equality semantics case-insensitively.
        return Some(format!("~(?i:{})", regex::escape(exact)));
    }
    string_field(uri, "regex").map(|pattern| format!("~{pattern}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LiteralListenPathKind {
    Exact,
    Prefix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LiteralListenPathShape {
    escaped_lower: String,
    kind: LiteralListenPathKind,
    generated_ignore_case: bool,
}

fn generated_ignore_case_listen_path_shape(path: &str) -> Option<(String, LiteralListenPathKind)> {
    let body = path.strip_prefix("~(?i:")?.strip_suffix(')')?;
    if let Some(prefix) = body.strip_suffix(".*") {
        return Some((
            escaped_literal_listen_path_lower(prefix)?,
            LiteralListenPathKind::Prefix,
        ));
    }
    Some((
        escaped_literal_listen_path_lower(body)?,
        LiteralListenPathKind::Exact,
    ))
}

fn escaped_literal_listen_path_lower(pattern: &str) -> Option<String> {
    let mut lowered = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let escaped = chars.next()?;
            if !is_regex_meta_character(escaped) {
                return None;
            }
            lowered.push('\\');
            lowered.push(escaped.to_ascii_lowercase());
        } else {
            if is_regex_meta_character(ch) {
                return None;
            }
            lowered.push(ch.to_ascii_lowercase());
        }
    }
    Some(lowered)
}

fn is_regex_meta_character(ch: char) -> bool {
    matches!(
        ch,
        '\\' | '.'
            | '+'
            | '*'
            | '?'
            | '('
            | ')'
            | '|'
            | '['
            | ']'
            | '{'
            | '}'
            | '^'
            | '$'
            | '#'
            | '&'
            | '-'
            | '~'
    )
}

fn literal_listen_path_shape(path: &str) -> Option<LiteralListenPathShape> {
    if let Some((escaped_lower, kind)) = generated_ignore_case_listen_path_shape(path) {
        return Some(LiteralListenPathShape {
            escaped_lower,
            kind,
            generated_ignore_case: true,
        });
    }
    if let Some(exact) = path.strip_prefix('=') {
        return Some(LiteralListenPathShape {
            escaped_lower: regex::escape(exact).to_ascii_lowercase(),
            kind: LiteralListenPathKind::Exact,
            generated_ignore_case: false,
        });
    }
    if path.starts_with('~') {
        return None;
    }
    Some(LiteralListenPathShape {
        escaped_lower: regex::escape(path).to_ascii_lowercase(),
        kind: LiteralListenPathKind::Prefix,
        generated_ignore_case: false,
    })
}

fn literal_shapes_overlap(left: &LiteralListenPathShape, right: &LiteralListenPathShape) -> bool {
    match (left.kind, right.kind) {
        (LiteralListenPathKind::Exact, LiteralListenPathKind::Exact) => {
            left.escaped_lower == right.escaped_lower
        }
        (LiteralListenPathKind::Prefix, LiteralListenPathKind::Prefix) => {
            left.escaped_lower.starts_with(&right.escaped_lower)
                || right.escaped_lower.starts_with(&left.escaped_lower)
        }
        (LiteralListenPathKind::Prefix, LiteralListenPathKind::Exact) => {
            right.escaped_lower.starts_with(&left.escaped_lower)
        }
        (LiteralListenPathKind::Exact, LiteralListenPathKind::Prefix) => {
            left.escaped_lower.starts_with(&right.escaped_lower)
        }
    }
}

fn literal_shape_contains(
    container: &LiteralListenPathShape,
    candidate: &LiteralListenPathShape,
) -> bool {
    match (container.kind, candidate.kind) {
        (LiteralListenPathKind::Exact, LiteralListenPathKind::Exact) => {
            container.escaped_lower == candidate.escaped_lower
        }
        (LiteralListenPathKind::Exact, LiteralListenPathKind::Prefix) => false,
        (LiteralListenPathKind::Prefix, LiteralListenPathKind::Exact)
        | (LiteralListenPathKind::Prefix, LiteralListenPathKind::Prefix) => candidate
            .escaped_lower
            .starts_with(&container.escaped_lower),
    }
}

pub(super) fn listen_paths_overlap_for_route_order(
    left: &Option<String>,
    right: &Option<String>,
) -> bool {
    if left == right {
        return true;
    }
    let (Some(left), Some(right)) = (left.as_deref(), right.as_deref()) else {
        return false;
    };
    let left_generated = generated_ignore_case_listen_path_shape(left).is_some();
    let right_generated = generated_ignore_case_listen_path_shape(right).is_some();
    if !left_generated && !right_generated {
        return false;
    }
    let Some(left_shape) = literal_listen_path_shape(left) else {
        return false;
    };
    let Some(right_shape) = literal_listen_path_shape(right) else {
        return false;
    };
    literal_shapes_overlap(&left_shape, &right_shape)
}

fn can_collapse_listen_path_into(source: &Option<String>, target: &Option<String>) -> bool {
    if source == target {
        return true;
    }
    let (Some(source), Some(target)) = (source.as_deref(), target.as_deref()) else {
        return false;
    };
    let Some(target_shape) = literal_listen_path_shape(target) else {
        return false;
    };
    if !target_shape.generated_ignore_case {
        return false;
    }
    let Some(source_shape) = literal_listen_path_shape(source) else {
        return false;
    };
    literal_shape_contains(&target_shape, &source_shape)
}

fn generated_prefix_listen_path(shape: &LiteralListenPathShape) -> Option<String> {
    (shape.kind == LiteralListenPathKind::Prefix)
        .then(|| format!("~(?i:{}.*)", shape.escaped_lower))
}

fn collapsed_listen_path_for_route_order<'a>(
    current: Option<String>,
    pending_keys: impl Iterator<Item = &'a Option<String>>,
) -> Option<String> {
    let mut paths = vec![current];
    paths.extend(pending_keys.cloned());
    for candidate in &paths {
        if paths
            .iter()
            .all(|path| can_collapse_listen_path_into(path, candidate))
        {
            return candidate.clone();
        }
    }
    let mut prefix_shapes = paths
        .iter()
        .filter_map(|path| path.as_deref().and_then(literal_listen_path_shape))
        .filter(|shape| shape.kind == LiteralListenPathKind::Prefix)
        .collect::<Vec<_>>();
    prefix_shapes.sort_by_key(|shape| shape.escaped_lower.len());
    for shape in prefix_shapes {
        let Some(candidate) = generated_prefix_listen_path(&shape) else {
            continue;
        };
        if paths
            .iter()
            .all(|path| can_collapse_listen_path_into(path, &Some(candidate.clone())))
        {
            return Some(candidate);
        }
    }
    None
}

fn service_ports(object: &K8sObject) -> Result<Vec<ServicePort>, K8sTranslateError> {
    let mut ports = Vec::new();
    object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .try_for_each(|port| {
            let Some(raw_port) = port.get("number").and_then(Value::as_u64) else {
                return Err(invalid_resource(
                    object,
                    "ServiceEntry ports[].number is required and must be an integer",
                ));
            };
            // Istio ServiceEntry `targetPort` is a numeric container port.
            let target_port = port
                .get("targetPort")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .map(crate::modes::mesh::config::ServiceTargetPort::Number);
            ports.push(ServicePort {
                port: port_from_u64(object, raw_port, "ports[].number")?,
                protocol: app_protocol(string_field(port, "protocol")),
                name: string_field(port, "name").map(ToOwned::to_owned),
                target_port,
            });
            Ok::<(), K8sTranslateError>(())
        })?;
    Ok(ports)
}

fn workload_ports(object: &K8sObject) -> Result<Vec<WorkloadPort>, K8sTranslateError> {
    let mut workload_ports = Vec::new();
    object
        .spec
        .get("ports")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|ports| ports.iter())
        .try_for_each(|(name, port)| {
            let Some(raw_port) = port.as_u64() else {
                return Ok(());
            };
            workload_ports.push(WorkloadPort {
                port: port_from_u64(object, raw_port, "ports")?,
                protocol: AppProtocol::Unknown,
                name: Some(name.clone()),
            });
            Ok::<(), K8sTranslateError>(())
        })?;
    Ok(workload_ports)
}

/// Map an Istio `ServiceEntry` port `protocol` token to an [`AppProtocol`].
///
/// The ServiceEntry port `protocol` field is the L4/L7 transport descriptor (its
/// only protocol field — there is no separate `appProtocol` on a ServiceEntry
/// port), so `protocol: UDP` mirrors the K8s Service L4 mapping
/// (`core::workload_port_protocol`) to `AppProtocol::Udp` rather than the
/// `Unknown` (HTTP-family) catch-all — otherwise a UDP ServiceEntry would still
/// be classified HTTP-family and routed into HTTP/stream materialization. UDP
/// takes the datagram lanes (in-mesh UDP capture/egress and the external-UDP
/// egress allowlist, issue #3263). Unrecognized tokens (e.g. `sctp`) stay
/// `Unknown`.
///
/// `https` maps to `Tls`, as the Kubernetes Service `appProtocol` hint
/// (`core::app_protocol_from_hint`) and the Gateway API listener classifier
/// already do, and as Istio treats `HTTPS` like `TLS` on a sidecar. Leaving it
/// in the `Unknown` catch-all made the EgressGateway dial a port declared
/// `HTTPS` in plaintext unless a DestinationRule originated TLS; as `Tls` the
/// gateway always re-originates verified TLS to it.
fn app_protocol(value: Option<&str>) -> AppProtocol {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "http" => AppProtocol::Http,
        "http2" => AppProtocol::Http2,
        "grpc" => AppProtocol::Grpc,
        "tcp" => AppProtocol::Tcp,
        "tls" | "https" => AppProtocol::Tls,
        "udp" => AppProtocol::Udp,
        // Same L4 transport as `udp`; selects frontend DTLS termination on a
        // NodeWaypoint UDP listener (issue #3286). Every UDP-family predicate
        // (including `service_entry_port_protocol_is_udp` below) treats it as
        // UDP.
        "dtls" => AppProtocol::Dtls,
        "mongo" => AppProtocol::Mongo,
        "redis" => AppProtocol::Redis,
        "mysql" => AppProtocol::Mysql,
        "postgres" => AppProtocol::Postgres,
        _ => AppProtocol::Unknown,
    }
}

/// Whether an Istio `ServiceEntry` `spec.ports[].protocol` string names a UDP
/// port.
///
/// Routes the raw token through the SAME [`app_protocol`] classifier the
/// ServiceEntry translator uses to populate `ServicePort.protocol`, then checks
/// for [`AppProtocol::Udp`] — so the Istio status writer's UDP egress note
/// can never diverge from what the translator classifies (and thus from the
/// external-UDP egress materializers, which key off `AppProtocol::Udp`). Used
/// by `istio_status::service_entry_status` to surface the conditions external
/// UDP egress needs in `deferred_fields`. Shared (like
/// [`cors_policy_translatable`] / [`sidecar_ingress_protocol_is_http_family`]) so
/// the predicate lives in one place and translation/materialization and the
/// status report stay in lock-step.
pub(crate) fn service_entry_port_protocol_is_udp(protocol: Option<&str>) -> bool {
    // `Dtls` is the same L4 transport, so it must report as a UDP port here or
    // the status writer's deferral report would diverge from the materializer.
    matches!(app_protocol(protocol), AppProtocol::Udp | AppProtocol::Dtls)
}

/// Parse an Istio `ServiceEntry` `spec.resolution` string, defaulting to `NONE`
/// exactly as Istio does. `DNS_ROUND_ROBIN` resolves through DNS like `DNS`
/// (Ferrum has one DNS resolution mode); any other value is `None` and the
/// translator refuses the resource. Shared by the ServiceEntry translator and
/// by [`service_entry_spec_has_unresolvable_stream_wildcard_host`] so the
/// raw-spec predicate can never classify a resolution differently from the
/// translation that feeds materialization.
fn service_entry_resolution(spec: &Value) -> Option<Resolution> {
    match string_field(spec, "resolution").unwrap_or("NONE") {
        "DNS" | "DNS_ROUND_ROBIN" => Some(Resolution::Dns),
        "STATIC" => Some(Resolution::Static),
        "NONE" => Some(Resolution::None),
        _ => None,
    }
}

/// Whether a `ServiceEntry` `endpoints[]` entry has no `address` but names a
/// `network`: Istio reaches such an endpoint through that network's gateway,
/// which Ferrum does not model, so the translator skips it and the Istio
/// status writer reports it in `deferred_fields`.
pub(crate) fn service_entry_endpoint_is_network_gateway_only(endpoint: &Value) -> bool {
    string_field(endpoint, "address").is_none() && string_field(endpoint, "network").is_some()
}

/// Whether an Istio `ServiceEntry` `spec.ports[].protocol` string names a
/// stream-family egress port (`tcp`, `mongo`, `redis`, `mysql`, `postgres`).
///
/// Routes the raw token through the SAME [`app_protocol`] classifier the
/// translator uses and mirrors the EgressGateway materializer's stream/HTTP
/// split (`egress_is_stream_protocol` in `src/modes/mesh/mod.rs`) minus the
/// UDP lane, which [`service_entry_port_protocol_is_udp`] reports separately.
/// `tls` (and `https`, which classifies as `Tls`) is HTTP-family there, so it
/// is HTTP-family here.
pub(crate) fn service_entry_port_protocol_is_stream_family(protocol: Option<&str>) -> bool {
    matches!(
        app_protocol(protocol),
        AppProtocol::Tcp
            | AppProtocol::Mongo
            | AppProtocol::Redis
            | AppProtocol::Mysql
            | AppProtocol::Postgres
    )
}

/// Whether a raw Istio `ServiceEntry` spec carries a wildcard `spec.hosts[]`
/// element that its stream-family egress ports cannot materialize.
///
/// HTTP-family egress concretizes a wildcard target from the request authority
/// at dispatch, so a wildcard host is inert only on stream-family ports: the
/// stream materializer applies the SHARED [`egress_host_is_unresolvable_wildcard`]
/// predicate and skips the host. This wrapper reads `resolution` through
/// [`service_entry_resolution`] (defaulting to `NONE`) and the endpoint count
/// from `spec.endpoints`, and reports `true` only when at least one port is
/// stream-family, so `istio_status::service_entry_status` can never claim a
/// stream host is materialized that the materializer skips — the same
/// lock-step contract [`service_entry_port_protocol_is_udp`] provides for the
/// UDP lane.
pub(crate) fn service_entry_spec_has_unresolvable_stream_wildcard_host_with_endpoint_count(
    spec: &Value,
    endpoint_count: usize,
) -> bool {
    let has_stream_port = spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|port| {
            service_entry_port_protocol_is_stream_family(
                port.get("protocol").and_then(Value::as_str),
            )
        });
    if !has_stream_port {
        return false;
    }
    let Some(resolution) = service_entry_resolution(spec) else {
        // An unknown resolution refuses the whole resource; nothing is
        // materialized, so there is no inert stream host to report.
        return false;
    };
    spec.get("hosts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|host| egress_host_is_unresolvable_wildcard(host.trim(), resolution, endpoint_count))
}

/// Whether a raw Istio `ServiceEntry` spec carries a wildcard `spec.hosts[]`
/// element on an HTTP-family port under `resolution: STATIC` with no usable
/// endpoint (issue #7805).
///
/// HTTP-family dispatch concretizes a wildcard target from the request
/// authority only for `DNS`/`NONE`. `STATIC` dials the declared endpoints and
/// never falls back to the route host, so with no active endpoint the
/// materializer has no target and refuses the host (the
/// [`egress_host_is_unresolvable_wildcard`] case under `STATIC`).
/// `endpoint_count` is the active (non-drained) endpoint count, as for the
/// stream predicate above.
pub(crate) fn service_entry_spec_has_unresolvable_static_http_wildcard_host(
    spec: &Value,
    endpoint_count: usize,
) -> bool {
    if service_entry_resolution(spec) != Some(Resolution::Static) {
        return false;
    }
    let has_http_family_port = spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|port| {
            let protocol = port.get("protocol").and_then(Value::as_str);
            !service_entry_port_protocol_is_stream_family(protocol)
                && !service_entry_port_protocol_is_udp(protocol)
        });
    has_http_family_port
        && spec
            .get("hosts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|host| {
                egress_host_is_unresolvable_wildcard(
                    host.trim(),
                    Resolution::Static,
                    endpoint_count,
                )
            })
}

/// Whether a raw Istio `ServiceEntry` spec carries a wildcard `spec.hosts[]`
/// element on a UDP/DTLS port (issue #7805). The datagram egress materializer
/// refuses EVERY wildcard host, under any resolution: a UDP destination is
/// matched by exact CONNECT authority, which a wildcard can never be.
pub(crate) fn service_entry_spec_has_udp_wildcard_host(spec: &Value) -> bool {
    service_entry_spec_has_udp_port(spec)
        && spec
            .get("hosts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|host| host.contains('*'))
}

/// Whether a raw Istio `ServiceEntry` spec carries a UDP/DTLS port AND at least
/// one non-wildcard host, i.e. a host the datagram lanes may serve under their
/// documented conditions.
pub(crate) fn service_entry_spec_has_udp_exact_host(spec: &Value) -> bool {
    service_entry_spec_has_udp_port(spec)
        && spec
            .get("hosts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|host| !host.trim().is_empty() && !host.contains('*'))
}

fn service_entry_spec_has_udp_port(spec: &Value) -> bool {
    spec.get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|port| {
            service_entry_port_protocol_is_udp(port.get("protocol").and_then(Value::as_str))
        })
}

/// Map a Sidecar `ingress[].port.protocol` string to the `AppProtocol` carried on
/// [`MeshSidecarIngress`], distinguishing a recognized protocol from an
/// unrecognized one.
///
/// Unlike the generic [`app_protocol`] (which collapses a typo like `HTPS` —
/// and a missing value — to `AppProtocol::Unknown`, the HTTP-family catch-all,
/// and maps `https` to the egress `Tls` class), this classifier is fail-closed
/// for a custom inbound listener:
///
/// - Recognized HTTP-family tokens → HTTP/Http2/Grpc (HTTP inbound routes).
/// - Recognized stream-family tokens (`tcp`/`tls`/db) → their `AppProtocol`
///   (raw-TCP inbound relays; issue #3260).
/// - A MISSING protocol → `Tcp` (Istio defaults an unset port protocol to TCP).
/// - An UNRECOGNIZED string (e.g. `HTPS`) → `Unknown` so `resolve()` defers it
///   instead of guessing it as HTTP or as a live TCP listener.
///
/// `https` is recognized HTTP-family (a TLS-terminated HTTP listener) and stays
/// modeled. Never returns a stream `AppProtocol` for a typo.
fn sidecar_ingress_app_protocol(value: Option<&str>) -> AppProtocol {
    let raw = value.map(str::trim).filter(|s| !s.is_empty());
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        None => AppProtocol::Tcp,
        Some("http") => AppProtocol::Http,
        // `http2`/`h2`, `grpc`/`grpc-web`, and `https` are all HTTP/2-capable,
        // TLS-terminated-or-not HTTP-family listeners that Ferrum models on the
        // HTTP request path.
        Some("http2" | "h2" | "https") => AppProtocol::Http2,
        Some("grpc" | "grpc-web") => AppProtocol::Grpc,
        Some("tcp") => AppProtocol::Tcp,
        Some("tls") => AppProtocol::Tls,
        Some("mongo" | "mongodb") => AppProtocol::Mongo,
        Some("redis") => AppProtocol::Redis,
        Some("mysql") => AppProtocol::Mysql,
        Some("postgres" | "postgresql") => AppProtocol::Postgres,
        // Unrecognized / mistyped — never guess HTTP or TCP.
        Some(_) => AppProtocol::Unknown,
    }
}

/// Whether a Sidecar `ingress[].port.protocol` string names an HTTP-family
/// listener Ferrum materializes as an HTTP inbound route.
///
/// Routes the raw string through the SAME [`sidecar_ingress_app_protocol`]
/// mapping the ingress translator stores on [`MeshSidecarIngress`] and the SAME
/// [`is_http_family_app_protocol`](crate::modes::mesh::config::is_http_family_app_protocol)
/// predicate `MeshSidecarIngress::resolve` uses, so the translator/resolution
/// side and the Istio status writer's deferred-field report can never disagree on
/// whether a listener is modeled as HTTP.
pub(crate) fn sidecar_ingress_protocol_is_http_family(protocol: Option<&str>) -> bool {
    crate::modes::mesh::config::is_http_family_app_protocol(sidecar_ingress_app_protocol(protocol))
}

/// Whether a Sidecar `ingress[].port.protocol` string names a stream-family
/// listener Ferrum materializes as a raw-TCP inbound relay (issue #3260).
pub(crate) fn sidecar_ingress_protocol_is_stream_family(protocol: Option<&str>) -> bool {
    crate::modes::mesh::config::is_stream_family_app_protocol(sidecar_ingress_app_protocol(
        protocol,
    ))
}

/// Whether a Sidecar `ingress[].port.protocol` string is modeled on either the
/// HTTP or stream inbound lane (vs. deferred `Unknown`/`Udp`).
pub(crate) fn sidecar_ingress_protocol_is_modeled(protocol: Option<&str>) -> bool {
    sidecar_ingress_protocol_is_http_family(protocol)
        || sidecar_ingress_protocol_is_stream_family(protocol)
}

/// Fail-closed deferral reason: `outboundTrafficPolicy` was present but is not a
/// JSON object.
pub(crate) const SIDECAR_OUTBOUND_POLICY_MALFORMED: &str =
    "outboundTrafficPolicy is not an object (enforcing REGISTRY_ONLY)";
/// Fail-closed deferral reason: `outboundTrafficPolicy.egressProxy` is set and
/// Ferrum cannot redirect unmatched egress through a named destination.
pub(crate) const SIDECAR_OUTBOUND_POLICY_EGRESS_PROXY: &str =
    "outboundTrafficPolicy.egressProxy is not supported (enforcing REGISTRY_ONLY)";
/// Fail-closed deferral reason: `outboundTrafficPolicy.mode` is not one of the
/// two supported tokens, or is not a string at all.
pub(crate) const SIDECAR_OUTBOUND_POLICY_MODE_UNSUPPORTED: &str =
    "outboundTrafficPolicy.mode is not ALLOW_ANY or REGISTRY_ONLY (enforcing REGISTRY_ONLY)";

/// Outcome of classifying a `Sidecar`'s `spec.outboundTrafficPolicy` block
/// (issue #3262).
///
/// Shared by the translator ([`sidecar`]) and the Istio status writer
/// (`istio_status::sidecar_status`) — like
/// [`sidecar_ingress_protocol_is_http_family`] — so what Ferrum ENFORCES and what
/// the `FerrumAccepted` status REPORTS can never diverge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SidecarOutboundPolicy {
    /// The resolved workload-scoped policy, or `None` when the Sidecar OMITTED
    /// `outboundTrafficPolicy` entirely (inherit the mesh-wide value).
    pub policy: Option<crate::modes::mesh::config::OutboundTrafficPolicy>,
    /// Fail-closed degradation reason when a PRESENT block could not be
    /// represented exactly. `Some` implies `policy == Some(RegistryOnly)`.
    /// Reported verbatim in `status.ferrum.translation.deferred_fields`; every
    /// value is a `&'static str`, so no attacker-controlled input is echoed.
    pub deferred: Option<&'static str>,
}

/// Classify `Sidecar.spec.outboundTrafficPolicy` into the workload-scoped
/// outbound traffic policy Ferrum enforces (issue #3262).
///
/// Supported, exactly: `mode: ALLOW_ANY` and `mode: REGISTRY_ONLY`.
///
/// A present object with **`mode` omitted or null** resolves to `ALLOW_ANY`, the
/// documented Istio Sidecar API default. This is distinct from omitting the
/// entire `outboundTrafficPolicy` block, which inherits Ferrum's mesh-wide tier.
/// The enum's protobuf zero value does not override the API-level default.
///
/// Every other unrepresentable PRESENT block **fails closed to `REGISTRY_ONLY`**
/// and records a field-specific deferral reason:
///   - **`mode` unrecognized or not a string** (an `ALOW_ANY` typo, the numeric
///     proto form, …) — the intent is ambiguous, so the restrictive mode applies.
///     The raw value is never echoed into the status.
///   - **the block is not an object** — malformed shape. An explicit top-level
///     `outboundTrafficPolicy: null` is deliberately NOT normalized to "absent":
///     unlike the inner fields below, the top level is what decides whether a
///     workload-scoped policy exists AT ALL, and an operator who wrote the key
///     asked for one, so the ambiguity fails closed instead of silently
///     inheriting the (possibly laxer) mesh-wide value.
///   - **`egressProxy` present and non-null** — Ferrum cannot funnel unmatched
///     egress through a named `Destination`. Ignoring it would send traffic the
///     operator scoped to an egress gateway straight out instead, so the registry
///     gate stays on regardless of the declared `mode`. An explicit
///     `egressProxy: null` IS normalized to absent, matching proto-JSON (and the
///     `mode: null` handling below): the operator declared no egress proxy, so
///     the declared `mode` is honored.
///
/// The resource is never REJECTED over this field. A rejected Sidecar used to
/// be dropped from the translation, which widened egress; it is now published
/// as a fail-closed marker ([`refused_sidecar`], GHSA-2r85-85hh-23mw). Even so,
/// `REGISTRY_ONLY` is already this field's exact fail-closed reading, so the
/// resource stays accepted and reports the degradation in `deferred_fields`.
pub(crate) fn classify_sidecar_outbound_traffic_policy(spec: &Value) -> SidecarOutboundPolicy {
    use crate::modes::mesh::config::OutboundTrafficPolicy;

    let Some(raw) = spec.get("outboundTrafficPolicy") else {
        return SidecarOutboundPolicy {
            policy: None,
            deferred: None,
        };
    };
    let fail_closed = |reason: &'static str| SidecarOutboundPolicy {
        policy: Some(OutboundTrafficPolicy::RegistryOnly),
        deferred: Some(reason),
    };
    let Some(block) = raw.as_object() else {
        return fail_closed(SIDECAR_OUTBOUND_POLICY_MALFORMED);
    };
    // `egressProxy` changes what the mode MEANS in Istio (unmatched egress is
    // routed THROUGH the named destination rather than out directly), so it is
    // checked before the mode and wins over an explicit `ALLOW_ANY`. An explicit
    // JSON `null` is proto-JSON for "unset" — normalized to absent here exactly
    // as `mode: null` is below, so `egressProxy: null` does not silently force
    // REGISTRY_ONLY onto an operator who declared no egress proxy.
    let egress_proxy = block.get("egressProxy");
    if egress_proxy.is_some_and(|value| !value.is_null()) {
        return fail_closed(SIDECAR_OUTBOUND_POLICY_EGRESS_PROXY);
    }
    match block.get("mode") {
        None | Some(Value::Null) => SidecarOutboundPolicy {
            policy: Some(OutboundTrafficPolicy::AllowAny),
            deferred: None,
        },
        Some(Value::String(mode)) => match mode.as_str() {
            "ALLOW_ANY" => SidecarOutboundPolicy {
                policy: Some(OutboundTrafficPolicy::AllowAny),
                deferred: None,
            },
            "REGISTRY_ONLY" => SidecarOutboundPolicy {
                policy: Some(OutboundTrafficPolicy::RegistryOnly),
                deferred: None,
            },
            _ => fail_closed(SIDECAR_OUTBOUND_POLICY_MODE_UNSUPPORTED),
        },
        Some(_) => fail_closed(SIDECAR_OUTBOUND_POLICY_MODE_UNSUPPORTED),
    }
}

/// Whether this process has already emitted the `warn!` for a fail-closed
/// `Sidecar.outboundTrafficPolicy` degradation. One process-wide bool, never a
/// per-resource map: translation re-runs on every reconcile and every full sync,
/// so a per-resource `warn!` would re-fire for the lifetime of a Sidecar that is
/// *permanently* unrepresentable and drown the log in a message whose content
/// never changes.
static SIDECAR_OUTBOUND_POLICY_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Report a fail-closed `Sidecar.outboundTrafficPolicy` degradation (issue
/// #3262) without steady-state log noise.
///
/// The authoritative, always-current surface is the resource's own
/// `FerrumAccepted` status (`deferred_fields`), which carries the same
/// field-specific reason and is rewritten on every reconcile. So this emits:
///   - one `debug!` per occurrence, carrying namespace + name + the `&'static`
///     reason (never the operator-supplied raw value), for operators who turned
///     debug logging on to chase a specific resource; and
///   - exactly ONE process-lifetime `warn!` pointing at that status surface, so
///     the degradation is still discoverable at the default log level.
fn report_sidecar_outbound_policy_degradation(namespace: &str, name: &str, reason: &'static str) {
    use std::sync::atomic::Ordering;

    tracing::debug!(
        namespace = %namespace,
        sidecar = %name,
        reason = %reason,
        "Istio Sidecar outboundTrafficPolicy is not exactly representable; \
         enforcing REGISTRY_ONLY for the selected workloads",
    );
    let first_in_process = SIDECAR_OUTBOUND_POLICY_WARNED
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok();
    if first_in_process {
        tracing::warn!(
            "At least one Istio Sidecar declares an outboundTrafficPolicy Ferrum cannot represent \
             exactly; REGISTRY_ONLY is enforced for the workloads it selects. Per-resource reasons \
             are in each Sidecar's status.ferrum.translation.deferred_fields (this warning is \
             emitted once per process; enable debug logging for per-resource detail)",
        );
    }
}

/// `deferred_fields` entries for an Istio `Telemetry` spec.
///
/// Ferrum has one metrics pipeline and one access-log pipeline per workload,
/// so [`telemetry`] translates only the first `metrics[]` and
/// `accessLogging[]` entry (every `tracing[]` entry is merged). Later entries
/// (typically per-provider overrides) are accepted but not enforced; shared
/// with `istio_status` so the report names exactly what the translator skips.
pub(crate) fn telemetry_deferred_fields(spec: &Value) -> Vec<&'static str> {
    let entries = |section: &str| {
        spec.get(section)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    let mut deferred = Vec::new();
    if entries("metrics") > 1 {
        deferred.push("metrics[1..] (only the first metrics entry is translated)");
    }
    if entries("accessLogging") > 1 {
        deferred.push("accessLogging[1..] (only the first accessLogging entry is translated)");
    }
    deferred
}

fn telemetry(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<MeshTelemetryResource, K8sTranslateError> {
    reject_unenforceable_target_refs(acc, object, "Telemetry")?;
    let scope = istio_policy_scope(&acc.options, object, object.spec.get("selector"));

    let tracing = object
        .spec
        .get("tracing")
        .and_then(Value::as_array)
        .map(|entries| {
            // GAP-3F: Telemetry.tracing[].match.mode is preserved end-to-end so
            // the auto-injected `workload_metrics` plugin can emit CLIENT spans
            // for outbound mesh hops. The merged mode tracks the union across
            // every entry (server-only by default → either side becomes
            // CLIENT_AND_SERVER when both appear).
            let mut merged = MeshTracingConfig {
                mode: None,
                sampling_percentage: None,
                disable_span_reporting: None,
                custom_tags: HashMap::new(),
                custom_header_tags: HashMap::new(),
                custom_env_tags: HashMap::new(),
                safe_tag_sources: Vec::new(),
                providers: Vec::new(),
            };
            let mut emits_server = false;
            let mut emits_client = false;
            let mut saw_entry = false;
            for t in entries {
                let mode = telemetry_tracing_mode(object, t)?;
                // Istio default mode is SERVER for ambient/sidecar inbound and
                // CLIENT for sidecar outbound. The translator treats an unset
                // mode as SERVER to match the pre-GAP-3F default; mesh runtime
                // direction stamping then selects whichever side the listener
                // represents.
                let resolved_mode = mode.unwrap_or(TelemetryTracingMode::Server);
                emits_server |= resolved_mode.emits_server();
                emits_client |= resolved_mode.emits_client();
                saw_entry = true;
                let sampling = telemetry_sampling_percentage(object, t)?;
                let mut custom_header_tags: HashMap<String, String> = HashMap::new();
                let mut custom_env_tags: HashMap<String, String> = HashMap::new();
                let mut custom_tags: HashMap<String, String> = HashMap::new();
                if let Some(tags) = t.get("customTags").and_then(Value::as_object) {
                    for (key, val) in tags {
                        // Istio customTags: { tagName: { literal: { value: "v" } } }
                        // | { header: { name, defaultValue? } }
                        // | { environment: { name, defaultValue? } }
                        if let Some(header_name) = val
                            .get("header")
                            .and_then(|h| h.get("name"))
                            .and_then(Value::as_str)
                        {
                            custom_header_tags.insert(key.clone(), header_name.to_string());
                            if let Some(value) = val
                                .get("header")
                                .and_then(|header| header.get("defaultValue"))
                                .and_then(Value::as_str)
                            {
                                custom_tags.insert(key.clone(), value.to_string());
                            }
                            continue;
                        }

                        if let Some(literal) = val
                            .get("literal")
                            .and_then(|l| l.get("value"))
                            .and_then(Value::as_str)
                        {
                            custom_tags.insert(key.clone(), literal.to_string());
                            continue;
                        }

                        if let Some(env_tag) = val.get("environment") {
                            let Some(name) = env_tag
                                .get("name")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|name| !name.is_empty())
                            else {
                                return Err(invalid_resource(
                                    object,
                                    format!(
                                        "Telemetry tracing customTags[{key:?}].environment.name \
                                         is required"
                                    ),
                                ));
                            };
                            // Carry a typed DP lookup. Never resolve the
                            // controller-host environment here — sidecar env is
                            // only known on the target data plane.
                            custom_env_tags.insert(key.clone(), name.to_string());
                            if let Some(default_value) =
                                env_tag.get("defaultValue").and_then(Value::as_str)
                            {
                                custom_tags.insert(key.clone(), default_value.to_string());
                            }
                            continue;
                        }
                    }
                }
                let providers = telemetry_tracing_providers(acc, object, t)?;
                if sampling.is_some() {
                    merged.sampling_percentage = sampling;
                }
                if let Some(disabled) = t.get("disableSpanReporting").and_then(Value::as_bool) {
                    merged.disable_span_reporting = Some(disabled);
                }
                merged.merge_custom_tag_sources(
                    &custom_tags,
                    &custom_header_tags,
                    &custom_env_tags,
                );
                if !providers.is_empty() {
                    extend_unique_tracing_providers(&mut merged.providers, providers);
                }
            }
            // Collapse the per-entry union into a single resolved mode. When
            // `tracing[]` is non-empty but every entry resolved to neither
            // direction (`Some(false), Some(false)` is unreachable in practice
            // since `resolved_mode` always picks at least one), we still emit
            // the merged config so providers and sampling propagate.
            merged.mode = match (emits_server, emits_client) {
                (true, true) => Some(TelemetryTracingMode::ClientAndServer),
                (true, false) => Some(TelemetryTracingMode::Server),
                (false, true) => Some(TelemetryTracingMode::Client),
                (false, false) => None,
            };
            Ok::<_, K8sTranslateError>(saw_entry.then_some(merged))
        })
        .transpose()?
        .flatten();

    let metrics = object
        .spec
        .get("metrics")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .map(|m| {
            let mut tag_overrides = Vec::new();
            let mut disabled_metrics = Vec::new();
            if let Some(overrides) = m.get("overrides").and_then(Value::as_array) {
                for ovr in overrides {
                    let matched_metric =
                        match ovr.get("match").and_then(|matcher| matcher.get("metric")) {
                            Some(Value::String(metric)) => metric.as_str(),
                            Some(_) => {
                                return Err(invalid_resource(
                                    object,
                                    "Telemetry metrics.overrides[].match.metric must be a string",
                                ));
                            }
                            None => "ALL_METRICS",
                        };
                    if ovr
                        .get("disabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        disabled_metrics.push(matched_metric.to_string());
                    }
                    if let Some(tags) = ovr.get("tagOverrides").and_then(Value::as_object) {
                        for (tag_name, tag_spec) in tags {
                            let op = tag_spec
                                .get("operation")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let operation = match op {
                                "REMOVE" => TagOverrideOperation::Remove,
                                "UPSERT" => telemetry_metric_upsert_operation(
                                    object,
                                    tag_name,
                                    tag_spec,
                                    matched_metric,
                                )?,
                                "" => {
                                    return Err(invalid_resource(
                                        object,
                                        format!(
                                            "Telemetry \
                                             metrics.overrides[].tagOverrides[{tag_name:?}].operation is required"
                                        ),
                                    ));
                                }
                                _ => {
                                    return Err(invalid_resource(
                                        object,
                                        format!(
                                            "Telemetry \
                                             metrics.overrides[].tagOverrides[{tag_name:?}].operation {op:?} is unsupported"
                                        ),
                                    ));
                                }
                            };
                            tag_overrides.push(MetricTagOverride {
                                metric: Some(matched_metric.to_string()),
                                name: tag_name.clone(),
                                operation,
                            });
                        }
                    }
                }
            }
            Ok::<_, K8sTranslateError>(MeshMetricsConfig {
                tag_overrides,
                disabled_metrics,
            })
        })
        .transpose()?;

    validate_istio_telemetry_config(tracing.as_ref(), metrics.as_ref()).map_err(|message| {
        let detail = message
            .strip_prefix("workload_metrics: ")
            .unwrap_or(&message);
        invalid_resource(
            object,
            format!("Telemetry workload_metrics configuration is invalid: {detail}"),
        )
    })?;

    let access_logging = object
        .spec
        .get("accessLogging")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .map(|al| {
            let disabled = al.get("disabled").and_then(Value::as_bool).unwrap_or(false);
            let filter = match al.get("filter") {
                None | Some(Value::Null) => None,
                Some(Value::Object(filter)) => match filter.get("expression") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(expression)) => {
                        parse_access_log_filter_expression(expression)
                            .map_err(|message| invalid_resource(object, message))?
                    }
                    Some(_) => {
                        return Err(invalid_resource(
                            object,
                            "Telemetry accessLogging.filter.expression must be a string",
                        ));
                    }
                },
                Some(_) => {
                    return Err(invalid_resource(
                        object,
                        "Telemetry accessLogging.filter must be an object",
                    ));
                }
            };
            Ok::<_, K8sTranslateError>(MeshAccessLoggingConfig {
                enabled: !disabled,
                filter,
            })
        })
        .transpose()?;

    Ok(MeshTelemetryResource {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        config: MeshTelemetryConfig {
            tracing,
            metrics,
            access_logging,
        },
    })
}

fn telemetry_metric_upsert_operation(
    object: &K8sObject,
    tag_name: &str,
    tag_spec: &Value,
    matched_metric: &str,
) -> Result<TagOverrideOperation, K8sTranslateError> {
    let expression = tag_spec
        .get("value")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "Telemetry metrics.overrides[].tagOverrides[{tag_name:?}].UPSERT value is \
                     required"
                ),
            )
        })?;
    if let Ok(value) = serde_json::from_str::<String>(expression.trim()) {
        return Ok(TagOverrideOperation::Set { value });
    }
    let compiled = parse_metric_tag_cel_expression(expression).map_err(|message| {
        // Parser diagnostics are field-specific and never echo expression text.
        invalid_resource(
            object,
            message.replace(
                "Telemetry metrics.overrides[].tagOverrides UPSERT",
                &format!("Telemetry metrics.overrides[].tagOverrides[{tag_name:?}].UPSERT"),
            ),
        )
    })?;
    let includes_tcp = metric_selector_includes_tcp(matched_metric);
    validate_metric_tag_cel_for_families(&compiled, includes_tcp).map_err(|message| {
        invalid_resource(
            object,
            message.replace(
                "Telemetry metrics.overrides[].tagOverrides UPSERT",
                &format!("Telemetry metrics.overrides[].tagOverrides[{tag_name:?}].UPSERT"),
            ),
        )
    })?;
    Ok(TagOverrideOperation::SetExpr {
        expression: compiled,
    })
}

fn metric_selector_includes_tcp(metric: &str) -> bool {
    let upper = metric.trim().to_ascii_uppercase();
    upper == "ALL_METRICS" || upper.starts_with("TCP_") || upper.starts_with("FERRUM_MESH_TCP_")
}

fn telemetry_sampling_percentage(
    object: &K8sObject,
    tracing_entry: &Value,
) -> Result<Option<f64>, K8sTranslateError> {
    let Some(value) = tracing_entry.get("randomSamplingPercentage") else {
        return Ok(None);
    };
    let Some(sampling) = value.as_f64() else {
        return Err(invalid_resource(
            object,
            "Telemetry tracing.randomSamplingPercentage must be a finite number between 0 and 100",
        ));
    };
    if !sampling.is_finite() || !(0.0..=100.0).contains(&sampling) {
        return Err(invalid_resource(
            object,
            "Telemetry tracing.randomSamplingPercentage must be between 0 and 100".to_string(),
        ));
    }
    Ok(Some(sampling))
}

fn extend_unique_tracing_providers(
    current: &mut Vec<TracingProvider>,
    providers: Vec<TracingProvider>,
) {
    for provider in providers {
        if !current.contains(&provider) {
            current.push(provider);
        }
    }
}

/// Extract every `tracing[].providers[]` entry as [`TracingProvider`]s.
///
/// Mirrors Istio's Telemetry CRD: `providers[]` is a list of named provider
/// references. Inline providers fan out to the injected workload metrics
/// exporter. Name-only entries resolve through the translation-time MeshConfig
/// provider registry when the root `istio` ConfigMap is present.
///
/// Istio's standard provider model defines providers once at the mesh-config
/// level (`meshConfig.extensionProviders`) and references them by name from
/// Telemetry resources. This translator also keeps the existing inline
/// provider shorthand for Ferrum-native test and fixture manifests.
fn telemetry_tracing_providers(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    tracing_entry: &Value,
) -> Result<Vec<TracingProvider>, K8sTranslateError> {
    let Some(providers_value) = tracing_entry.get("providers") else {
        return Ok(default_telemetry_tracing_providers(acc, object));
    };
    let Some(providers) = providers_value.as_array() else {
        return Err(invalid_resource(
            object,
            "Telemetry tracing.providers must be an array",
        ));
    };
    if providers.is_empty() {
        return Ok(default_telemetry_tracing_providers(acc, object));
    }
    let mut translated = Vec::new();
    for entry in providers {
        let Some(provider) = telemetry_tracing_provider(acc, object, entry)? else {
            continue;
        };
        translated.push(provider);
    }
    Ok(translated)
}

fn telemetry_tracing_provider(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    entry: &Value,
) -> Result<Option<TracingProvider>, K8sTranslateError> {
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_resource(object, "Telemetry tracing.providers[].name is required"))?
        .trim();
    if name.is_empty() {
        return Err(invalid_resource(
            object,
            "Telemetry tracing.providers[].name must not be empty",
        ));
    }
    let is_reference_only = entry
        .as_object()
        .map(|obj| obj.keys().all(|k| k == "name"))
        .unwrap_or(false);
    if is_reference_only {
        if let Some(provider) = acc.mesh_config_registry.tracing_provider(name).cloned() {
            return Ok(Some(provider));
        }
        warn_missing_mesh_config_provider(acc, object, name, "spec.tracing[].providers[].name");
        return Ok(None);
    }
    let provider = match name {
        "zipkin" => {
            let url = telemetry_provider_string_field(object, entry, "zipkin", "url")?;
            TracingProvider::Zipkin { url }
        }
        "datadog" => {
            let agent_url = telemetry_provider_string_field(object, entry, "datadog", "agentUrl")?;
            let service = entry
                .get("service")
                .and_then(Value::as_str)
                .map(str::to_string);
            TracingProvider::Datadog { agent_url, service }
        }
        "lightstep" => {
            let collector_url =
                telemetry_provider_string_field(object, entry, "lightstep", "collectorUrl")?;
            let access_token_env =
                telemetry_provider_string_field(object, entry, "lightstep", "accessTokenEnv")?;
            TracingProvider::Lightstep {
                collector_url,
                access_token_env,
            }
        }
        "opentelemetry" => {
            let endpoint =
                telemetry_provider_string_field(object, entry, "opentelemetry", "endpoint")?;
            TracingProvider::OpenTelemetry { endpoint }
        }
        other => {
            let warning = format!(
                "Telemetry {:?}/{:?} tracing.providers[] name {:?} is not a recognised inline \
                 provider type (supported: zipkin/datadog/lightstep/opentelemetry); \
                 meshConfig.extensionProviders lookup only resolves entries shaped as \
                 `{{name: \"...\"}}` (no extra fields) — provider skipped",
                object.metadata.namespace, object.metadata.name, other
            );
            tracing::warn!(
                resource = %sanitize_startup_cause(
                    format!("{:?}", object.metadata.name.to_string()),
                    &[]
                ),
                namespace = %sanitize_startup_cause(
                    format!("{:?}", object.metadata.namespace.to_string()),
                    &[]
                ),
                provider_name = %sanitize_startup_cause(format!("{:?}", other.to_string()), &[]),
                "{}",
                sanitize_startup_cause(&warning, &[])
            );
            record_skipped_tracing_provider(
                acc,
                object,
                format!("spec.tracing[].providers[].name\0{other}"),
                format!(
                    "spec.tracing[].providers[].name: {} is not a recognised inline provider \
                     type (supported: zipkin/datadog/lightstep/opentelemetry); provider skipped",
                    status_provider_name(other)
                ),
            );
            acc.warnings.push(warning);
            return Ok(None);
        }
    };
    Ok(Some(provider))
}

fn default_telemetry_tracing_providers(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Vec<TracingProvider> {
    let names: Vec<String> = acc
        .mesh_config_registry
        .default_tracing_provider_names()
        .to_vec();
    let mut providers = Vec::new();
    for name in names {
        if let Some(provider) = acc.mesh_config_registry.tracing_provider(&name).cloned() {
            providers.push(provider);
        } else {
            warn_missing_mesh_config_provider(
                acc,
                object,
                &name,
                "meshConfig.defaultProviders.tracing",
            );
        }
    }
    providers
}

/// Longest provider name echoed into a Telemetry status entry; longer names
/// are truncated so one object cannot bloat its own status.
const STATUS_PROVIDER_NAME_MAX_CHARS: usize = 253;

/// Render an operator-supplied provider name for a status entry: Debug-quoted
/// (control characters escaped) and bounded.
fn status_provider_name(name: &str) -> String {
    let mut bounded: String = name.chars().take(STATUS_PROVIDER_NAME_MAX_CHARS).collect();
    if bounded.len() < name.len() {
        bounded.push('…');
    }
    format!("{bounded:?}")
}

/// Record one skipped tracing provider for the Telemetry's status
/// `deferred_fields` (issue #7814). `key` identifies the reference in full
/// (field and untruncated provider name) so two names that render alike are
/// still counted separately.
fn record_skipped_tracing_provider(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    key: String,
    entry: String,
) {
    acc.telemetry_skipped_tracing_providers
        .entry((
            object.metadata.namespace.clone(),
            object.metadata.name.clone(),
        ))
        .or_default()
        .record(key, entry);
}

fn warn_missing_mesh_config_provider(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
    name: &str,
    field: &str,
) {
    let refused = acc
        .mesh_config_registry
        .refused_provider_reason(name)
        .is_some();
    let known_non_tracing = acc.mesh_config_registry.is_known_non_tracing_provider(name);
    let warning = if let Some(reason) = acc.mesh_config_registry.refused_provider_reason(name) {
        format!(
            "Telemetry {:?}/{:?} references meshConfig extensionProvider {:?} whose entry was \
             refused ({reason}); provider skipped",
            object.metadata.namespace, object.metadata.name, name
        )
    } else if known_non_tracing {
        format!(
            "Telemetry {:?}/{:?} references meshConfig extensionProvider {:?} which is \
             declared but \
             not a tracing provider type Ferrum supports (zipkin/datadog/lightstep/opentelemetry); \
             provider skipped",
            object.metadata.namespace, object.metadata.name, name
        )
    } else {
        format!(
            "Telemetry {:?}/{:?} references unknown meshConfig extensionProvider {:?}; \
             provider skipped",
            object.metadata.namespace, object.metadata.name, name
        )
    };
    tracing::warn!(
        resource = %sanitize_startup_cause(format!("{:?}", object.metadata.name.to_string()), &[]),
        namespace = %sanitize_startup_cause(
            format!("{:?}", object.metadata.namespace.to_string()),
            &[]
        ),
        provider_name = %sanitize_startup_cause(format!("{:?}", name.to_string()), &[]),
        "{}",
        sanitize_startup_cause(&warning, &[])
    );
    // The refusal reason itself is in the warning above; the status entry
    // stays bounded (issue #7864 poisons a refused name rather than treating
    // it as undeclared).
    let reason = if refused {
        "is declared in meshConfig.extensionProviders but its entry was refused"
    } else if known_non_tracing {
        "is declared in meshConfig.extensionProviders but is not a tracing provider type \
         Ferrum supports (zipkin/datadog/lightstep/opentelemetry)"
    } else {
        "is not declared in meshConfig.extensionProviders"
    };
    record_skipped_tracing_provider(
        acc,
        object,
        format!("{field}\0{name}"),
        format!(
            "{field}: {} {reason}; provider skipped",
            status_provider_name(name)
        ),
    );
    acc.warnings.push(warning);
}

fn telemetry_tracing_mode(
    object: &K8sObject,
    tracing_entry: &Value,
) -> Result<Option<TelemetryTracingMode>, K8sTranslateError> {
    let Some(mode) = tracing_entry
        .get("match")
        .and_then(|m| m.get("mode"))
        .and_then(Value::as_str)
    else {
        return Ok(None);
    };
    match mode {
        "SERVER" | "server" => Ok(Some(TelemetryTracingMode::Server)),
        "CLIENT_AND_SERVER" | "client_and_server" => {
            Ok(Some(TelemetryTracingMode::ClientAndServer))
        }
        "CLIENT" | "client" => Ok(Some(TelemetryTracingMode::Client)),
        other => Err(invalid_resource(
            object,
            format!("Telemetry tracing.match.mode {other:?} is unsupported"),
        )),
    }
}

/// Read a required camelCase string field. Non-empty after trim is required.
/// The returned value is trimmed so stray whitespace in CRDs (e.g.
/// `"url": " http://zipkin:9411 "`) does not propagate into pool keys, DNS
/// resolvers, or URL parsers downstream.
fn telemetry_provider_string_field(
    object: &K8sObject,
    entry: &Value,
    provider_name: &str,
    field: &str,
) -> Result<String, K8sTranslateError> {
    entry
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            invalid_resource(
                object,
                format!(
                    "Telemetry tracing.providers[] {provider_name:?} is missing required field \
                     `{field}`"
                ),
            )
        })
}

/// Translate an Istio `ProxyConfig` (`networking.istio.io/v1beta1`) CRD into a
/// [`MeshProxyConfig`].
///
/// ProxyConfig fields are config-time only — they shape the data plane's
/// startup posture (concurrency, image) and tracing sampling but do not
/// affect the request path. Fields:
///
/// - `metadata.name` -> `name`
/// - `metadata.namespace` -> `namespace`
/// - `spec.selector` + root-namespace rule -> [`PolicyScope`] (via
///   [`istio_policy_scope`]). A ProxyConfig in the Istio root namespace
///   with no selector applies mesh-wide; with a selector it applies to
///   matching workloads across the mesh. In any other namespace, no
///   selector means namespace-default and a selector narrows further.
/// - `spec.concurrency` -> `concurrency` (rejected as invalid if outside
///   `u32` range)
/// - `spec.image.imageType` -> `image` (informational)
/// - `spec.environmentVariables` -> `environment`
/// - `spec.tracing.sampling` -> `tracing_sampling` (percentage 0-100,
///   merged into `workload_metrics.sampling_percentage` at slice-apply time;
///   non-numeric or out-of-range values are rejected as invalid rather than
///   silently dropped, matching `Telemetry.tracing.randomSamplingPercentage`).
///   This is a Ferrum mesh-model field with **no counterpart in Istio's
///   `networking.istio.io/v1beta1` ProxyConfig CRD** — see the note on the
///   parse below.
fn proxy_config(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> Result<MeshProxyConfig, K8sTranslateError> {
    let scope = istio_policy_scope(options, object, object.spec.get("selector"));

    let concurrency = match object.spec.get("concurrency") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                invalid_resource(
                    object,
                    "ProxyConfig spec.concurrency must be a non-negative integer".to_string(),
                )
            })?;
            Some(u32::try_from(raw).map_err(|_| {
                invalid_resource(
                    object,
                    format!(
                        "ProxyConfig spec.concurrency must fit in u32 (0..={})",
                        u32::MAX
                    ),
                )
            })?)
        }
    };

    let image = object
        .spec
        .get("image")
        .and_then(|img| img.get("imageType"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let environment = object
        .spec
        .get("environmentVariables")
        .map(string_map)
        .unwrap_or_default();

    // Fail closed on a malformed or out-of-range sampling percentage the same
    // way `Telemetry.tracing.randomSamplingPercentage` does: silently
    // accepting one would push an invalid
    // `workload_metrics.sampling_percentage` onto every matching workload and
    // contradict the documented "percentage 0-100" contract. A rejection is
    // surfaced on the resource as `FerrumAccepted=False`/`Invalid`.
    //
    // Reachability: Istio's `proxyconfigs.networking.istio.io` v1beta1 CRD has
    // a *structural* spec schema whose only properties are `selector`,
    // `concurrency`, `image`, and `environmentVariables` — there is no
    // `tracing` property and no `x-kubernetes-preserve-unknown-fields` on
    // `spec`. A `spec.tracing.sampling` applied to a real cluster is therefore
    // pruned by the Kubernetes API server and never reaches the CRD watcher;
    // the field is populated over native `MeshSubscribe` / file / xDS mesh
    // config instead. This branch is deliberate defense-in-depth for any
    // object feed that is not API-server-pruned (and for a future CRD schema
    // that adds the field), not a live K8s admission gate.
    let tracing_sampling = match object
        .spec
        .get("tracing")
        .and_then(|tracing| tracing.get("sampling"))
    {
        None | Some(Value::Null) => None,
        Some(value) => {
            let sampling = value.as_f64().ok_or_else(|| {
                invalid_resource(
                    object,
                    "ProxyConfig spec.tracing.sampling must be a number between 0 and 100"
                        .to_string(),
                )
            })?;
            if !sampling.is_finite() || !(0.0..=100.0).contains(&sampling) {
                return Err(invalid_resource(
                    object,
                    "ProxyConfig spec.tracing.sampling must be between 0 and 100".to_string(),
                ));
            }
            Some(sampling)
        }
    };

    Ok(MeshProxyConfig {
        name: object.metadata.name.clone(),
        namespace: object.metadata.namespace.clone(),
        scope,
        concurrency,
        image,
        environment,
        tracing_sampling,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::k8s::{
        K8sMetadata, K8sTranslationOptions, resource_id, translate_k8s_objects,
    };
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::access_log_filter::AccessLogFilterExpr;
    use crate::modes::mesh::config::ParsedCidr;
    use crate::modes::mesh::policy::{
        MeshAuthzDecision, MeshAuthzProtocol, MeshAuthzRequest, evaluate_mesh_authorization,
    };
    use crate::modes::mesh::slice::MeshSlice;

    fn options() -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    fn options_for_namespace(namespace: &str) -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            namespace.to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    fn proxy_has_plugin(proxy: &Proxy, plugin: &PluginConfig) -> bool {
        proxy
            .plugins
            .iter()
            .any(|assoc| assoc.plugin_config_id == plugin.id)
    }

    fn object(kind: &str, spec: Value) -> K8sObject {
        object_with_metadata(kind, "security.istio.io/v1", "sample", "default", spec)
    }

    fn object_with_metadata(
        kind: &str,
        api_version: &str,
        name: &str,
        namespace: &str,
        spec: Value,
    ) -> K8sObject {
        K8sObject {
            api_version: api_version.to_string(),
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: namespace.to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec,
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn istio_gateway(namespace: &str, name: &str, servers: Value) -> K8sObject {
        object_with_metadata(
            crate::config_sources::k8s::ISTIO_GATEWAY_KIND,
            "networking.istio.io/v1",
            name,
            namespace,
            serde_json::json!({ "servers": servers }),
        )
    }

    fn istio_mesh_config(mesh_yaml: &str) -> K8sObject {
        object_with_metadata(
            "ConfigMap",
            "v1",
            "istio",
            "istio-system",
            serde_json::json!({
                "data": {
                    "mesh": mesh_yaml,
                }
            }),
        )
    }

    fn translated_authorization_policy(spec: Value) -> MeshPolicy {
        let result = translate_k8s_objects(&[object("AuthorizationPolicy", spec)], options())
            .expect("translation succeeds");
        let mesh = result.config.mesh.expect("mesh config");
        mesh.mesh_policies
            .into_iter()
            .next()
            .expect("one translated mesh policy")
    }

    #[test]
    fn translates_authorization_policy() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "DENY",
                    "selector": {"matchLabels": {"app": "api"}},
                    "rules": [{
                        "from": [{"source": {"principals": ["spiffe://cluster.local/ns/default/sa/web"]}}],
                        "to": [{"operation": {"methods": ["POST"], "paths": ["/admin/*"], "ports": ["8080"]}}],
                        "when": [{"key": "request.auth.claims[iss]", "values": ["issuer-a"]}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.mesh_policies.len(), 1);
        assert_eq!(mesh.mesh_policies[0].rules[0].action, PolicyAction::Deny);
        assert_eq!(mesh.mesh_policies[0].rules[0].to[0].ports, vec![8080]);
    }

    #[test]
    fn translates_allow_authorization_policy_without_rules_to_allow_nothing() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "selector": {"matchLabels": {"app": "api"}}
        }));

        assert!(matches!(
            &policy.scope,
            PolicyScope::WorkloadSelector { .. }
        ));
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].action, PolicyAction::Allow);
        assert!(policy.rules[0].never_matches);
        assert!(policy.rules[0].from.is_empty());

        let decision = evaluate_mesh_authorization(
            &MeshSlice {
                mesh_policies: vec![policy],
                ..MeshSlice::default()
            },
            &MeshAuthzRequest::default(),
        );
        assert_eq!(
            decision,
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn translates_namespace_allow_authorization_policy_without_rules_to_allow_nothing() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW"
        }));

        assert!(matches!(
            &policy.scope,
            PolicyScope::Namespace { namespace } if namespace == "default"
        ));
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].action, PolicyAction::Allow);
        assert!(policy.rules[0].never_matches);
    }

    #[test]
    fn root_namespace_authorization_policy_without_selector_is_mesh_wide() {
        let result = translate_k8s_objects(
            &[object_with_metadata(
                "AuthorizationPolicy",
                "security.istio.io/v1",
                "global-deny",
                "istio-config",
                serde_json::json!({
                    "action": "DENY",
                    "rules": [{}]
                }),
            )],
            options_for_namespace("istio-config")
                .with_istio_root_namespace("istio-config".to_string()),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert!(matches!(mesh.mesh_policies[0].scope, PolicyScope::MeshWide));
    }

    #[test]
    fn root_namespace_authorization_policy_selector_is_mesh_wide_by_labels() {
        let result = translate_k8s_objects(
            &[object_with_metadata(
                "AuthorizationPolicy",
                "security.istio.io/v1",
                "global-selector",
                "istio-config",
                serde_json::json!({
                    "action": "ALLOW",
                    "selector": {"matchLabels": {"app": "api"}},
                    "rules": [{}]
                }),
            )],
            options_for_namespace("istio-config")
                .with_istio_root_namespace("istio-config".to_string()),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert!(
            matches!(&mesh.mesh_policies[0].scope, PolicyScope::WorkloadSelector { selector } if selector.namespace.is_none() && selector.labels.get("app") == Some(&"api".to_string()))
        );
    }

    #[test]
    fn translates_authorization_policy_service_target_refs() {
        let result = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Service",
                    "v1",
                    "payments",
                    "default",
                    serde_json::json!({
                        "selector": {"app": "payments"},
                        "ports": [{"port": 8080, "name": "http"}]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "group": "",
                            "kind": "Service",
                            "name": "payments"
                        }],
                        "action": "DENY",
                        "rules": [{
                            "from": [{"source": {"namespaces": ["evil"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect("Service targetRefs must translate");

        let mesh = result.config.mesh.expect("mesh config");
        match &mesh.mesh_policies[0].scope {
            PolicyScope::TargetRefs { attachments } => {
                assert_eq!(attachments.len(), 1);
                match &attachments[0] {
                    PolicyTargetAttachment::Service { namespace, name } => {
                        assert_eq!(namespace, "default");
                        assert_eq!(name, "payments");
                    }
                    other => panic!("expected Service attachment, got {other:?}"),
                }
            }
            other => panic!("expected TargetRefs scope, got {other:?}"),
        }
    }

    #[test]
    fn rejects_authorization_policy_selector_and_target_refs_together() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "selector": {"matchLabels": {"app": "api"}},
                    "targetRefs": [{
                        "kind": "Service",
                        "name": "payments"
                    }],
                    "rules": [{}]
                }),
            )],
            options(),
        )
        .expect_err("selector + targetRefs must fail closed");

        assert!(
            err.to_string()
                .contains("at most one of selector or targetRefs")
        );
    }

    #[test]
    fn rejects_authorization_policy_unsupported_target_refs_kind() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "targetRefs": [{
                        "group": "apps",
                        "kind": "Deployment",
                        "name": "payments"
                    }],
                    "rules": [{}]
                }),
            )],
            options(),
        )
        .expect_err("unsupported targetRefs kind must fail closed");

        assert!(err.to_string().contains("unsupported"));
        assert!(err.to_string().contains("Deployment"));
    }

    #[test]
    fn rejects_authorization_policy_missing_service_target_ref() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "targetRefs": [{
                        "kind": "Service",
                        "name": "missing"
                    }],
                    "rules": [{}]
                }),
            )],
            options(),
        )
        .expect_err("missing Service targetRefs must fail closed");

        assert!(err.to_string().contains("was not found"));
    }

    #[test]
    fn translates_authorization_policy_gateway_target_refs() {
        let result = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Gateway",
                    "gateway.networking.k8s.io/v1",
                    "waypoint",
                    "default",
                    serde_json::json!({
                        "gatewayClassName": "istio-waypoint",
                        "listeners": [{
                            "name": "mesh",
                            "port": 15008,
                            "protocol": "HBONE"
                        }]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "group": "gateway.networking.k8s.io",
                            "kind": "Gateway",
                            "name": "waypoint"
                        }],
                        "action": "ALLOW",
                        "rules": [{
                            "to": [{"operation": {"methods": ["GET"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect("Gateway targetRefs must translate");

        let mesh = result.config.mesh.expect("mesh config");
        match &mesh.mesh_policies[0].scope {
            PolicyScope::TargetRefs { attachments } => match &attachments[0] {
                PolicyTargetAttachment::Gateway { namespace, name } => {
                    assert_eq!(namespace, "default");
                    assert_eq!(name, "waypoint");
                }
                other => panic!("expected Gateway attachment, got {other:?}"),
            },
            other => panic!("expected TargetRefs scope, got {other:?}"),
        }
    }

    #[test]
    fn translates_authorization_policy_gateway_class_target_refs_for_each_supported_class() {
        for class_name in ["istio-waypoint", "ferrum-waypoint"] {
            // Interoperable waypoint classes may be owned by a non-Ferrum
            // controller; presence (not Ferrum ownership) gates acceptance.
            let controller_name = if class_name == "ferrum-waypoint" {
                "ferrum.io/gateway-controller"
            } else {
                "istio.io/gateway-controller"
            };
            let mut gateway_class = object_with_metadata(
                "GatewayClass",
                "gateway.networking.k8s.io/v1",
                class_name,
                "",
                serde_json::json!({ "controllerName": controller_name }),
            );
            gateway_class.metadata.namespace.clear();

            let result = translate_k8s_objects(
                &[
                    gateway_class,
                    object_with_metadata(
                        "Gateway",
                        "gateway.networking.k8s.io/v1",
                        "waypoint",
                        "istio-system",
                        serde_json::json!({
                            "gatewayClassName": class_name,
                            "listeners": [{
                                "name": "mesh",
                                "port": 15008,
                                "protocol": "HBONE"
                            }]
                        }),
                    ),
                    object_with_metadata(
                        "AuthorizationPolicy",
                        "security.istio.io/v1",
                        "class-deny",
                        "istio-system",
                        serde_json::json!({
                            "targetRefs": [{
                                "group": "gateway.networking.k8s.io",
                                "kind": "GatewayClass",
                                "name": class_name
                            }],
                            "action": "DENY",
                            "rules": [{
                                "from": [{"source": {"namespaces": ["evil"]}}]
                            }]
                        }),
                    ),
                ],
                options_for_namespace("istio-system")
                    .with_istio_root_namespace("istio-system".to_string()),
            )
            .unwrap_or_else(|err| panic!("GatewayClass {class_name} must translate: {err}"));

            let mesh = result.config.mesh.expect("mesh config");
            match &mesh.mesh_policies[0].scope {
                PolicyScope::TargetRefs { attachments } => match &attachments[0] {
                    PolicyTargetAttachment::GatewayClass { name } => {
                        assert_eq!(name, class_name);
                    }
                    other => panic!("expected GatewayClass attachment, got {other:?}"),
                },
                other => panic!("expected TargetRefs scope, got {other:?}"),
            }
            assert_eq!(
                mesh.waypoint_bindings[0].gateway_class_name.as_deref(),
                Some(class_name)
            );
        }
    }

    #[test]
    fn translates_authorization_policy_multiple_target_refs_or_semantics() {
        let result = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Service",
                    "v1",
                    "reviews",
                    "default",
                    serde_json::json!({
                        "selector": {"app": "reviews"},
                        "ports": [{"port": 9080}]
                    }),
                ),
                object_with_metadata(
                    "Service",
                    "v1",
                    "ratings",
                    "default",
                    serde_json::json!({
                        "selector": {"app": "ratings"},
                        "ports": [{"port": 9080}]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [
                            {"kind": "Service", "name": "reviews"},
                            {"kind": "Service", "name": "ratings"}
                        ],
                        "action": "DENY",
                        "rules": [{
                            "from": [{"source": {"namespaces": ["evil"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect("multiple Service targetRefs must translate");

        let mesh = result.config.mesh.expect("mesh config");
        match &mesh.mesh_policies[0].scope {
            PolicyScope::TargetRefs { attachments } => {
                assert_eq!(attachments.len(), 2);
                assert!(matches!(
                    &attachments[0],
                    PolicyTargetAttachment::Service { name, .. } if name == "reviews"
                ));
                assert!(matches!(
                    &attachments[1],
                    PolicyTargetAttachment::Service { name, .. } if name == "ratings"
                ));
            }
            other => panic!("expected TargetRefs scope, got {other:?}"),
        }
    }

    /// Istio's AuthorizationPolicy contract lists same-namespace `ServiceEntry`
    /// attachments, but Ferrum has no ServiceEntry-to-waypoint association
    /// model, so accepting one would translate a policy that could never be
    /// enforced on the ServiceEntry's traffic (or, worse, one that latched onto
    /// a same-named Kubernetes Service). It must fail closed, not translate.
    #[test]
    fn rejects_authorization_policy_service_entry_target_refs_until_modeled() {
        let err = translate_k8s_objects(
            &[
                object_with_metadata(
                    "ServiceEntry",
                    "networking.istio.io/v1",
                    "ext",
                    "default",
                    serde_json::json!({
                        "hosts": ["ext.example.com"],
                        "location": "MESH_EXTERNAL",
                        "ports": [{"number": 443, "name": "https", "protocol": "HTTPS"}],
                        "resolution": "DNS",
                        "workloadSelector": {"labels": {"app": "ext"}}
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "group": "networking.istio.io",
                            "kind": "ServiceEntry",
                            "name": "ext"
                        }],
                        "action": "ALLOW",
                        "rules": [{
                            "to": [{"operation": {"methods": ["GET"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect_err("ServiceEntry targetRefs must fail closed until the model exists");

        let message = err.to_string();
        assert!(
            message.contains("ServiceEntry attachments are not supported yet"),
            "diagnostic must scope the refusal to ServiceEntry: {message}"
        );
    }

    /// A ServiceEntry targetRef must fail closed even when a same-named
    /// Kubernetes Service exists in the same namespace — the exact
    /// mis-association a name-only ServiceEntry model would produce.
    #[test]
    fn service_entry_target_ref_does_not_latch_onto_same_named_service() {
        let err = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Service",
                    "v1",
                    "ext",
                    "default",
                    serde_json::json!({
                        "selector": {"app": "ext"},
                        "ports": [{"port": 8080}]
                    }),
                ),
                object_with_metadata(
                    "ServiceEntry",
                    "networking.istio.io/v1",
                    "ext",
                    "default",
                    serde_json::json!({
                        "hosts": ["ext.example.com"],
                        "location": "MESH_EXTERNAL",
                        "ports": [{"number": 443, "name": "https", "protocol": "HTTPS"}],
                        "resolution": "DNS"
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "group": "networking.istio.io",
                            "kind": "ServiceEntry",
                            "name": "ext"
                        }],
                        "action": "DENY",
                        "rules": [{
                            "from": [{"source": {"namespaces": ["evil"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect_err("a same-named Service must not make a ServiceEntry targetRef translate");

        assert!(
            err.to_string()
                .contains("ServiceEntry attachments are not supported yet")
        );
    }

    /// Istio lists Gateway / Service / ServiceEntry `targetRefs` as
    /// same-namespace only. A Gateway API `ReferenceGrant` does not widen the
    /// Istio policy-attachment contract, and Ferrum's CP namespace filter would
    /// drop such a policy before the target DP slice anyway — so accepting it
    /// would report `Accepted` for an inert policy.
    #[test]
    fn rejects_authorization_policy_cross_namespace_service_target_even_with_reference_grant() {
        let err = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Service",
                    "v1",
                    "payments",
                    "other",
                    serde_json::json!({
                        "selector": {"app": "payments"},
                        "ports": [{"port": 8080}]
                    }),
                ),
                object_with_metadata(
                    "ReferenceGrant",
                    "gateway.networking.k8s.io/v1beta1",
                    "allow-authz",
                    "other",
                    serde_json::json!({
                        "from": [{
                            "group": "security.istio.io",
                            "kind": "AuthorizationPolicy",
                            "namespace": "default"
                        }],
                        "to": [{
                            "group": "",
                            "kind": "Service",
                            "name": "payments"
                        }]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "kind": "Service",
                            "name": "payments",
                            "namespace": "other"
                        }],
                        "action": "DENY",
                        "rules": [{
                            "from": [{"source": {"namespaces": ["evil"]}}]
                        }]
                    }),
                ),
            ],
            options().with_source_namespaces(vec!["default".to_string(), "other".to_string()]),
        )
        .expect_err("a ReferenceGrant must not authorize a cross-namespace targetRef");

        let message = err.to_string();
        assert!(
            message.contains("same-namespace only"),
            "diagnostic must state the same-namespace contract: {message}"
        );
        assert!(
            !message.contains("ReferenceGrant"),
            "the ReferenceGrant path is gone; the diagnostic must not suggest it: {message}"
        );
    }

    #[test]
    fn rejects_authorization_policy_cross_namespace_gateway_target_ref() {
        let err = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Gateway",
                    "gateway.networking.k8s.io/v1",
                    "waypoint",
                    "other",
                    serde_json::json!({
                        "gatewayClassName": "istio-waypoint",
                        "listeners": [{
                            "name": "mesh",
                            "port": 15008,
                            "protocol": "HBONE"
                        }]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "group": "gateway.networking.k8s.io",
                            "kind": "Gateway",
                            "name": "waypoint",
                            "namespace": "other"
                        }],
                        "rules": [{}]
                    }),
                ),
            ],
            options().with_source_namespaces(vec!["default".to_string(), "other".to_string()]),
        )
        .expect_err("cross-namespace Gateway targetRefs must fail closed");

        assert!(err.to_string().contains("same-namespace only"));
    }

    /// An explicit `namespace` that simply repeats the policy's own namespace is
    /// legal (Istio: "when unspecified, the local namespace is inferred").
    #[test]
    fn accepts_explicit_same_namespace_target_ref() {
        let result = translate_k8s_objects(
            &[
                object_with_metadata(
                    "Service",
                    "v1",
                    "payments",
                    "default",
                    serde_json::json!({
                        "selector": {"app": "payments"},
                        "ports": [{"port": 8080}]
                    }),
                ),
                object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "targetRefs": [{
                            "kind": "Service",
                            "name": "payments",
                            "namespace": "default"
                        }],
                        "action": "DENY",
                        "rules": [{
                            "from": [{"source": {"namespaces": ["evil"]}}]
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect("an explicit same-namespace targetRef must translate");

        let mesh = result.config.mesh.expect("mesh config");
        assert!(matches!(
            &mesh.mesh_policies[0].scope,
            PolicyScope::TargetRefs { attachments }
                if matches!(
                    &attachments[0],
                    PolicyTargetAttachment::Service { namespace, name }
                        if namespace == "default" && name == "payments"
                )
        ));
    }

    #[test]
    fn translates_missing_action_authorization_policy_without_rules_to_allow_nothing() {
        let policy = translated_authorization_policy(serde_json::json!({}));

        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].action, PolicyAction::Allow);
        assert!(policy.rules[0].never_matches);
    }

    #[test]
    fn translates_deny_authorization_policy_without_rules_to_noop() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "DENY"
        }));

        assert_eq!(policy.rules, Vec::new());
    }

    #[test]
    fn translates_audit_authorization_policy_without_rules_to_noop() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "AUDIT"
        }));

        assert_eq!(policy.rules, Vec::new());
    }

    #[test]
    fn translates_service_entry() {
        let result = translate_k8s_objects(
            &[object(
                "ServiceEntry",
                serde_json::json!({
                    "hosts": ["api.EXAMPLE.com"],
                    "resolution": "DNS",
                    "ports": [{"number": 443, "name": "https", "protocol": "TLS"}]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.service_entries[0].hosts, vec!["api.example.com"]);
        assert_eq!(mesh.service_entries[0].ports[0].protocol, AppProtocol::Tls);
        assert_eq!(
            mesh.service_entries[0].export_to,
            vec!["*"],
            "Istio's omitted ServiceEntry exportTo must remain public"
        );
    }

    #[test]
    fn service_entry_export_to_is_strict_and_preserves_istio_public_default() {
        let translate = |export_to: Option<Value>| {
            let mut spec = serde_json::json!({
                "hosts": ["api.example.com"],
                "ports": [{"number": 443, "name": "https", "protocol": "TLS"}]
            });
            if let Some(export_to) = export_to {
                spec["exportTo"] = export_to;
            }
            translate_k8s_objects(&[object("ServiceEntry", spec)], options())
        };

        for declared in [None, Some(serde_json::json!([]))] {
            let result = translate(declared).expect("public default must translate");
            let mesh = result.config.mesh.expect("mesh config");
            assert_eq!(mesh.service_entries[0].export_to, vec!["*"]);
        }

        let result = translate(Some(serde_json::json!([".", " beta "])))
            .expect("valid explicit visibility must translate");
        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.service_entries[0].export_to, vec![".", "beta"]);

        for invalid in [
            serde_json::json!("*"),
            serde_json::json!([7]),
            serde_json::json!(["*", "beta"]),
            serde_json::json!(["~"]),
            serde_json::json!([""]),
        ] {
            let error = translate(Some(invalid))
                .expect_err("malformed ServiceEntry exportTo must fail closed");
            assert!(
                error.to_string().contains("ServiceEntry spec.exportTo"),
                "{error}"
            );
        }
    }

    #[test]
    fn service_entry_refuses_malformed_fields_instead_of_dropping_them() {
        let translate = |patch: Value| {
            let mut spec = serde_json::json!({
                "hosts": ["api.example.com"],
                "resolution": "STATIC",
                "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
                "endpoints": [{"address": "203.0.113.10", "ports": {"https": 8443}}]
            });
            for (key, value) in patch.as_object().expect("patch object") {
                spec[key] = value.clone();
            }
            translate_k8s_objects(&[object("ServiceEntry", spec)], options())
        };

        for (patch, expected) in [
            (
                serde_json::json!({"location": "MESH_ELSEWHERE"}),
                "spec.location must be",
            ),
            (
                serde_json::json!({"resolution": "LOGICAL_DNS"}),
                "spec.resolution must be",
            ),
            (
                serde_json::json!({"ports": [{"name": "https", "protocol": "TLS"}]}),
                "ports[].number is required",
            ),
            (
                serde_json::json!({"ports": [{"number": "443", "name": "https"}]}),
                "ports[].number is required",
            ),
            (
                serde_json::json!({"endpoints": [{"ports": {"https": 8443}}]}),
                "endpoints[].address is required",
            ),
            (
                serde_json::json!({"endpoints": [{"address": "203.0.113.10", "ports": {"https": "8443"}}]}),
                "endpoints[].ports values must be integer",
            ),
        ] {
            let error = translate(patch.clone())
                .expect_err("malformed ServiceEntry field must refuse the resource");
            assert!(
                error.to_string().contains(expected),
                "patch {patch}: unexpected error {error}"
            );
        }

        // Istio-valid values that used to be silently remapped still translate.
        let result = translate(serde_json::json!({
            "resolution": "DNS_ROUND_ROBIN",
            "location": "MESH_INTERNAL",
            "endpoints": [
                {"address": "203.0.113.10"},
                {"network": "remote-network", "ports": {"https": 8443}}
            ]
        }))
        .expect("Istio-valid ServiceEntry translates");
        let mesh = result.config.mesh.expect("mesh config");
        let entry = &mesh.service_entries[0];
        assert_eq!(entry.resolution, Resolution::Dns);
        assert_eq!(entry.location, ServiceEntryLocation::MeshInternal);
        assert_eq!(entry.endpoints.len(), 1, "network-only endpoint is skipped");
    }

    #[test]
    fn service_entry_udp_port_classifies_as_udp_app_protocol() {
        // An Istio ServiceEntry port with `protocol: UDP` must classify as the
        // distinct `AppProtocol::Udp` (mirroring the K8s Service L4 mapping), NOT
        // the `Unknown` (HTTP-family) catch-all it landed in before — otherwise a
        // UDP ServiceEntry would be mis-routed into HTTP/stream materialization.
        // The ServiceEntry `protocol` field is the L4 transport descriptor.
        let result = translate_k8s_objects(
            &[object(
                "ServiceEntry",
                serde_json::json!({
                    "hosts": ["dns.external.com"],
                    "resolution": "DNS",
                    "ports": [{"number": 53, "name": "dns", "protocol": "UDP"}]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.service_entries[0].ports[0].port, 53);
        assert_eq!(
            mesh.service_entries[0].ports[0].protocol,
            AppProtocol::Udp,
            "ServiceEntry protocol: UDP must classify as AppProtocol::Udp"
        );
    }

    #[test]
    fn app_protocol_classifies_udp_token() {
        // Direct unit on the ServiceEntry protocol classifier: `udp`/`UDP` →
        // `Udp`; an unrecognized transport (e.g. sctp) stays `Unknown`; the
        // existing recognized tokens are unaffected.
        assert_eq!(app_protocol(Some("udp")), AppProtocol::Udp);
        assert_eq!(app_protocol(Some("UDP")), AppProtocol::Udp);
        assert_eq!(app_protocol(Some("tcp")), AppProtocol::Tcp);
        assert_eq!(app_protocol(Some("sctp")), AppProtocol::Unknown);
        assert_eq!(app_protocol(None), AppProtocol::Unknown);
    }

    #[test]
    fn app_protocol_classifies_https_as_tls() {
        // `HTTPS` is a recognized Istio port protocol, not the `Unknown`
        // catch-all: it classifies as `Tls` like the Kubernetes Service and
        // Gateway API classifiers, so the EgressGateway re-originates TLS to
        // it. A misspelling still stays `Unknown`.
        assert_eq!(app_protocol(Some("HTTPS")), AppProtocol::Tls);
        assert_eq!(app_protocol(Some("https")), AppProtocol::Tls);
        assert_eq!(app_protocol(Some("TLS")), AppProtocol::Tls);
        assert_eq!(app_protocol(Some("HTPS")), AppProtocol::Unknown);
        // Still HTTP-family for the status writer's stream/wildcard checks.
        assert!(!service_entry_port_protocol_is_stream_family(Some("HTTPS")));
        assert!(!service_entry_port_protocol_is_udp(Some("HTTPS")));
    }

    #[test]
    fn rejects_istio_ports_outside_kubernetes_range() {
        let err = translate_k8s_objects(
            &[object(
                "ServiceEntry",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "ports": [{"number": 70000, "name": "http", "protocol": "HTTP"}]
                }),
            )],
            options(),
        )
        .expect_err("invalid port must fail closed");

        assert!(err.to_string().contains("ports[].number"));
        assert!(err.to_string().contains("70000"));
    }

    #[test]
    fn rejects_authorization_policy_ports_outside_kubernetes_range() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["70000"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid AuthorizationPolicy port must fail closed");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.ports"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "ports out-of-range diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("70000"),
            "ports out-of-range diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn preserves_authorization_policy_wildcard_ports() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["*"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("wildcard AuthorizationPolicy port must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.ports.is_empty());
        assert_eq!(request.port_patterns, vec!["*"]);
    }

    #[test]
    fn preserves_authorization_policy_prefix_port_patterns() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["8*"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("prefix AuthorizationPolicy port pattern must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.ports.is_empty());
        assert_eq!(request.port_patterns, vec!["8*"]);
    }

    #[test]
    fn preserves_authorization_policy_suffix_port_patterns() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["*43"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("suffix AuthorizationPolicy port pattern must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.ports.is_empty());
        assert_eq!(request.port_patterns, vec!["*43"]);
    }

    #[test]
    fn preserves_authorization_policy_boundary_admissible_port_patterns() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {
                            "ports": ["*", "8*", "65535*", "*0", "*443", "*0001"]
                        }}]
                    }]
                }),
            )],
            options(),
        )
        .expect("boundary-admissible ports patterns must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.ports.is_empty());
        assert_eq!(
            request.port_patterns,
            vec!["*", "8*", "65535*", "*0", "*443", "*0001"]
        );
    }

    #[test]
    fn rejects_authorization_policy_impossible_ports_patterns_without_echoing_raw() {
        for raw in [
            "0*", "00001*", "65536*", "70000*", "99999*", "*70000", "*99999",
        ] {
            let err = translate_k8s_objects(
                &[object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "action": "ALLOW",
                        "rules": [{
                            "to": [{"operation": {"ports": [raw]}}]
                        }]
                    }),
                )],
                options(),
            )
            .expect_err("impossible ports pattern must fail closed");
            let message = err.to_string();
            assert!(
                message.contains("rules[].to[].operation.ports"),
                "ports diagnostic must name the field for {raw:?}: {message}"
            );
            assert!(
                message.contains("inadmissible port pattern"),
                "ports diagnostic must use pattern-admission wording for {raw:?}: {message}"
            );
            assert!(
                !message.contains(raw),
                "ports pattern-admission diagnostic must not echo {raw:?}: {message}"
            );
        }
    }

    #[test]
    fn rejects_authorization_policy_mid_string_port_patterns() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["8*9"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("mid-string AuthorizationPolicy port pattern is unsupported");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.ports"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "ports mid-string diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("8*9"),
            "ports mid-string diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn rejects_authorization_policy_non_numeric_non_pattern_ports() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"ports": ["http"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("named AuthorizationPolicy port is not representable");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.ports"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "ports named-value diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("http"),
            "ports named-value diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn validates_later_authorization_policy_to_entries_after_unconstrained_match() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [
                            {"operation": {}},
                            {"operation": {"ports": ["70000"]}}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("later invalid AuthorizationPolicy port must still fail closed");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.ports"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "later ports diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("70000"),
            "later ports diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn rejects_unsupported_authorization_policy_operation_fields() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "DENY",
                    "rules": [{
                        "to": [{"operation": {"someUnsupportedField": ["foo"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("unsupported operation fields must fail closed");

        assert!(
            err.to_string()
                .contains("rules[].to[].operation[\"someUnsupportedField\"]")
        );
        assert!(err.to_string().contains("unsupported"));
    }

    #[test]
    fn rejects_unsupported_authorization_policy_when_key() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "DENY",
                    "rules": [{
                        "when": [{
                            "key": "destination.labels[app]",
                            "values": ["payments"]
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("unsupported when keys must fail closed");

        assert!(
            err.to_string()
                .contains("rules[].when[0].key \"destination.labels[app]\" is unsupported")
        );
        assert!(err.to_string().contains("unsupported"));
    }

    #[test]
    fn rejects_authorization_policy_when_without_values() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "DENY",
                    "rules": [{
                        "when": [{
                            "key": "connection.sni"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("when conditions without values/notValues must fail closed");

        assert!(err.to_string().contains("rules[].when[0]"));
        assert!(err.to_string().contains("values or notValues"));
    }

    #[test]
    fn rejects_malformed_authorization_policy_ip_when_value() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "DENY",
                    "rules": [{
                        "when": [{
                            "key": "source.ip",
                            "values": ["10.0.0.0/40"]
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("malformed source.ip when CIDR must fail closed");

        assert!(err.to_string().contains("rules[].when[0].values[0]"));
        assert!(err.to_string().contains("10.0.0.0/40"));
        assert!(err.to_string().contains("prefix length"));
    }

    #[test]
    fn translates_authorization_policy_negative_match_fields() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "selector": {"matchLabels": {"app": "api"}},
            "rules": [{
                "to": [{"operation": {
                    "methods": ["GET"],
                    "notMethods": ["POST", "DELETE"],
                    "notPaths": ["/admin/*"],
                    "notHosts": ["evil.example.com"],
                    "notPorts": ["8080"]
                }}]
            }]
        }));

        assert_eq!(policy.rules.len(), 1);
        let operation = &policy.rules[0].to[0];
        assert_eq!(operation.methods, vec!["GET".to_string()]);
        assert_eq!(
            operation.not_methods,
            vec!["POST".to_string(), "DELETE".to_string()]
        );
        assert_eq!(operation.not_paths, vec!["/admin/*".to_string()]);
        // Host is normalised to ASCII-lowercase at config-load time.
        assert_eq!(operation.not_hosts, vec!["evil.example.com".to_string()]);
        assert_eq!(operation.not_ports, vec![8080]);
    }

    #[test]
    fn negative_match_operation_alone_is_constrained() {
        // An operation that has ONLY negative-match fields is still a
        // constraint — the translator must not collapse it to "any".
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "selector": {"matchLabels": {"app": "api"}},
            "rules": [{
                "to": [{"operation": {"notMethods": ["POST"]}}]
            }]
        }));

        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].to.len(), 1);
        assert_eq!(policy.rules[0].to[0].not_methods, vec!["POST".to_string()]);
        assert!(policy.rules[0].to[0].methods.is_empty());
    }

    #[test]
    fn preserves_authorization_policy_not_ports_wildcard_pattern() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"notPorts": ["8*"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("wildcard notPorts patterns must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.not_ports.is_empty());
        assert_eq!(request.not_port_patterns, vec!["8*"]);
    }

    #[test]
    fn preserves_authorization_policy_not_ports_suffix_and_literal_mix() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {
                            "ports": ["9090"],
                            "notPorts": ["8080", "*443", "*"]
                        }}]
                    }]
                }),
            )],
            options(),
        )
        .expect("mixed literal/wildcard notPorts must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert_eq!(request.ports, vec![9090]);
        assert_eq!(request.not_ports, vec![8080]);
        assert_eq!(request.not_port_patterns, vec!["*443", "*"]);
    }

    #[test]
    fn rejects_authorization_policy_not_ports_mid_string_pattern() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"notPorts": ["8*9"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("mid-string notPorts patterns must fail closed");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.notPorts"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "notPorts mid-string diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("8*9"),
            "notPorts mid-string diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn rejects_authorization_policy_not_ports_named_port() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"notPorts": ["http"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("named notPorts must fail closed");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.notPorts"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "notPorts named-value diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("http"),
            "notPorts named-value diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn rejects_authorization_policy_not_ports_outside_kubernetes_range() {
        let err = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {"notPorts": ["70000"]}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid notPorts must fail closed");

        let message = err.to_string();
        assert!(message.contains("rules[].to[].operation.notPorts"));
        assert!(
            message.contains("must be a numeric port in 1..=65535 or an admissible port pattern"),
            "notPorts out-of-range diagnostic must use the field-specific no-echo wording: {message}"
        );
        assert!(
            !message.contains("70000"),
            "notPorts out-of-range diagnostic must not echo the operator-supplied value: {message}"
        );
    }

    #[test]
    fn preserves_authorization_policy_not_ports_boundary_admissible_patterns() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "to": [{"operation": {
                            "notPorts": ["*", "8*", "65535*", "*0", "*443", "*0001"]
                        }}]
                    }]
                }),
            )],
            options(),
        )
        .expect("boundary-admissible notPorts patterns must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let request = &mesh.mesh_policies[0].rules[0].to[0];
        assert!(request.not_ports.is_empty());
        assert_eq!(
            request.not_port_patterns,
            vec!["*", "8*", "65535*", "*0", "*443", "*0001"]
        );
    }

    #[test]
    fn rejects_authorization_policy_impossible_not_ports_patterns_without_echoing_raw() {
        for raw in [
            "0*", "00001*", "65536*", "70000*", "99999*", "*70000", "*99999",
        ] {
            let err = translate_k8s_objects(
                &[object(
                    "AuthorizationPolicy",
                    serde_json::json!({
                        "action": "ALLOW",
                        "rules": [{
                            "to": [{"operation": {"notPorts": [raw]}}]
                        }]
                    }),
                )],
                options(),
            )
            .expect_err("impossible notPorts pattern must fail closed");
            let message = err.to_string();
            assert!(
                message.contains("rules[].to[].operation.notPorts"),
                "notPorts diagnostic must name the field for {raw:?}: {message}"
            );
            assert!(
                message.contains("inadmissible port pattern"),
                "notPorts diagnostic must use pattern-admission wording for {raw:?}: {message}"
            );
            assert!(
                !message.contains(raw),
                "notPorts pattern-admission diagnostic must not echo {raw:?}: {message}"
            );
        }
    }

    #[test]
    fn authorization_policy_negative_match_round_trip_decision() {
        // ALLOW with methods=[GET] AND notPaths=[/admin/*]:
        // - GET /api allowed (positive method match, negative path mismatch)
        // - GET /admin/users denied (positive method match BUT negative path matches → rule fails → implicit deny)
        // - POST /api denied (positive method does not match → implicit deny)
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "selector": {"matchLabels": {"app": "api"}},
                    "rules": [{
                        "to": [{"operation": {
                            "methods": ["GET"],
                            "notPaths": ["/admin/*"]
                        }}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let slice = MeshSlice {
            mesh_policies: mesh.mesh_policies,
            ..MeshSlice::default()
        };

        let get_api = MeshAuthzRequest {
            method: Some("GET".to_string()),
            path: Some("/api/items".to_string()),
            ..MeshAuthzRequest::default()
        };
        let get_admin = MeshAuthzRequest {
            method: Some("GET".to_string()),
            path: Some("/admin/users".to_string()),
            ..MeshAuthzRequest::default()
        };
        let post_api = MeshAuthzRequest {
            method: Some("POST".to_string()),
            path: Some("/api/items".to_string()),
            ..MeshAuthzRequest::default()
        };

        assert_eq!(
            evaluate_mesh_authorization(&slice, &get_api),
            MeshAuthzDecision::Allow
        );
        assert!(matches!(
            evaluate_mesh_authorization(&slice, &get_admin),
            MeshAuthzDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_mesh_authorization(&slice, &post_api),
            MeshAuthzDecision::Deny { .. }
        ));
    }

    #[test]
    fn rejects_peer_authentication_port_level_mtls_outside_kubernetes_range() {
        let err = translate_k8s_objects(
            &[object(
                "PeerAuthentication",
                serde_json::json!({
                    "mtls": {"mode": "PERMISSIVE"},
                    "portLevelMtls": {
                        "70000": {"mode": "STRICT"}
                    }
                }),
            )],
            options(),
        )
        .expect_err("invalid PeerAuthentication port must fail closed");

        assert!(err.to_string().contains("portLevelMtls"));
        assert!(err.to_string().contains("70000"));
    }

    #[test]
    fn root_namespace_peer_authentication_without_nonempty_selector_is_mesh_wide() {
        for selector in [
            None,
            Some(Value::Null),
            Some(serde_json::json!({"matchLabels": {}})),
        ] {
            let mut spec = serde_json::json!({
                "mtls": {"mode": "STRICT"}
            });
            if let Some(selector) = selector {
                spec["selector"] = selector;
            }
            let mut peer_auth = object("PeerAuthentication", spec);
            peer_auth.metadata.namespace = "istio-config".to_string();

            let result = translate_k8s_objects(
                &[peer_auth],
                options_for_namespace("istio-config")
                    .with_istio_root_namespace("istio-config".to_string()),
            )
            .expect("translation succeeds");

            let mesh = result.config.mesh.expect("mesh config");
            assert!(matches!(
                mesh.peer_authentications[0].scope,
                PolicyScope::MeshWide
            ));
        }
    }

    #[test]
    fn empty_peer_authentication_selectors_are_namespace_scoped() {
        for (case, selector) in [
            ("null", Value::Null),
            ("empty matchLabels", serde_json::json!({"matchLabels": {}})),
        ] {
            let result = translate_k8s_objects(
                &[object(
                    "PeerAuthentication",
                    serde_json::json!({
                        "selector": selector,
                        "mtls": {"mode": "STRICT"},
                        "portLevelMtls": {
                            "8080": {"mode": "DISABLE"}
                        }
                    }),
                )],
                options(),
            )
            .expect("translation succeeds");

            let mesh = result.config.mesh.expect("mesh config");
            let peer_auth = &mesh.peer_authentications[0];
            assert!(
                matches!(
                    &peer_auth.scope,
                    PolicyScope::Namespace { namespace } if namespace == "default"
                ),
                "{case} selector must use namespace scope, not a workload selector"
            );
            assert_eq!(
                crate::modes::mesh::slice::resolve_effective_mtls_mode(
                    std::slice::from_ref(peer_auth),
                    "default",
                    &HashMap::<String, String>::new(),
                    8080,
                ),
                MtlsMode::Strict,
                "portLevelMtls must remain ignored for a {case} selector"
            );
        }
    }

    #[test]
    fn rejects_virtual_service_destination_ports_outside_kubernetes_range() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 70000}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid VirtualService destination port must fail closed");

        assert!(err.to_string().contains("route.destination.port.number"));
        assert!(err.to_string().contains("70000"));
    }

    #[test]
    fn translates_workload_entry_vm_metadata() {
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "VM-API.Example",
                    "serviceAccount": "api",
                    "service": "api",
                    "network": "network-a",
                    "cluster": "cluster-a",
                    "labels": {"app": "api"},
                    "ports": {"http": 8080}
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let workload = &mesh.workloads[0];
        assert_eq!(workload.addresses, vec!["vm-api.example"]);
        assert_eq!(workload.network.as_deref(), Some("network-a"));
        assert_eq!(workload.cluster.as_deref(), Some("cluster-a"));
        assert_eq!(
            workload.spiffe_id.as_str(),
            "spiffe://cluster.local/ns/default/sa/api"
        );
        assert_eq!(workload.service_account.as_deref(), Some("api"));
    }

    #[test]
    fn workload_entry_cross_namespace_service_host_fails_closed() {
        let err = translate_k8s_objects(
            &[object_with_metadata(
                "WorkloadEntry",
                "networking.istio.io/v1",
                "vm-reviews",
                "default",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "service": "reviews.prod.svc.cluster.local"
                }),
            )],
            options().with_source_namespaces(Vec::new()),
        )
        .expect_err("unauthorized cross-namespace WorkloadEntry service host must fail closed");

        let err = err.to_string();
        assert!(
            err.contains("WorkloadEntry.service"),
            "error should mention WorkloadEntry.service: {err}"
        );
        assert!(
            err.contains("reviews.prod.svc.cluster.local"),
            "error should include the offending host: {err}"
        );
        assert!(
            err.contains("cross-namespace"),
            "error should identify the cross-namespace reference: {err}"
        );
        assert!(
            err.contains("ReferenceGrant"),
            "error should require a ReferenceGrant: {err}"
        );
    }

    #[test]
    fn workload_entry_cross_namespace_service_host_requires_authoritative_service() {
        let grant = object_with_metadata(
            "ReferenceGrant",
            "gateway.networking.k8s.io/v1beta1",
            "allow-we",
            "prod",
            serde_json::json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "WorkloadEntry",
                    "namespace": "default"
                }],
                "to": [{
                    "group": "",
                    "kind": "Service",
                    "name": "reviews"
                }]
            }),
        );
        let err = translate_k8s_objects(
            &[
                grant,
                object_with_metadata(
                    "WorkloadEntry",
                    "networking.istio.io/v1",
                    "vm-reviews",
                    "default",
                    serde_json::json!({
                        "address": "10.0.1.5",
                        "serviceAccount": "reviews-vm",
                        "service": "reviews.prod.svc.cluster.local"
                    }),
                ),
            ],
            options().with_source_namespaces(Vec::new()),
        )
        .expect_err("missing target Service must fail closed");

        let err = err.to_string();
        assert!(
            err.contains("not present in the translated inventory"),
            "error should mention missing Service inventory: {err}"
        );
    }

    fn reference_grant_workload_entry_to_service(
        grant_namespace: &str,
        from_namespace: &str,
        service_name: &str,
    ) -> K8sObject {
        object_with_metadata(
            "ReferenceGrant",
            "gateway.networking.k8s.io/v1beta1",
            "allow-we",
            grant_namespace,
            serde_json::json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "WorkloadEntry",
                    "namespace": from_namespace
                }],
                "to": [{
                    "group": "",
                    "kind": "Service",
                    "name": service_name
                }]
            }),
        )
    }

    fn service_in_namespace(name: &str, namespace: &str, port: u16) -> K8sObject {
        let mut service = object_with_metadata(
            "Service",
            "v1",
            name,
            namespace,
            serde_json::json!({
                "ports": [{"port": port, "name": "http", "targetPort": port}]
            }),
        );
        service.metadata.name = name.to_string();
        service.metadata.namespace = namespace.to_string();
        service
    }

    #[test]
    fn workload_entry_cross_namespace_service_attaches_when_authorized() {
        let result = translate_k8s_objects(
            &[
                service_in_namespace("reviews", "prod", 9080),
                reference_grant_workload_entry_to_service("prod", "vms", "reviews"),
                object_with_metadata(
                    "WorkloadEntry",
                    "networking.istio.io/v1",
                    "vm-reviews",
                    "vms",
                    serde_json::json!({
                        "address": "10.9.0.5",
                        "serviceAccount": "reviews-vm",
                        "service": "reviews.prod.svc.cluster.local",
                        "ports": {"http": 9080}
                    }),
                ),
            ],
            options()
                .with_source_namespaces(Vec::new())
                .with_pod_discovery_enabled(true),
        )
        .expect("authorized cross-namespace WorkloadEntry must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let workload = mesh
            .workloads
            .iter()
            .find(|workload| workload.addresses.iter().any(|a| a == "10.9.0.5"))
            .expect("WorkloadEntry address must surface");
        assert_eq!(workload.namespace, "vms");
        assert_eq!(workload.service_name, "reviews");
        assert_eq!(workload.service_namespace.as_deref(), Some("prod"));
        assert_eq!(workload.attached_service_namespace(), "prod");
        assert_eq!(
            workload.spiffe_id.as_str(),
            "spiffe://cluster.local/ns/vms/sa/reviews-vm"
        );

        let service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "prod" && service.name == "reviews")
            .expect("target Service must materialize");
        assert!(
            service
                .workloads
                .iter()
                .any(|reference| reference.spiffe_id == workload.spiffe_id),
            "MeshService.workloads must reference the cross-namespace WorkloadEntry"
        );

        let matched =
            crate::modes::mesh::matched_local_service_workloads(service, &mesh.workloads, None);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].addresses, vec!["10.9.0.5".to_string()]);
    }

    #[test]
    fn workload_entry_cross_namespace_wrong_grant_or_stale_target_fails_closed() {
        let service = service_in_namespace("reviews", "prod", 9080);
        let wrong_from = object_with_metadata(
            "ReferenceGrant",
            "gateway.networking.k8s.io/v1beta1",
            "wrong-from",
            "prod",
            serde_json::json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "WorkloadEntry",
                    "namespace": "other-vms"
                }],
                "to": [{ "group": "", "kind": "Service", "name": "reviews" }]
            }),
        );
        let err = translate_k8s_objects(
            &[
                service.clone(),
                wrong_from,
                object_with_metadata(
                    "WorkloadEntry",
                    "networking.istio.io/v1",
                    "vm-reviews",
                    "vms",
                    serde_json::json!({
                        "address": "10.9.0.5",
                        "service": "reviews.prod.svc.cluster.local"
                    }),
                ),
            ],
            options().with_source_namespaces(Vec::new()),
        )
        .expect_err("ReferenceGrant from the wrong namespace must fail closed");
        assert!(err.to_string().contains("ReferenceGrant"));

        let wrong_to = object_with_metadata(
            "ReferenceGrant",
            "gateway.networking.k8s.io/v1beta1",
            "wrong-to",
            "prod",
            serde_json::json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "WorkloadEntry",
                    "namespace": "vms"
                }],
                "to": [{ "group": "", "kind": "Service", "name": "other" }]
            }),
        );
        let err = translate_k8s_objects(
            &[
                service,
                wrong_to,
                object_with_metadata(
                    "WorkloadEntry",
                    "networking.istio.io/v1",
                    "vm-reviews",
                    "vms",
                    serde_json::json!({
                        "address": "10.9.0.5",
                        "service": "reviews.prod.svc.cluster.local"
                    }),
                ),
            ],
            options().with_source_namespaces(Vec::new()),
        )
        .expect_err("ReferenceGrant to the wrong Service name must fail closed");
        assert!(err.to_string().contains("ReferenceGrant"));
    }

    #[test]
    fn workload_entry_cross_namespace_update_retargets_and_delete_withdraws() {
        let prod = service_in_namespace("reviews", "prod", 9080);
        let staging = service_in_namespace("reviews", "staging", 9080);
        let grant_prod = reference_grant_workload_entry_to_service("prod", "vms", "reviews");
        let grant_staging = reference_grant_workload_entry_to_service("staging", "vms", "reviews");
        let workload_prod = object_with_metadata(
            "WorkloadEntry",
            "networking.istio.io/v1",
            "vm-reviews",
            "vms",
            serde_json::json!({
                "address": "10.9.0.5",
                "serviceAccount": "reviews-vm",
                "service": "reviews.prod.svc.cluster.local"
            }),
        );
        let opts = options()
            .with_source_namespaces(Vec::new())
            .with_pod_discovery_enabled(true);

        let created = translate_k8s_objects(
            &[prod.clone(), grant_prod.clone(), workload_prod.clone()],
            opts.clone(),
        )
        .expect("create");
        let mesh = created.config.mesh.as_ref().expect("mesh");
        let prod_service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "prod" && service.name == "reviews")
            .expect("prod service");
        assert_eq!(prod_service.workloads.len(), 1);

        let workload_staging = object_with_metadata(
            "WorkloadEntry",
            "networking.istio.io/v1",
            "vm-reviews",
            "vms",
            serde_json::json!({
                "address": "10.9.0.5",
                "serviceAccount": "reviews-vm",
                "service": "reviews.staging.svc.cluster.local"
            }),
        );
        let updated = translate_k8s_objects(
            &[
                prod.clone(),
                staging.clone(),
                grant_prod.clone(),
                grant_staging,
                workload_staging,
            ],
            opts.clone(),
        )
        .expect("update retarget");
        let mesh = updated.config.mesh.as_ref().expect("mesh");
        let prod_service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "prod" && service.name == "reviews")
            .expect("prod service");
        let staging_service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "staging" && service.name == "reviews")
            .expect("staging service");
        assert!(
            prod_service.workloads.is_empty(),
            "update must withdraw the previous Service attachment"
        );
        assert_eq!(staging_service.workloads.len(), 1);
        let workload = mesh
            .workloads
            .iter()
            .find(|workload| workload.addresses.iter().any(|a| a == "10.9.0.5"))
            .expect("workload");
        assert_eq!(workload.service_namespace.as_deref(), Some("staging"));

        let deleted = translate_k8s_objects(&[prod, staging, grant_prod], opts).expect("delete");
        let mesh = deleted.config.mesh.as_ref().expect("mesh");
        assert!(
            mesh.workloads
                .iter()
                .all(|workload| !workload.addresses.iter().any(|a| a == "10.9.0.5")),
            "deleting the WorkloadEntry must withdraw the workload"
        );
        assert!(
            mesh.services
                .iter()
                .filter(|service| service.name == "reviews")
                .all(|service| service.workloads.is_empty()),
            "no Service may retain the withdrawn WorkloadEntry ref"
        );
    }

    #[test]
    fn workload_entry_cross_namespace_does_not_attach_unintended_same_name_service() {
        let result = translate_k8s_objects(
            &[
                service_in_namespace("reviews", "prod", 9080),
                service_in_namespace("reviews", "default", 9080),
                reference_grant_workload_entry_to_service("prod", "vms", "reviews"),
                object_with_metadata(
                    "WorkloadEntry",
                    "networking.istio.io/v1",
                    "vm-reviews",
                    "vms",
                    serde_json::json!({
                        "address": "10.9.0.5",
                        "serviceAccount": "reviews-vm",
                        "service": "reviews.prod.svc.cluster.local"
                    }),
                ),
            ],
            options()
                .with_source_namespaces(Vec::new())
                .with_pod_discovery_enabled(true),
        )
        .expect("authorized cross-namespace attachment");

        let mesh = result.config.mesh.expect("mesh");
        let default_service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "default" && service.name == "reviews")
            .expect("same-name Service in WorkloadEntry namespace");
        assert!(
            default_service.workloads.is_empty(),
            "must not widen attachment to an unintended same-name Service"
        );
        let prod_service = mesh
            .services
            .iter()
            .find(|service| service.namespace == "prod" && service.name == "reviews")
            .expect("intended Service");
        assert_eq!(prod_service.workloads.len(), 1);
    }

    #[test]
    fn workload_entry_two_label_cross_namespace_service_host_is_preserved() {
        let mut prod_service = object(
            "Service",
            serde_json::json!({
                "ports": [{"port": 80}]
            }),
        );
        prod_service.metadata.name = "reviews".to_string();
        prod_service.metadata.namespace = "prod".to_string();
        let result = translate_k8s_objects(
            &[
                prod_service,
                object(
                    "WorkloadEntry",
                    serde_json::json!({
                        "address": "10.0.1.5",
                        "service": "reviews.prod"
                    }),
                ),
            ],
            options().with_source_namespaces(Vec::new()),
        )
        .expect("two-label cross-namespace WorkloadEntry service host should stay literal");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads[0].service_name, "reviews.prod");
    }

    #[test]
    fn workload_entry_two_label_dns_service_name_is_preserved() {
        let mut com_service = object(
            "Service",
            serde_json::json!({
                "ports": [{"port": 80}]
            }),
        );
        com_service.metadata.name = "placeholder".to_string();
        com_service.metadata.namespace = "com".to_string();
        let result = translate_k8s_objects(
            &[
                com_service,
                object(
                    "WorkloadEntry",
                    serde_json::json!({
                        "address": "10.0.1.5",
                        "service": "example.com"
                    }),
                ),
            ],
            options().with_source_namespaces(Vec::new()),
        )
        .expect("two-label DNS WorkloadEntry service should remain valid");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads[0].service_name, "example.com");
    }

    #[test]
    fn workload_entry_weight_and_locality_translate() {
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "serviceAccount": "api",
                    "weight": 42,
                    "locality": "us-west-2/us-west-2a/sub-a"
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let workload = &mesh.workloads[0];
        assert_eq!(workload.weight, Some(42));
        assert_eq!(
            workload.locality.as_deref(),
            Some("us-west-2/us-west-2a/sub-a")
        );
    }

    #[test]
    fn workload_entry_weight_above_max_target_weight_fails_closed() {
        let err = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "weight": 70_000
                }),
            )],
            options(),
        )
        .expect_err("weight exceeds MAX_TARGET_WEIGHT must fail");
        assert!(
            err.to_string().contains("WorkloadEntry.weight"),
            "error should mention WorkloadEntry.weight: {err}"
        );
    }

    #[test]
    fn workload_entry_omitted_optionals_are_none() {
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5"
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let mesh = result.config.mesh.expect("mesh config");
        let workload = &mesh.workloads[0];
        assert!(workload.weight.is_none());
        assert!(workload.locality.is_none());
        assert!(workload.service_account.is_none());
        // SPIFFE still falls back to "default" SA for SVID issuance.
        assert!(workload.spiffe_id.as_str().ends_with("/sa/default"));
    }

    #[test]
    fn workload_entry_weight_zero_is_accepted() {
        // Istio uses `weight: 0` to mean "drain / no traffic". The translator
        // must not reject it; the runtime LB layer interprets the value when
        // building weighted locality-aware target sets.
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "weight": 0
                }),
            )],
            options(),
        )
        .expect("weight=0 must translate");
        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads[0].weight, Some(0));
    }

    #[test]
    fn workload_entry_empty_service_account_falls_back_to_default() {
        // Istio treats missing OR empty `serviceAccount` as `"default"` for
        // SVID issuance. The translator must not surface the SPIFFE parser's
        // trailing-slash error to operators when YAML serialization yields
        // `serviceAccount: ""`.
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "serviceAccount": ""
                }),
            )],
            options(),
        )
        .expect("empty serviceAccount must translate");
        let mesh = result.config.mesh.expect("mesh config");
        let workload = &mesh.workloads[0];
        assert!(workload.service_account.is_none());
        assert!(workload.spiffe_id.as_str().ends_with("/sa/default"));
    }

    #[test]
    fn workload_entry_empty_locality_collapses_to_none() {
        // Empty-string locality is operator intent for "unset"; downstream
        // consumers should not have to special-case it.
        let result = translate_k8s_objects(
            &[object(
                "WorkloadEntry",
                serde_json::json!({
                    "address": "10.0.1.5",
                    "locality": ""
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let mesh = result.config.mesh.expect("mesh config");
        assert!(mesh.workloads[0].locality.is_none());
    }

    #[test]
    fn workload_entry_locality_is_free_form() {
        // The translator stores `locality` verbatim — it does not validate the
        // `region/zone/subzone` slash convention. Locality-aware routing (when
        // wired) is responsible for any parsing.
        for raw in [
            "us-west-2/us-west-2a/sub-a",
            "us-west-2/us-west-2a",
            "us-west-2",
            "single-token-no-slashes",
            "//empty/region",
        ] {
            let result = translate_k8s_objects(
                &[object(
                    "WorkloadEntry",
                    serde_json::json!({
                        "address": "10.0.1.5",
                        "locality": raw
                    }),
                )],
                options(),
            )
            .unwrap_or_else(|e| panic!("locality {raw:?} must translate: {e}"));
            let mesh = result.config.mesh.expect("mesh config");
            assert_eq!(
                mesh.workloads[0].locality.as_deref(),
                Some(raw),
                "locality must be stored verbatim",
            );
        }
    }

    #[test]
    fn translates_virtual_service_to_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.proxies[0].listen_path.as_deref(), Some("/v1"));
        assert!(!result.config.proxies[0].strip_listen_path);
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn translates_virtual_service_exact_uri_to_exact_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"exact": "/v1.items"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(
            result.config.proxies[0].listen_path.as_deref(),
            Some("=/v1.items")
        );
        assert!(!result.config.proxies[0].strip_listen_path);
    }

    #[test]
    fn translates_virtual_service_regex_uri_to_regex_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"regex": "/v[0-9]+/items"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(
            result.config.proxies[0].listen_path.as_deref(),
            Some("~/v[0-9]+/items")
        );
        assert!(!result.config.proxies[0].strip_listen_path);
    }

    #[test]
    fn virtual_service_without_match_defaults_to_catch_all() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.proxies[0].listen_path.as_deref(), Some("/"));
    }

    #[test]
    fn virtual_service_redirect_route_materializes_proxy_without_zero_weight_warning() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // A redirect route has no `route[]` backend but is no longer silently
        // dropped — it materializes a proxy carrying a mesh_route_dispatch
        // redirect rule.
        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(
            result.config.proxies[0].listen_path.as_deref(),
            Some("/old")
        );
        let dispatch = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(result.config.proxies[0].id.as_str())
            })
            .expect("redirect route emits a mesh_route_dispatch plugin");
        let rules = dispatch.config["rules"].as_array().expect("rules array");
        assert!(
            rules.iter().any(|r| r
                .get("redirect")
                .and_then(|d| d.get("uri"))
                .and_then(Value::as_str)
                == Some("/new")),
            "redirect rule must carry the rewritten uri: {rules:?}"
        );
        // The redirect rule must omit the backend destination (no `route[]`).
        assert!(
            rules.iter().all(|r| r.get("destination").is_none()),
            "redirect-only route must not emit a backend destination: {rules:?}"
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("only zero-weight"))
        );
    }

    #[test]
    fn virtual_service_preserves_weighted_destinations() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api-v1.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 80},
                            {"destination": {"host": "api-v2.default.svc.cluster.local", "port": {"number": 8081}}, "weight": 20}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.upstreams.len(), 1);
        assert_eq!(
            result.config.proxies[0].upstream_id.as_deref(),
            Some(result.config.upstreams[0].id.as_str())
        );
        assert_eq!(result.config.upstreams[0].targets.len(), 2);
        assert_eq!(result.config.upstreams[0].targets[0].weight, 80);
        assert_eq!(
            result.config.upstreams[0].targets[1].host,
            "api-v2.default.svc.cluster.local"
        );
    }

    #[test]
    fn lossy_virtual_service_ids_in_two_namespaces_both_survive() {
        // resource_id joins with dashes, so ns `a` / name `b-c` collides with
        // ns `a-b` / name `c` on the bare proxy and upstream id strings.
        let vs_a = object_with_metadata(
            "VirtualService",
            "networking.istio.io/v1",
            "b-c",
            "a",
            serde_json::json!({
                "hosts": ["a.example.com"],
                "http": [{
                    "match": [{"uri": {"prefix": "/v1"}}],
                    "route": [
                        {"destination": {"host": "api-v1.a.svc.cluster.local", "port": {"number": 8080}}, "weight": 70},
                        {"destination": {"host": "api-v2.a.svc.cluster.local", "port": {"number": 8081}}, "weight": 30}
                    ]
                }]
            }),
        );
        let vs_b = object_with_metadata(
            "VirtualService",
            "networking.istio.io/v1",
            "c",
            "a-b",
            serde_json::json!({
                "hosts": ["b.example.com"],
                "http": [{
                    "match": [{"uri": {"prefix": "/v1"}}],
                    "route": [
                        {"destination": {"host": "api-v1.a-b.svc.cluster.local", "port": {"number": 9080}}, "weight": 60},
                        {"destination": {"host": "api-v2.a-b.svc.cluster.local", "port": {"number": 9081}}, "weight": 40}
                    ]
                }]
            }),
        );

        let expected_proxy_id = resource_id("istio-vs", "a", "b-c", "0");
        let expected_upstream_id = resource_id("istio-vs-upstream", "a", "b-c", "0");
        assert_eq!(
            expected_proxy_id,
            resource_id("istio-vs", "a-b", "c", "0"),
            "fixture must exercise the lossy dash-join collision"
        );
        assert_eq!(
            expected_upstream_id,
            resource_id("istio-vs-upstream", "a-b", "c", "0"),
            "fixture must exercise the lossy upstream dash-join collision"
        );

        let result = translate_k8s_objects(
            &[vs_a, vs_b],
            options().with_source_namespaces(vec!["a".to_string(), "a-b".to_string()]),
        )
        .expect("lossy cross-namespace VirtualServices must both translate");

        let proxy_a = result
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == "a" && proxy.id == expected_proxy_id)
            .expect("namespace a proxy must survive");
        let proxy_b = result
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == "a-b" && proxy.id == expected_proxy_id)
            .expect("namespace a-b proxy must survive");
        assert_eq!(proxy_a.hosts, vec!["a.example.com".to_string()]);
        assert_eq!(proxy_b.hosts, vec!["b.example.com".to_string()]);

        let upstream_a = result
            .config
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == "a" && upstream.id == expected_upstream_id)
            .expect("namespace a upstream must survive");
        let upstream_b = result
            .config
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == "a-b" && upstream.id == expected_upstream_id)
            .expect("namespace a-b upstream must survive");
        assert_eq!(upstream_a.targets[0].weight, 70);
        assert_eq!(upstream_b.targets[0].weight, 60);
        assert_eq!(
            proxy_a.upstream_id.as_deref(),
            Some(expected_upstream_id.as_str())
        );
        assert_eq!(
            proxy_b.upstream_id.as_deref(),
            Some(expected_upstream_id.as_str())
        );
    }

    #[test]
    fn virtual_service_skips_zero_weight_destination_in_multi_destination_split() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "dark.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 0},
                            {"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 9090}}, "weight": 100}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(
            result.config.proxies[0].backend_host,
            "stable.default.svc.cluster.local"
        );
        assert_eq!(result.config.proxies[0].backend_port, 9090);
        assert!(result.config.upstreams.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("zero-weight split destination"))
        );
    }

    #[test]
    fn virtual_service_skips_all_omitted_weights_in_multi_destination_split() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api-v1.default.svc.cluster.local", "port": {"number": 8080}}},
                            {"destination": {"host": "api-v2.default.svc.cluster.local", "port": {"number": 8081}}}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(result.config.proxies.is_empty());
        assert!(result.config.upstreams.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("only zero-weight"))
        );
    }

    #[test]
    fn virtual_service_skips_omitted_weight_in_multi_destination_split() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api-v1.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 100},
                            {"destination": {"host": "api-v2.default.svc.cluster.local", "port": {"number": 8081}}}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(
            result.config.proxies[0].backend_host,
            "api-v1.default.svc.cluster.local"
        );
        assert_eq!(result.config.proxies[0].backend_port, 8080);
        assert!(result.config.upstreams.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("zero-weight split destination"))
        );
    }

    #[test]
    fn virtual_service_skips_all_zero_weight_destinations_in_multi_destination_split() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api-v1.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 0},
                            {"destination": {"host": "api-v2.default.svc.cluster.local", "port": {"number": 8081}}, "weight": 0}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(result.config.proxies.is_empty());
        assert!(result.config.upstreams.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("only zero-weight"))
        );
    }

    #[test]
    fn virtual_service_keeps_single_zero_weight_destination() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 0}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(
            result.config.proxies[0].backend_host,
            "api.default.svc.cluster.local"
        );
        assert_eq!(result.config.proxies[0].backend_port, 8080);
        assert!(result.config.upstreams.is_empty());
    }

    #[test]
    fn virtual_service_creates_proxy_per_uri_match() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/v1"}},
                            {"uri": {"prefix": "/v2"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let paths: Vec<_> = result
            .config
            .proxies
            .iter()
            .map(|proxy| proxy.listen_path.as_deref())
            .collect();
        assert_eq!(paths, vec![Some("/v1"), Some("/v2")]);
        assert!(
            result
                .config
                .proxies
                .iter()
                .all(|proxy| proxy.backend_port == 8080)
        );
    }

    #[test]
    fn virtual_service_emits_catch_all_for_explicit_pathless_matches() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"headers": {"x-tenant": {"exact": "a"}}},
                            {"method": {"exact": "GET"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(
            result.config.proxies[0].listen_path.as_deref(),
            Some(URI_LESS_MATCH_LISTEN_PATH)
        );
        assert!(
            result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "mesh_route_dispatch emitted for pathless multi-predicate match"
        );
    }

    #[test]
    fn virtual_service_keeps_pathless_predicate_in_mixed_rule() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/v1"}},
                            {"headers": {"x-tenant": {"exact": "a"}}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let listen_paths: HashSet<_> = result
            .config
            .proxies
            .iter()
            .filter_map(|p| p.listen_path.as_deref())
            .collect();
        assert_eq!(
            listen_paths,
            HashSet::from(["/v1", URI_LESS_MATCH_LISTEN_PATH])
        );
        assert!(
            result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "mesh_route_dispatch emitted for pathless predicate in mixed rule"
        );
    }

    #[test]
    fn virtual_service_rejects_route_weight_above_ferrum_limit() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "route": [
                            {"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 65536}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("oversized route weight should fail translation");

        assert!(
            err.to_string()
                .contains("weight must be between 0 and 65535")
        );
    }

    #[test]
    fn virtual_service_rejects_malformed_route_weights() {
        for weight in [serde_json::json!(-1), serde_json::json!(1.5)] {
            let err = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [{
                            "route": [
                                {"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}, "weight": weight}
                            ]
                        }]
                    }),
                )],
                options(),
            )
            .expect_err("malformed route weight should fail translation");

            assert!(
                err.to_string()
                    .contains("weight must be between 0 and 65535")
            );
        }
    }

    // ── RequestAuthentication ────────────────────────────────────────────

    #[test]
    fn translates_request_authentication_with_selector() {
        let result = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "selector": {"matchLabels": {"app": "httpbin"}},
                    "jwtRules": [{
                        "issuer": "https://accounts.google.com",
                        "jwksUri": "https://www.googleapis.com/oauth2/v3/certs",
                        "audiences": ["my-app"],
                        "fromHeaders": [
                            {"name": "Authorization", "prefix": "Bearer "},
                            {"name": "X-Custom-Token"},
                            {"name": "X-Raw-Token", "prefix": ""}
                        ],
                        "fromParams": ["access_token"],
                        "forwardOriginalToken": true
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.request_authentications.len(), 1);
        let ra = &mesh.request_authentications[0];
        assert_eq!(ra.name, "sample");
        assert_eq!(ra.namespace, "default");
        assert!(
            matches!(&ra.scope, PolicyScope::WorkloadSelector { selector } if selector.namespace.as_deref() == Some("default") && selector.labels.get("app") == Some(&"httpbin".to_string()))
        );
        assert_eq!(ra.jwt_rules.len(), 1);
        let rule = &ra.jwt_rules[0];
        assert_eq!(rule.issuer, "https://accounts.google.com");
        assert_eq!(
            rule.jwks_uri.as_deref(),
            Some("https://www.googleapis.com/oauth2/v3/certs")
        );
        assert_eq!(rule.audiences, vec!["my-app"]);
        assert_eq!(rule.from_headers.len(), 3);
        assert_eq!(rule.from_headers[0].name, "Authorization");
        assert_eq!(rule.from_headers[0].prefix.as_deref(), Some("Bearer "));
        assert_eq!(rule.from_headers[1].name, "X-Custom-Token");
        assert!(rule.from_headers[1].prefix.is_none());
        assert_eq!(rule.from_headers[2].name, "X-Raw-Token");
        assert!(rule.from_headers[2].prefix.is_none());
        assert_eq!(rule.from_params, vec!["access_token"]);
        assert!(rule.forward_original_token);
    }

    #[test]
    fn request_authentication_rejects_malformed_from_headers() {
        let err = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "issuer": "https://accounts.google.com",
                        "jwksUri": "https://www.googleapis.com/oauth2/v3/certs",
                        "fromHeaders": [
                            {"prefix": "Bearer "}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("malformed fromHeaders should fail translation");

        assert!(
            err.to_string()
                .contains("RequestAuthentication jwtRules[].fromHeaders[0].name is required")
        );
    }

    #[test]
    fn request_authentication_rejects_malformed_from_header_prefix() {
        let err = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "issuer": "https://accounts.google.com",
                        "jwksUri": "https://www.googleapis.com/oauth2/v3/certs",
                        "fromHeaders": [
                            {"name": "Authorization", "prefix": 42}
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("malformed fromHeaders prefix should fail translation");

        assert!(
            err.to_string().contains(
                "RequestAuthentication jwtRules[].fromHeaders[0].prefix must be a string"
            )
        );
    }

    #[test]
    fn root_namespace_request_authentication_selector_is_mesh_wide_by_labels() {
        let mut ra = object(
            "RequestAuthentication",
            serde_json::json!({
                "selector": {"matchLabels": {"app": "httpbin"}},
                "jwtRules": [{
                    "issuer": "https://accounts.google.com",
                    "jwksUri": "https://www.googleapis.com/oauth2/v3/certs"
                }]
            }),
        );
        ra.metadata.namespace = "istio-config".to_string();

        let result = translate_k8s_objects(
            &[ra],
            options_for_namespace("istio-config")
                .with_istio_root_namespace("istio-config".to_string()),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let scope = &mesh.request_authentications[0].scope;
        assert!(
            matches!(scope, PolicyScope::WorkloadSelector { selector } if selector.namespace.is_none() && selector.labels.get("app") == Some(&"httpbin".to_string()))
        );
    }

    #[test]
    fn translates_request_authentication_without_selector_to_namespace_scope() {
        let result = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "issuer": "https://auth.example.com",
                        "jwksUri": "https://auth.example.com/.well-known/jwks.json"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let ra = &mesh.request_authentications[0];
        assert!(matches!(
            &ra.scope,
            PolicyScope::Namespace { namespace } if namespace == "default"
        ));
    }

    #[test]
    fn root_namespace_telemetry_selector_is_mesh_wide_by_labels() {
        let mut telemetry = object(
            "Telemetry",
            serde_json::json!({
                "selector": {"matchLabels": {"app": "gateway"}},
                "tracing": [{"randomSamplingPercentage": 10.0}]
            }),
        );
        telemetry.metadata.namespace = "istio-config".to_string();

        let result = translate_k8s_objects(
            &[telemetry],
            options_for_namespace("istio-config")
                .with_istio_root_namespace("istio-config".to_string()),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let scope = &mesh.telemetry_resources[0].scope;
        assert!(
            matches!(scope, PolicyScope::WorkloadSelector { selector } if selector.namespace.is_none() && selector.labels.get("app") == Some(&"gateway".to_string()))
        );
    }

    #[test]
    fn telemetry_header_tags_are_runtime_header_references() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "tenant": {"header": {"name": "x-tenant"}},
                            "region": {"literal": {"value": "us-east"}}
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");

        assert_eq!(tracing.sampling_percentage, None);
        assert_eq!(
            tracing.custom_header_tags.get("tenant").map(String::as_str),
            Some("x-tenant")
        );
        assert_eq!(
            tracing.custom_tags.get("region").map(String::as_str),
            Some("us-east")
        );
        assert!(!tracing.custom_tags.contains_key("tenant"));
    }

    #[test]
    fn telemetry_metric_tag_overrides_preserve_match_scope() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "metrics": [{
                        "overrides": [
                            {
                                "match": {"metric": "REQUEST_COUNT"},
                                "tagOverrides": {
                                    "source_workload": {"operation": "REMOVE"}
                                }
                            },
                            {
                                "match": {"metric": "REQUEST_DURATION"},
                                "tagOverrides": {
                                    "response_flags": {
                                        "operation": "UPSERT",
                                        "value": "\"duration-only\""
                                    }
                                }
                            }
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let metrics = result.config.mesh.expect("mesh config").telemetry_resources[0]
            .config
            .metrics
            .clone()
            .expect("metrics config");
        assert_eq!(metrics.tag_overrides.len(), 2);
        assert_eq!(
            metrics.tag_overrides[0].metric.as_deref(),
            Some("REQUEST_COUNT")
        );
        assert_eq!(
            metrics.tag_overrides[1].metric.as_deref(),
            Some("REQUEST_DURATION")
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_carries_default_and_typed_lookup() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "region": {
                                "environment": {
                                    "name": "FERRUM_TEST_TELEMETRY_REGION_UNSET",
                                    "defaultValue": "us-east-1"
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");

        assert_eq!(
            tracing.custom_tags.get("region").map(String::as_str),
            Some("us-east-1")
        );
        assert_eq!(
            tracing.custom_env_tags.get("region").map(String::as_str),
            Some("FERRUM_TEST_TELEMETRY_REGION_UNSET")
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_without_default_is_carried_not_dropped() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "cluster": {
                                "environment": {
                                    "name": "ISTIO_META_CLUSTER_ID"
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");

        assert!(
            !tracing.custom_tags.contains_key("cluster"),
            "no defaultValue means no literal fallback at translation"
        );
        assert_eq!(
            tracing.custom_env_tags.get("cluster").map(String::as_str),
            Some("ISTIO_META_CLUSTER_ID")
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_rejects_missing_name() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "env_tag": {
                                "environment": {
                                    "defaultValue": "fallback"
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("environment tag without name must fail closed");

        let message = err.to_string();
        assert!(
            message.contains("environment.name is required"),
            "expected field-specific rejection, got {message}"
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_rejects_empty_name() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "env_tag": {
                                "environment": {
                                    "name": "   "
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("empty environment name must fail closed");

        let message = err.to_string();
        assert!(
            message.contains("environment.name is required"),
            "expected field-specific rejection, got {message}"
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_rejects_invalid_env_var_name() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "env_tag": {
                                "environment": {
                                    "name": "BAD-NAME"
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid environment variable name must fail closed");

        let message = err.to_string();
        assert!(
            message.contains("invalid environment variable name"),
            "expected env-var name rejection, got {message}"
        );
    }

    #[test]
    fn telemetry_environment_custom_tag_rejects_sensitive_env_var_name() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "customTags": {
                            "env_tag": {
                                "environment": {
                                    "name": "FERRUM_ADMIN_JWT_SECRET"
                                }
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("credential-bearing environment variable must fail closed");

        let message = err.to_string();
        assert!(
            message.contains("cannot copy a credential-bearing environment variable"),
            "expected sensitive env-var rejection, got {message}"
        );
        assert!(
            !message.contains("FERRUM_ADMIN_JWT_SECRET"),
            "credential-bearing environment variable name must not be echoed"
        );
    }

    #[test]
    fn telemetry_tracing_entries_replace_custom_tag_source_exclusively() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [
                        {
                            "customTags": {
                                "cluster": {
                                    "environment": {
                                        "name": "ISTIO_META_CLUSTER_ID",
                                        "defaultValue": "fallback-cluster"
                                    }
                                },
                                "region": {"literal": {"value": "old-region"}},
                                "zone": {
                                    "environment": {
                                        "name": "ISTIO_META_ZONE",
                                        "defaultValue": "fallback-zone"
                                    }
                                }
                            }
                        },
                        {
                            "customTags": {
                                "cluster": {"literal": {"value": "literal-cluster"}},
                                "region": {
                                    "environment": {
                                        "name": "FERRUM_REGION"
                                    }
                                },
                                "zone": {
                                    "header": {
                                        "name": "x-zone"
                                    }
                                }
                            }
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");

        assert_eq!(
            tracing.custom_tags.get("cluster").map(String::as_str),
            Some("literal-cluster")
        );
        assert!(!tracing.custom_env_tags.contains_key("cluster"));
        assert!(!tracing.custom_tags.contains_key("region"));
        assert_eq!(
            tracing.custom_env_tags.get("region").map(String::as_str),
            Some("FERRUM_REGION")
        );
        assert!(!tracing.custom_tags.contains_key("zone"));
        assert!(!tracing.custom_env_tags.contains_key("zone"));
        assert_eq!(
            tracing.custom_header_tags.get("zone").map(String::as_str),
            Some("x-zone")
        );
    }

    #[test]
    fn telemetry_tracing_entries_merge_custom_tags_and_providers() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [
                        {
                            "randomSamplingPercentage": 15.0,
                            "customTags": {
                                "env": {"literal": {"value": "staging"}},
                                "mesh": {"literal": {"value": "ferrum"}}
                            },
                            "providers": [{
                                "name": "zipkin",
                                "url": "http://zipkin:9411/api/v2/spans"
                            }]
                        },
                        {
                            "customTags": {
                                "env": {"literal": {"value": "prod"}},
                                "region": {"literal": {"value": "us-east"}}
                            },
                            "providers": [{
                                "name": "opentelemetry",
                                "endpoint": "http://otel:4318/v1/traces"
                            }]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert_eq!(tracing.sampling_percentage, Some(15.0));
        assert_eq!(
            tracing.custom_tags.get("env").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            tracing.custom_tags.get("mesh").map(String::as_str),
            Some("ferrum")
        );
        assert_eq!(
            tracing.custom_tags.get("region").map(String::as_str),
            Some("us-east")
        );
        assert_eq!(tracing.providers.len(), 2);
        assert!(matches!(
            tracing.providers.first(),
            Some(TracingProvider::Zipkin { .. })
        ));
        assert!(matches!(
            tracing.providers.get(1),
            Some(TracingProvider::OpenTelemetry { .. })
        ));
    }

    #[test]
    fn telemetry_tracing_rejects_invalid_sampling_percentage() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{"randomSamplingPercentage": 150.0}]
                }),
            )],
            options(),
        )
        .expect_err("out-of-range sampling should fail closed");

        assert!(
            err.to_string()
                .contains("randomSamplingPercentage must be between 0 and 100"),
            "got: {err}"
        );

        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{"randomSamplingPercentage": "100"}]
                }),
            )],
            options(),
        )
        .expect_err("non-numeric sampling should fail closed");

        assert!(
            err.to_string()
                .contains("randomSamplingPercentage must be a finite number"),
            "got: {err}"
        );
    }

    #[test]
    fn telemetry_access_log_filter_with_or_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.code >= 500 || duration > 1s"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("OR filters should translate");

        let mesh = result.config.mesh.expect("mesh config");
        let access_logging = mesh.telemetry_resources[0]
            .config
            .access_logging
            .as_ref()
            .expect("access logging");
        let filter = access_logging.filter.as_ref().expect("filter");
        assert_eq!(
            filter.expression,
            Some(AccessLogFilterExpr::Or {
                left: Box::new(AccessLogFilterExpr::StatusCodeMin { value: 500 }),
                right: Box::new(AccessLogFilterExpr::LatencyAboveMs { value: 1000 }),
            })
        );
        assert_eq!(filter.status_code_min, None);
    }

    #[test]
    fn telemetry_access_log_filter_or_errors_or_slow_example() {
        let filter = parse_access_log_filter_expression("response.code >= 500 || duration > 1s")
            .expect("documented errors-or-slow expression parses")
            .expect("filter");
        assert_eq!(
            filter.expression,
            Some(AccessLogFilterExpr::Or {
                left: Box::new(AccessLogFilterExpr::StatusCodeMin { value: 500 }),
                right: Box::new(AccessLogFilterExpr::LatencyAboveMs { value: 1000 }),
            })
        );
    }

    #[test]
    fn telemetry_access_log_filter_malformed_operator_is_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.code >> 500"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("malformed operator should fail closed");

        assert!(
            err.to_string()
                .contains("response.code filter must use a numeric comparison")
        );
    }

    #[test]
    fn telemetry_access_log_filter_non_string_expression_is_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": {
                                "response.code": {">=": 500}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("non-string expression must fail closed");

        assert!(
            err.to_string()
                .contains("accessLogging.filter.expression must be a string")
        );
    }

    #[test]
    fn telemetry_access_log_filter_reload_update_delete_round_trip() {
        let initial = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.code >= 500 || response.duration >= 1000"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("initial translate");

        let updated = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.code >= 400 && response.code <= 499"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("updated translate");

        let removed = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{ "disabled": false }]
                }),
            )],
            options(),
        )
        .expect("removed translate");

        let initial_filter = initial.config.mesh.as_ref().unwrap().telemetry_resources[0]
            .config
            .access_logging
            .as_ref()
            .unwrap()
            .filter
            .as_ref()
            .unwrap();
        assert!(initial_filter.expression.is_some());

        let updated_filter = updated.config.mesh.as_ref().unwrap().telemetry_resources[0]
            .config
            .access_logging
            .as_ref()
            .unwrap()
            .filter
            .as_ref()
            .unwrap();
        assert!(updated_filter.expression.is_none());
        assert_eq!(updated_filter.status_code_min, Some(400));
        assert_eq!(updated_filter.status_code_max, Some(499));

        assert!(
            removed.config.mesh.as_ref().unwrap().telemetry_resources[0]
                .config
                .access_logging
                .as_ref()
                .unwrap()
                .filter
                .is_none()
        );
    }

    #[test]
    fn telemetry_access_log_filter_expression_bomb_is_rejected() {
        let mut expr = "response.code >= 500".to_string();
        for _ in 0..=crate::modes::mesh::access_log_filter::MAX_ACCESS_LOG_FILTER_NESTING {
            expr = format!("({expr})");
        }
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": { "expression": expr }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("bomb input should fail closed");
        assert!(err.to_string().contains("maximum nesting depth"));
    }

    #[test]
    fn telemetry_access_log_duration_gt_preserves_strict_semantics() {
        let filter = parse_access_log_filter_expression("response.duration > 100")
            .expect("filter parses")
            .expect("filter is present");

        // Latency is fractional milliseconds, so `> 100` is a strict bound,
        // not `>= 101` (issue #7245): it stays an expression tree.
        assert_eq!(filter.min_latency_ms, None);
        assert_eq!(
            filter.expression,
            Some(AccessLogFilterExpr::LatencyAboveMs { value: 100 })
        );
    }

    #[test]
    fn telemetry_access_log_duration_unsupported_comparator_is_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.duration <= 100"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("unsupported duration comparator should fail closed");

        assert!(
            err.to_string()
                .contains("response.duration filters only support")
        );
    }

    #[test]
    fn telemetry_access_log_repeated_status_predicates_intersect() {
        let filter =
            parse_access_log_filter_expression("response.code >= 500 && response.code >= 400")
                .expect("filter parses")
                .expect("filter is present");

        assert_eq!(filter.status_code_min, Some(500));
        assert_eq!(filter.status_code_max, None);

        let filter =
            parse_access_log_filter_expression("response.code <= 599 && response.code <= 499")
                .expect("filter parses")
                .expect("filter is present");

        assert_eq!(filter.status_code_min, None);
        assert_eq!(filter.status_code_max, Some(499));
    }

    #[test]
    fn telemetry_access_log_repeated_duration_predicates_intersect() {
        let filter = parse_access_log_filter_expression(
            "response.duration >= 1000 && response.duration >= 500",
        )
        .expect("filter parses")
        .expect("filter is present");

        assert_eq!(filter.min_latency_ms, Some(1000));
    }

    #[test]
    fn telemetry_access_log_malformed_status_filter_is_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "accessLogging": [{
                        "filter": {
                            "expression": "response.code != 500"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("malformed status filter should fail closed");

        assert!(
            err.to_string()
                .contains("response.code filter must use a numeric comparison")
        );
    }

    #[test]
    fn telemetry_tracing_zipkin_provider_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "zipkin",
                            "url": "http://zipkin.istio-system:9411/api/v2/spans"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        match tracing.providers.first().expect("provider translated") {
            TracingProvider::Zipkin { url } => {
                assert_eq!(url, "http://zipkin.istio-system:9411/api/v2/spans");
            }
            other => panic!("expected Zipkin, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_datadog_provider_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "datadog",
                            "agentUrl": "http://datadog-agent:8126",
                            "service": "reviews"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        match tracing.providers.first().expect("provider translated") {
            TracingProvider::Datadog { agent_url, service } => {
                assert_eq!(agent_url, "http://datadog-agent:8126");
                assert_eq!(service.as_deref(), Some("reviews"));
            }
            other => panic!("expected Datadog, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_datadog_snake_case_spelling_is_rejected() {
        // Only the camelCase `agentUrl` spelling is accepted; `agent_url` is
        // not an alias and leaves the required field missing.
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "datadog",
                            "agent_url": "http://datadog-agent:8126"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("snake_case spelling should fail closed");

        let msg = err.to_string();
        assert!(
            msg.contains("agentUrl"),
            "error must mention missing field: {msg}"
        );
    }

    #[test]
    fn telemetry_tracing_datadog_missing_agent_url_fails_closed() {
        let err = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "datadog",
                            "service": "reviews"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("missing required field should fail closed");

        let msg = err.to_string();
        assert!(
            msg.contains("datadog"),
            "error must mention provider: {msg}"
        );
        assert!(
            msg.contains("agentUrl"),
            "error must mention missing field: {msg}"
        );
    }

    #[test]
    fn telemetry_tracing_lightstep_provider_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "lightstep",
                            "collectorUrl": "https://ingest.lightstep.com:443",
                            "accessTokenEnv": "FERRUM_PLUGIN_SECRET_LIGHTSTEP"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        match tracing.providers.first().expect("provider translated") {
            provider @ TracingProvider::Lightstep {
                collector_url,
                access_token_env,
            } => {
                assert_eq!(collector_url, "https://ingest.lightstep.com:443");
                assert_eq!(access_token_env, "FERRUM_PLUGIN_SECRET_LIGHTSTEP");
                let debug = format!("{provider:?}");
                assert!(debug.contains("FERRUM_PLUGIN_SECRET_LIGHTSTEP"));
                let serialized = serde_json::to_string(provider).expect("provider serializes");
                assert!(serialized.contains("FERRUM_PLUGIN_SECRET_LIGHTSTEP"));
                assert!(!serialized.contains("secret-token"));
            }
            other => panic!("expected Lightstep, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_opentelemetry_provider_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "opentelemetry",
                            "endpoint": "http://otel-collector.istio-system:4317"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        match tracing.providers.first().expect("provider translated") {
            TracingProvider::OpenTelemetry { endpoint } => {
                assert_eq!(endpoint, "http://otel-collector.istio-system:4317");
            }
            other => panic!("expected OpenTelemetry, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_without_providers_block_has_no_provider() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "randomSamplingPercentage": 25.0
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert_eq!(tracing.sampling_percentage, Some(25.0));
        assert!(
            tracing.providers.is_empty(),
            "providers omitted, provider should be None"
        );
    }

    #[test]
    fn telemetry_tracing_unknown_provider_name_gracefully_skipped() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "stackdriver",
                            "endpoint": "https://example.com"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("unknown provider name should not fail translation");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert!(
            tracing.providers.is_empty(),
            "unrecognised provider name should be skipped, not surfaced"
        );
    }

    #[test]
    fn telemetry_tracing_name_only_reference_gracefully_skipped() {
        // Standard Istio pattern: providers[].name references a
        // meshConfig.extensionProviders entry with no inline fields.
        // Without a root meshConfig registry entry, the translator should
        // gracefully skip these rather than failing.
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "zipkin"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("name-only reference should not fail translation");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert!(
            tracing.providers.is_empty(),
            "name-only reference should be skipped when extensionProviders lookup misses"
        );
        assert!(
            result.warnings.iter().any(|warning| {
                warning.contains("unknown meshConfig extensionProvider \"zipkin\"")
            }),
            "unknown name-only provider should produce an operator-visible warning"
        );
    }

    #[test]
    fn telemetry_tracing_name_only_reference_resolves_from_mesh_config() {
        let result = translate_k8s_objects(
            &[
                object(
                    "Telemetry",
                    serde_json::json!({
                        "tracing": [{
                            "providers": [{
                                "name": "zipkin-prod"
                            }]
                        }]
                    }),
                ),
                istio_mesh_config(
                    r#"
extensionProviders:
- name: zipkin-prod
  zipkin:
    service: zipkin.istio-system.svc.cluster.local
    port: 9411
"#,
                ),
            ],
            options(),
        )
        .expect("meshConfig-backed provider reference should translate");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        match tracing.providers.first().expect("provider translated") {
            TracingProvider::Zipkin { url } => {
                assert_eq!(
                    url,
                    "http://zipkin.istio-system.svc.cluster.local:9411/api/v2/spans"
                );
            }
            other => panic!("expected Zipkin, got {other:?}"),
        }
        assert!(
            result.warnings.is_empty(),
            "resolved meshConfig provider should not warn: {:?}",
            result.warnings
        );
    }

    #[test]
    fn telemetry_tracing_default_provider_resolves_from_mesh_config() {
        let result = translate_k8s_objects(
            &[
                istio_mesh_config(
                    r#"
defaultProviders:
  tracing:
  - otel-default
extensionProviders:
- name: otel-default
  opentelemetry:
    service: otel-collector.istio-system.svc.cluster.local
    port: 4318
"#,
                ),
                object(
                    "Telemetry",
                    serde_json::json!({
                        "tracing": [{
                            "randomSamplingPercentage": 25.0
                        }]
                    }),
                ),
            ],
            options(),
        )
        .expect("meshConfig default provider should translate");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert_eq!(tracing.sampling_percentage, Some(25.0));
        match tracing
            .providers
            .first()
            .expect("default provider translated")
        {
            TracingProvider::OpenTelemetry { endpoint } => {
                assert_eq!(
                    endpoint,
                    "http://otel-collector.istio-system.svc.cluster.local:4318"
                );
            }
            other => panic!("expected OpenTelemetry, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_custom_extension_provider_name_gracefully_skipped() {
        // Custom extensionProvider names like "my-zipkin" are valid Istio
        // references but not one of the four inline provider types.
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "my-zipkin"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("custom provider name should not fail translation");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert!(
            tracing.providers.is_empty(),
            "custom extensionProvider reference should be skipped"
        );
    }

    #[test]
    fn telemetry_tracing_multiple_providers_surfaces_all_inline_entries() {
        // Istio's Telemetry CRD allows `providers[]` to list multiple entries.
        // Ferrum fans out spans to every inline provider while still allowing
        // name-only meshConfig references to resolve through the registry.
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [
                            {
                                "name": "zipkin",
                                "url": "http://zipkin.istio-system:9411/api/v2/spans"
                            },
                            {
                                "name": "datadog",
                                "agentUrl": "http://datadog-agent:8126"
                            }
                        ]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert_eq!(tracing.providers.len(), 2);
        match &tracing.providers[0] {
            TracingProvider::Zipkin { url } => {
                assert_eq!(url, "http://zipkin.istio-system:9411/api/v2/spans");
            }
            other => panic!("expected Zipkin, got {other:?}"),
        }
        match &tracing.providers[1] {
            TracingProvider::Datadog { agent_url, service } => {
                assert_eq!(agent_url, "http://datadog-agent:8126");
                assert!(service.is_none());
            }
            other => panic!("expected Datadog, got {other:?}"),
        }
    }

    #[test]
    fn telemetry_tracing_provider_without_sampling_still_surfaces() {
        // Provider configuration is independent from sampling. A Telemetry
        // block with only `providers[]` (no `randomSamplingPercentage`)
        // should still surface the provider — sampling is allowed to come
        // from a less-specific Telemetry resource via merge_tracing_config.
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "providers": [{
                            "name": "zipkin",
                            "url": "http://zipkin.istio-system:9411/api/v2/spans"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert!(
            tracing.sampling_percentage.is_none(),
            "sampling omitted in manifest"
        );
        assert!(
            !tracing.providers.is_empty(),
            "provider should surface independently of sampling"
        );
    }

    #[test]
    fn telemetry_tracing_disable_span_reporting_translates() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "disableSpanReporting": true,
                        "providers": [{
                            "name": "opentelemetry",
                            "endpoint": "http://otel-collector:4318/v1/traces"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config");
        assert_eq!(tracing.disable_span_reporting, Some(true));
        assert_eq!(tracing.providers.len(), 1);
    }

    #[test]
    fn telemetry_tracing_client_and_server_modes_both_carry_providers() {
        // GAP-3F: both CLIENT and SERVER entries flow through the translator;
        // the merged mode becomes CLIENT_AND_SERVER and providers from both
        // sides accumulate so each can fire on the matching listener.
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [
                        {
                            "match": {"mode": "CLIENT"},
                            "providers": [{
                                "name": "zipkin",
                                "url": "http://client-zipkin:9411/api/v2/spans"
                            }]
                        },
                        {
                            "match": {"mode": "SERVER"},
                            "providers": [{
                                "name": "zipkin",
                                "url": "http://server-zipkin:9411/api/v2/spans"
                            }]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config emitted");
        assert_eq!(tracing.mode, Some(TelemetryTracingMode::ClientAndServer));
        let urls: Vec<&str> = tracing
            .providers
            .iter()
            .filter_map(|p| match p {
                TracingProvider::Zipkin { url } => Some(url.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            urls.contains(&"http://client-zipkin:9411/api/v2/spans"),
            "CLIENT-side provider must survive translation: {urls:?}"
        );
        assert!(
            urls.contains(&"http://server-zipkin:9411/api/v2/spans"),
            "SERVER-side provider must survive translation: {urls:?}"
        );
    }

    #[test]
    fn telemetry_tracing_client_and_server_mode_keeps_provider_and_resolves_mode() {
        let result = translate_k8s_objects(
            &[object(
                "Telemetry",
                serde_json::json!({
                    "tracing": [{
                        "match": {"mode": "CLIENT_AND_SERVER"},
                        "providers": [{
                            "name": "zipkin",
                            "url": "http://shared-zipkin:9411/api/v2/spans"
                        }]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tracing = mesh.telemetry_resources[0]
            .config
            .tracing
            .as_ref()
            .expect("tracing config emitted");
        assert_eq!(tracing.mode, Some(TelemetryTracingMode::ClientAndServer));
        match tracing
            .providers
            .first()
            .expect("shared provider translated")
        {
            TracingProvider::Zipkin { url } => {
                assert_eq!(url, "http://shared-zipkin:9411/api/v2/spans");
            }
            other => panic!("expected Zipkin, got {other:?}"),
        }
    }

    #[test]
    fn translates_request_authentication_with_empty_jwt_rules() {
        let result = translate_k8s_objects(
            &[object("RequestAuthentication", serde_json::json!({}))],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.request_authentications.len(), 1);
        assert!(mesh.request_authentications[0].jwt_rules.is_empty());
    }

    #[test]
    fn translates_request_authentication_with_inline_jwks() {
        let result = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "issuer": "https://auth.example.com",
                        "jwks": "{\"keys\":[]}"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let rule = &mesh.request_authentications[0].jwt_rules[0];
        assert!(rule.jwks_uri.is_none());
        assert_eq!(rule.jwks.as_deref(), Some("{\"keys\":[]}"));
    }

    #[test]
    fn translates_request_authentication_multiple_jwt_rules() {
        let result = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [
                        {
                            "issuer": "https://first.example.com",
                            "jwksUri": "https://first.example.com/jwks"
                        },
                        {
                            "issuer": "https://second.example.com",
                            "jwksUri": "https://second.example.com/jwks",
                            "audiences": ["aud-a", "aud-b"]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.request_authentications[0].jwt_rules.len(), 2);
        assert_eq!(
            mesh.request_authentications[0].jwt_rules[0].issuer,
            "https://first.example.com"
        );
        assert_eq!(
            mesh.request_authentications[0].jwt_rules[1].audiences,
            vec!["aud-a", "aud-b"]
        );
    }

    #[test]
    fn rejects_request_authentication_jwt_rule_without_issuer() {
        let err = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "jwksUri": "https://example.com/jwks"
                    }]
                }),
            )],
            options(),
        )
        .expect_err("missing issuer must fail");

        assert!(err.to_string().contains("issuer is required"));
    }

    #[test]
    fn translates_request_authentication_no_warning_emitted() {
        let result = translate_k8s_objects(
            &[object(
                "RequestAuthentication",
                serde_json::json!({
                    "jwtRules": [{
                        "issuer": "https://auth.example.com",
                        "jwksUri": "https://auth.example.com/jwks"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // Should NOT emit a warning now that it's fully translated
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("RequestAuthentication"))
        );
    }

    // ── DestinationRule ────────────────────────────────────────────────

    #[test]
    fn translates_destination_rule_connection_pool() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "connectTimeout": "5s"
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.destination_rules.len(), 1);
        let dr = &mesh.destination_rules[0];
        assert_eq!(dr.host, "reviews.default.svc.cluster.local");
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        assert_eq!(tp.connect_timeout_ms, Some(5000));
    }

    #[test]
    fn translates_destination_rule_outlier_detection() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "outlierDetection": {
                            "consecutive5xxErrors": 5,
                            "interval": "10s",
                            "baseEjectionTime": "30s",
                            "maxEjectionPercent": 50
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let od = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .outlier_detection
            .as_ref()
            .expect("outlier detection");
        assert_eq!(od.consecutive_errors, Some(5));
        assert_eq!(od.interval_seconds, Some(10));
        assert_eq!(od.base_ejection_seconds, Some(30));
        assert_eq!(od.max_ejection_percent, Some(50));
    }

    #[test]
    fn translates_destination_rule_lb_round_robin() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "simple": "ROUND_ROBIN"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        assert!(matches!(
            lb,
            MeshLoadBalancer::Simple(MeshSimpleLb::RoundRobin)
        ));
    }

    #[test]
    fn translates_destination_rule_lb_least_request() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "simple": "LEAST_REQUEST"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        assert!(matches!(
            lb,
            MeshLoadBalancer::Simple(MeshSimpleLb::LeastRequest)
        ));
    }

    #[test]
    fn translates_destination_rule_lb_random() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "simple": "RANDOM"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        assert!(matches!(lb, MeshLoadBalancer::Simple(MeshSimpleLb::Random)));
    }

    #[test]
    fn translates_destination_rule_consistent_hash_header() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "consistentHash": {
                                "httpHeaderName": "x-user-id"
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        match lb {
            MeshLoadBalancer::ConsistentHash(ch) => {
                assert_eq!(ch.http_header_name.as_deref(), Some("x-user-id"));
                assert!(!ch.use_source_ip);
            }
            _ => panic!("expected consistent hash"),
        }
    }

    #[test]
    fn translates_destination_rule_consistent_hash_source_ip() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "consistentHash": {
                                "useSourceIp": true
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        match lb {
            MeshLoadBalancer::ConsistentHash(ch) => {
                assert!(ch.use_source_ip);
            }
            _ => panic!("expected consistent hash"),
        }
    }

    #[test]
    fn translates_destination_rule_subsets() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [
                        {
                            "name": "v1",
                            "labels": {"version": "v1"}
                        },
                        {
                            "name": "v2",
                            "labels": {"version": "v2"},
                            "trafficPolicy": {
                                "loadBalancer": {"simple": "RANDOM"}
                            }
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.destination_rules[0].subsets.len(), 2);
        assert_eq!(mesh.destination_rules[0].subsets[0].name, "v1");
        assert_eq!(
            mesh.destination_rules[0].subsets[0].labels.get("version"),
            Some(&"v1".to_string())
        );
        assert!(
            mesh.destination_rules[0].subsets[0]
                .traffic_policy
                .is_none()
        );
        assert_eq!(mesh.destination_rules[0].subsets[1].name, "v2");
        assert!(
            mesh.destination_rules[0].subsets[1]
                .traffic_policy
                .is_some()
        );
    }

    #[test]
    fn destination_rule_rejects_missing_host() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "RANDOM"}
                    }
                }),
            )],
            options(),
        )
        .expect_err("missing host must fail");

        assert!(err.to_string().contains("requires spec.host"));
    }

    #[test]
    fn destination_rule_rejects_unsupported_lb() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "MAGLEV"}
                    }
                }),
            )],
            options(),
        )
        .expect_err("unsupported LB must fail");

        let err = err.to_string();
        assert!(
            err.contains("MAGLEV"),
            "reject diagnostic must name MAGLEV, got {err}"
        );
        assert!(
            err.contains("unsupported"),
            "reject diagnostic must say unsupported, got {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_outlier_ejection_percent_above_100() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "outlierDetection": {
                            "maxEjectionPercent": 101
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("invalid max ejection percent must fail");

        assert!(
            err.to_string().contains(
                "outlierDetection.maxEjectionPercent must be an integer from 0 through 100"
            )
        );
    }

    #[test]
    fn destination_rule_rejects_subset_without_name() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{"labels": {"version": "v1"}}]
                }),
            )],
            options(),
        )
        .expect_err("subset without name must fail");

        assert!(err.to_string().contains("subset requires a name"));
    }

    #[test]
    fn destination_rule_no_warning_emitted() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local"
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("DestinationRule"))
        );
    }

    #[test]
    fn destination_rule_host_is_lowercased() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "Reviews.Default.SVC.Cluster.Local"
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(
            mesh.destination_rules[0].host,
            "reviews.default.svc.cluster.local"
        );
    }

    #[test]
    fn destination_rule_connect_timeout_ms_format() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "api.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "connectTimeout": "100ms"
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tp = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy");
        assert_eq!(tp.connect_timeout_ms, Some(100));
    }

    #[test]
    fn destination_rule_rejects_empty_host() {
        let err = translate_k8s_objects(
            &[object("DestinationRule", serde_json::json!({"host": ""}))],
            options(),
        )
        .expect_err("empty host must fail");
        assert!(err.to_string().contains("non-empty hostname"));
    }

    #[test]
    fn destination_rule_rejects_dot_only_host() {
        let err = translate_k8s_objects(
            &[object("DestinationRule", serde_json::json!({"host": "."}))],
            options(),
        )
        .expect_err("dot-only host must fail");
        assert!(err.to_string().contains("non-empty hostname"));
    }

    #[test]
    fn destination_rule_lb_least_conn_alias_translates() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "LEAST_CONN"}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        assert!(matches!(
            lb,
            MeshLoadBalancer::Simple(MeshSimpleLb::LeastRequest)
        ));
    }

    #[test]
    fn destination_rule_consistent_hash_rejects_multiple_options() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "consistentHash": {
                                "httpHeaderName": "x-user-id",
                                "useSourceIp": true
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("multi-option consistentHash must fail");
        assert!(err.to_string().contains("must set exactly one"));
    }

    #[test]
    fn destination_rule_consistent_hash_rejects_no_options() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {
                            "consistentHash": {}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("empty consistentHash must fail");
        assert!(err.to_string().contains("requires one of"));
    }

    #[test]
    fn destination_rule_passthrough_emits_warning() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "PASSTHROUGH"}
                    }
                }),
            )],
            options(),
        )
        .expect("PASSTHROUGH translates with warning");
        assert!(
            result.warnings.iter().any(|w| w.contains("PASSTHROUGH")
                && w.contains("original destination")
                && w.contains("round-robin")),
            "expected PASSTHROUGH true-passthrough-with-RR-fallback warning, got {:?}",
            result.warnings
        );
        let mesh = result.config.mesh.expect("mesh config");
        let lb = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .load_balancer
            .as_ref()
            .expect("load balancer");
        assert!(
            matches!(lb, MeshLoadBalancer::Simple(MeshSimpleLb::Passthrough)),
            "PASSTHROUGH must store MeshSimpleLb::Passthrough, not silently become ROUND_ROBIN"
        );
    }

    #[test]
    fn destination_rule_subset_connect_timeout_applied_threshold_only_outlier_no_warn() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "connectionPool": {"tcp": {"connectTimeout": "5s"}},
                            "outlierDetection": {"consecutive5xxErrors": 3}
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("subset traffic policy still translates");

        // Per-subset connectTimeout is now applied (overrides backend connect
        // timeout for subset-bound proxies), so it carries onto the mesh DR
        // subset and is NOT warned as ignored.
        let mesh = result.config.mesh.as_ref().expect("mesh config");
        let subset_tp = mesh.destination_rules[0].subsets[0]
            .traffic_policy
            .as_ref()
            .expect("subset traffic policy translated");
        assert_eq!(
            subset_tp.connect_timeout_ms,
            Some(5000),
            "subset connectTimeout 5s translates to 5000ms on the mesh DR subset"
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("subset 'v1'") && w.contains("connectTimeout")),
            "subset connectTimeout is applied now and must not warn, got {:?}",
            result.warnings
        );
        // A threshold-only subset outlierDetection (no maxEjectionPercent) is
        // fully applied per-subset, so it must NOT warn about the ejection cap.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("subset 'v1'") && w.contains("outlierDetection")),
            "threshold-only subset outlierDetection must not warn, got {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_subset_outlier_max_ejection_percent_does_not_warn() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "outlierDetection": {
                                "consecutive5xxErrors": 3,
                                "maxEjectionPercent": 50
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("subset traffic policy translates");

        // The maxEjectionPercent *cap* is now applied per-subset (resolved with
        // the same per-port > per-subset > upstream precedence as the
        // thresholds), so a subset that sets it must NOT surface any residual
        // upstream-level-cap warning.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("subset 'v1'") && w.contains("maxEjectionPercent")),
            "subset maxEjectionPercent is applied per-subset now and must not warn, got {:?}",
            result.warnings
        );
    }

    // -- VirtualService mirror / rewrite / redirect / L4 -----------------

    fn dispatch_plugin(result: &crate::config_sources::k8s::K8sTranslation) -> &PluginConfig {
        result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin")
    }

    fn dispatch_rules(plugin: &PluginConfig) -> &Vec<Value> {
        plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array")
    }

    #[test]
    fn virtual_service_mirror_emits_request_mirror_plugin() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "mirror": {"host": "127.0.0.1", "port": {"number": 9090}},
                        "mirrorPercentage": {"value": 25.0}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mirror = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "request_mirror")
            .expect("request_mirror plugin emitted for http[].mirror");
        assert_eq!(mirror.config["mirror_host"].as_str(), Some("127.0.0.1"));
        assert_eq!(mirror.config["mirror_port"].as_u64(), Some(9090));
        assert_eq!(mirror.config["percentage"].as_f64(), Some(25.0));
        // No cleartext opt-in is ever written by translation.
        assert!(mirror.config.get("allow_plaintext").is_none());
        // The mirror plugin is proxy-scoped to the route's proxy.
        assert_eq!(
            mirror.proxy_id.as_deref(),
            Some(result.config.proxies[0].id.as_str())
        );
        // The mirror plugin config must construct cleanly.
        crate::plugins::validate_plugin_config("request_mirror", &mirror.config)
            .expect("emitted request_mirror config is valid");
    }

    #[test]
    fn virtual_service_zero_percent_mirror_emits_no_plugin() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "mirror": {"host": "shadow.default.svc.cluster.local", "port": {"number": 9090}},
                        "mirrorPercentage": {"value": 0.0}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        assert!(
            !result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "request_mirror"),
            "0% mirror must not emit an inert plugin"
        );
    }

    /// GHSA-gcwp-xp94-4pcv: the mirror request would leave the proxy process
    /// over cleartext HTTP (it does not ride mesh mTLS) and a VirtualService
    /// cannot express the plaintext opt-in, so a mirror to a Service host is
    /// omitted. The rest of the VirtualService still translates.
    #[test]
    fn virtual_service_mirror_to_service_host_is_omitted_not_refused() {
        for host in [
            "shadow.default.svc.cluster.local",
            "shadow",
            "10.0.0.7",
            "localhost",
        ] {
            let route = serde_json::json!({
                "match": [{"uri": {"prefix": "/v1"}}],
                "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                "mirror": {"host": host, "port": {"number": 9090}}
            });
            assert!(virtual_service_route_mirror_is_deferred(&route), "{host}");
            let result = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [route]
                    }),
                )],
                options(),
            )
            .unwrap_or_else(|error| panic!("{host}: the VirtualService must translate: {error}"));
            assert!(
                !result
                    .config
                    .plugin_configs
                    .iter()
                    .any(|plugin| plugin.plugin_name == "request_mirror"),
                "{host}: no cleartext mirror may be emitted"
            );
            assert!(
                !result.config.proxies.is_empty(),
                "{host}: the primary route must still be translated"
            );
        }
        let loopback = serde_json::json!({"mirror": {"host": "127.0.0.1"}});
        assert!(!virtual_service_route_mirror_is_deferred(&loopback));
        let zero = serde_json::json!({
            "mirror": {"host": "shadow"},
            "mirrorPercentage": {"value": 0.0}
        });
        assert!(!virtual_service_route_mirror_is_deferred(&zero));
    }

    #[test]
    fn virtual_service_mirror_missing_host_fails_closed() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "mirror": {"port": {"number": 9090}}
                    }]
                }),
            )],
            options(),
        )
        .expect_err("mirror without host must fail closed");
        assert!(format!("{err}").contains("mirror.host"), "got: {err}");
    }

    #[test]
    fn virtual_service_rewrite_uri_projects_onto_dispatch_rule() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/api"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "rewrite": {"uri": "/v2", "authority": "internal.example.com"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let rewrite = rules
            .iter()
            .find_map(|r| r.get("rewrite"))
            .expect("a rule carries the rewrite action");
        assert_eq!(rewrite["uri"].as_str(), Some("/v2"));
        assert_eq!(rewrite["authority"].as_str(), Some("internal.example.com"));
        // The match was a prefix, so prefix-rewrite semantics apply.
        assert_eq!(rewrite["match_prefix"].as_str(), Some("/api"));
        // The emitted config must construct cleanly.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        MeshRouteDispatch::new(&plugin.config).expect("rewrite dispatch config is valid");
    }

    #[test]
    fn virtual_service_rewrite_exact_match_replaces_whole_path() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"exact": "/legacy"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "rewrite": {"uri": "/v2"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let rewrite = rules
            .iter()
            .find_map(|r| r.get("rewrite"))
            .expect("rewrite action present");
        // Exact match → no match_prefix → whole-path replacement.
        assert!(
            rewrite.get("match_prefix").is_none(),
            "exact match must not carry a prefix: {rewrite:?}"
        );
    }

    #[tokio::test]
    async fn virtual_service_rewrite_empty_prefix_match_prepends_uri() {
        // `uri: {prefix: ""}` is carried verbatim as an explicitly EMPTY
        // `match_prefix`, which strips nothing and prepends the rewrite:
        // `/users` -> `/v2/users`, matching Envoy's `prefix_rewrite` of an
        // empty matched prefix. Before the Gateway API `URLRewrite` work the
        // dispatch plugin cleared an empty prefix and replaced the whole path
        // (`/users` -> `/v2`). The method predicate keeps this on the
        // per-entry rule path; a URI-only match takes the catch-all path,
        // which derives no prefix from a root listen path.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        use crate::plugins::{Plugin, RequestContext};

        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": ""}, "method": {"exact": "GET"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "rewrite": {"uri": "/v2"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = dispatch_plugin(&result);
        let rewrite = dispatch_rules(plugin)
            .iter()
            .find_map(|r| r.get("rewrite"))
            .expect("rewrite action present");
        assert_eq!(rewrite["uri"].as_str(), Some("/v2"));
        assert_eq!(rewrite["match_prefix"].as_str(), Some(""));

        let dispatch =
            MeshRouteDispatch::new(&plugin.config).expect("rewrite dispatch config is valid");
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/users".to_string(),
        );
        let mut headers = std::collections::HashMap::new();
        let _ = dispatch.before_proxy(&mut ctx, &mut headers).await;
        assert_eq!(ctx.route_override_path.as_deref(), Some("/v2/users"));
    }

    #[test]
    fn virtual_service_redirect_projects_onto_dispatch_rule() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "redirectCode": 302}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let redirect = rules
            .iter()
            .find_map(|r| r.get("redirect"))
            .expect("redirect action present");
        assert_eq!(redirect["uri"].as_str(), Some("/new"));
        assert_eq!(redirect["redirect_code"].as_u64(), Some(302));
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        MeshRouteDispatch::new(&plugin.config).expect("redirect dispatch config is valid");
    }

    #[test]
    fn virtual_service_redirect_rejects_out_of_range_redirect_code() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "redirectCode": 404}
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid redirectCode must fail closed");

        assert!(
            err.to_string()
                .contains("redirectCode must be in the 300-399 range"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn virtual_service_redirect_projects_explicit_port() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "port": 8443}
                    }]
                }),
            )],
            options(),
        )
        .expect("redirect.port must translate");
        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let redirect = rules
            .iter()
            .find_map(|r| r.get("redirect"))
            .expect("redirect action present");
        assert_eq!(redirect["uri"].as_str(), Some("/new"));
        assert_eq!(redirect["port"].as_u64(), Some(8443));
        assert!(redirect.get("derive_port").is_none());
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        MeshRouteDispatch::new(&plugin.config).expect("redirect dispatch config is valid");
    }

    #[test]
    fn virtual_service_redirect_projects_derive_port_from_request_port() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"derivePort": "FROM_REQUEST_PORT", "scheme": "https"}
                    }]
                }),
            )],
            options(),
        )
        .expect("redirect.derivePort must translate");
        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let redirect = rules
            .iter()
            .find_map(|r| r.get("redirect"))
            .expect("redirect action present");
        assert_eq!(redirect["derive_port"].as_str(), Some("FROM_REQUEST_PORT"));
        assert_eq!(redirect["scheme"].as_str(), Some("https"));
        assert!(redirect.get("port").is_none());
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        MeshRouteDispatch::new(&plugin.config).expect("redirect dispatch config is valid");
    }

    #[test]
    fn virtual_service_redirect_projects_derive_port_from_protocol_default() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {
                            "uri": "/secure",
                            "scheme": "https",
                            "derivePort": "FROM_PROTOCOL_DEFAULT"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("FROM_PROTOCOL_DEFAULT must translate");
        let plugin = dispatch_plugin(&result);
        let rules = dispatch_rules(plugin);
        let redirect = rules
            .iter()
            .find_map(|r| r.get("redirect"))
            .expect("redirect action present");
        assert_eq!(
            redirect["derive_port"].as_str(),
            Some("FROM_PROTOCOL_DEFAULT")
        );
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        MeshRouteDispatch::new(&plugin.config).expect("redirect dispatch config is valid");
    }

    #[test]
    fn virtual_service_redirect_rejects_port_and_derive_port_together() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"port": 8443, "derivePort": "FROM_REQUEST_PORT"}
                    }]
                }),
            )],
            options(),
        )
        .expect_err("port + derivePort must fail closed");
        assert!(
            err.to_string()
                .contains("port and derivePort are mutually exclusive"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn virtual_service_redirect_rejects_invalid_port() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "port": 0}
                    }]
                }),
            )],
            options(),
        )
        .expect_err("port 0 must fail closed");
        assert!(
            err.to_string()
                .contains("redirect.port must be in the 1-65535 range"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn virtual_service_redirect_rejects_unknown_derive_port() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"derivePort": "FROM_X_FORWARDED_PORT"}
                    }]
                }),
            )],
            options(),
        )
        .expect_err("unknown derivePort must fail closed");
        assert!(
            err.to_string().contains("redirect.derivePort must be"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn virtual_service_redirect_port_update_and_delete() {
        // Create → update → delete across successive translations, matching the
        // K8s controller's full re-translate ownership model.
        let with_port = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "port": 8443}
                    }]
                }),
            )],
            options(),
        )
        .expect("create with port");
        let redirect = dispatch_rules(dispatch_plugin(&with_port))
            .iter()
            .find_map(|r| r.get("redirect").cloned())
            .expect("redirect present after create");
        assert_eq!(redirect["port"].as_u64(), Some(8443));

        let with_derive = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/old"}}],
                        "redirect": {"uri": "/new", "derivePort": "FROM_REQUEST_PORT"}
                    }]
                }),
            )],
            options(),
        )
        .expect("update to derivePort");
        let redirect = dispatch_rules(dispatch_plugin(&with_derive))
            .iter()
            .find_map(|r| r.get("redirect").cloned())
            .expect("redirect present after update");
        assert_eq!(redirect["derive_port"].as_str(), Some("FROM_REQUEST_PORT"));
        assert!(redirect.get("port").is_none());

        let deleted = translate_k8s_objects(&[], options()).expect("delete VirtualService");
        assert!(
            deleted
                .config
                .plugin_configs
                .iter()
                .filter(|p| p.plugin_name == "mesh_route_dispatch")
                .all(|p| {
                    p.config
                        .get("rules")
                        .and_then(|r| r.as_array())
                        .into_iter()
                        .flatten()
                        .all(|rule| rule.get("redirect").is_none())
                }),
            "delete must drop redirect-bearing dispatch rules"
        );
        assert!(
            !deleted
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("/old")),
            "delete must drop the redirect proxy"
        );
    }

    #[test]
    fn virtual_service_tcp_route_materializes_stream_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "tcp": [{
                        "match": [{"port": 3306}],
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("VirtualService L4 tcp routing now translates to a stream proxy");
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_port == Some(3306))
            .expect("tcp[] materializes a stream proxy on the matched port");
        assert_eq!(proxy.backend_host, "mysql.default.svc.cluster.local");
        assert_eq!(proxy.backend_port, 3306);
        assert_eq!(
            proxy.backend_scheme,
            Some(crate::config::types::BackendScheme::Tcp)
        );
        assert!(!proxy.passthrough, "plain tcp[] is not passthrough");
        assert!(
            proxy.listen_path.is_none(),
            "stream proxy has no listen_path"
        );
        let arm = &proxy
            .stream_match
            .as_ref()
            .expect("default mesh gateways project onto stream_match")
            .arms[0];
        assert_eq!(arm.gateways, vec!["mesh".to_string()]);
    }

    #[test]
    fn virtual_service_l4_match_predicates_project_onto_stream_match() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "tcp": [{
                        "match": [{
                            "port": 3306,
                            "sourceLabels": {"app": "billing"},
                            "sourceNamespace": "prod",
                            "sourceSubnets": ["10.1.0.0/16"],
                            "destinationSubnets": ["10.2.0.0/16"],
                            "gateways": ["mesh"]
                        }],
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("L4 match predicates translate");
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_port == Some(3306))
            .expect("tcp proxy");
        let arm = &proxy.stream_match.as_ref().unwrap().arms[0];
        assert_eq!(
            arm.source_labels.get("app").map(String::as_str),
            Some("billing")
        );
        assert_eq!(arm.source_namespace.as_deref(), Some("prod"));
        assert_eq!(arm.source_subnets, vec!["10.1.0.0/16".to_string()]);
        assert_eq!(arm.destination_subnets, vec!["10.2.0.0/16".to_string()]);
        assert_eq!(arm.gateways, vec!["mesh".to_string()]);

        let slice = crate::modes::mesh::slice::MeshSlice::from_gateway_config(
            &result.config,
            crate::modes::mesh::slice::MeshSliceRequest {
                node_id: "sidecar-a".to_string(),
                namespace: "default".to_string(),
                workload_spiffe_id: Some(
                    "spiffe://cluster.local/ns/default/sa/billing".to_string(),
                ),
                ..crate::modes::mesh::slice::MeshSliceRequest::default()
            },
        );
        assert_eq!(
            slice.virtual_service_l4_proxies.len(),
            1,
            "namespace-projected VirtualService L4 proxies must ride MeshSlice"
        );
    }

    #[test]
    fn virtual_service_l4_malformed_cidr_fails_closed() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "tcp": [{
                        "match": [{"port": 3306, "sourceSubnets": ["999.0.0.0/8"]}],
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("bad CIDR must fail closed");
        assert!(format!("{err}").contains("sourceSubnets"), "got {err}");
        assert!(
            !format!("{err}").contains("999.0.0.0"),
            "diagnostic must not echo the rejected operand: {err}"
        );
    }

    #[test]
    fn virtual_service_l4_match_bounds_fail_at_translation_boundary() {
        let too_many_subnets = vec![
            serde_json::Value::String("10.0.0.1/32".to_string());
            crate::proxy::stream_match::MAX_STREAM_MATCH_SUBNETS + 1
        ];
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "tcp": [{
                        "match": [{"port": 3306, "sourceSubnets": too_many_subnets}],
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("over-bound sourceSubnets must fail before matcher allocation");
        assert!(
            format!("{err}").contains("sourceSubnets must contain at most"),
            "got {err}"
        );

        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "gateways": [" ingress"],
                    "tcp": [{
                        "match": [{"port": 3306}],
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("whitespace-padded gateway must not be normalized into a trust binding");
        assert!(
            format!("{err}").contains("surrounding whitespace"),
            "got {err}"
        );
    }

    #[test]
    fn virtual_service_tls_route_materializes_passthrough_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["secure.example.com"],
                    "tls": [{
                        "match": [{"sniHosts": ["secure.example.com"]}],
                        "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("VirtualService L4 tls routing now translates to a passthrough proxy");
        // No match.port → listen port falls back to the destination port (443).
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_port == Some(443))
            .expect("tls[] materializes a passthrough proxy");
        assert!(proxy.passthrough, "tls[] SNI routing is passthrough");
        assert_eq!(proxy.hosts, vec!["secure.example.com".to_string()]);
        assert_eq!(proxy.backend_host, "backend.default.svc.cluster.local");
        assert_eq!(proxy.backend_port, 443);
    }

    #[test]
    fn virtual_service_tls_sni_hosts_must_be_subset_of_virtual_service_hosts() {
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["*.example.com"],
                    "tls": [{
                        "match": [{"sniHosts": ["secure.other.test"]}],
                        "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("out-of-scope SNI must not widen the VirtualService host binding");
        assert!(
            format!("{err}").contains("must be a subset of spec.hosts"),
            "got {err}"
        );

        let translated = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["*.example.com"],
                    "tls": [{
                        "match": [{"sniHosts": ["*.internal.example.com"]}],
                        "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("a narrower wildcard SNI is within the VirtualService host");
        let proxy = translated
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.listen_port == Some(443))
            .expect("TLS proxy");
        assert_eq!(
            proxy.hosts,
            vec![
                "internal.example.com".to_string(),
                "*.internal.example.com".to_string()
            ],
            "Istio wildcard SNI includes its suffix apex"
        );
    }

    #[test]
    fn virtual_service_l4_total_candidate_bound_is_checked_before_materialization() {
        let matches = (0..=MAX_L4_CANDIDATE_PROXIES)
            .map(|_| serde_json::json!({"port": 3306}))
            .collect::<Vec<_>>();
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["db.example.com"],
                    "tcp": [{
                        "match": matches,
                        "route": [{"destination": {"host": "mysql.default.svc.cluster.local", "port": {"number": 3306}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("an unbounded shared-listener candidate list must fail closed");
        let message = format!("{err}");
        assert!(
            message.contains("candidate stream proxies"),
            "candidate-cap diagnostic required: {err}"
        );
        assert!(
            !message.contains("may project at most"),
            "must not report the projection-cap diagnostic: {err}"
        );
    }

    #[test]
    fn virtual_service_l4_mesh_routes_stay_in_their_own_namespace() {
        // Whatever `exportTo` says, a `mesh` L4 route opens a listener only in
        // the VirtualService's own namespace. A named gateway of another
        // namespace that `exportTo` admits still receives its route.
        for (export_to, expected) in [
            (serde_json::json!(null), vec!["consumer", "default"]),
            (serde_json::json!(["*"]), vec!["consumer", "default"]),
            (
                serde_json::json!(["consumer", "."]),
                vec!["consumer", "default"],
            ),
            (serde_json::json!(["consumer"]), vec!["consumer"]),
            (serde_json::json!(["."]), vec!["default"]),
        ] {
            let mut spec = serde_json::json!({
                "hosts": ["db.example.com"],
                "gateways": ["mesh", "consumer/ingress"],
                "tcp": [{
                    "match": [{"port": 3306}],
                    "route": [{"destination": {"host": "mysql", "port": {"number": 3306}}}]
                }]
            });
            if !export_to.is_null() {
                spec["exportTo"] = export_to.clone();
            }
            let ingress = istio_gateway(
                "consumer",
                "ingress",
                serde_json::json!([{
                    "port": {"number": 3306, "protocol": "TCP"},
                    "hosts": ["default/db.example.com"]
                }]),
            );
            let translated = translate_k8s_objects(
                &[object("VirtualService", spec), ingress],
                options()
                    .with_source_namespaces(vec!["default".to_string(), "consumer".to_string()]),
            )
            .unwrap();
            let mut proxies: Vec<&Proxy> = translated
                .config
                .proxies
                .iter()
                .filter(|proxy| proxy.listen_port == Some(3306))
                .collect();
            proxies.sort_by(|a, b| a.namespace.cmp(&b.namespace));
            let namespaces: Vec<&str> = proxies.iter().map(|p| p.namespace.as_str()).collect();
            assert_eq!(namespaces, expected, "exportTo {export_to}");
            for proxy in proxies {
                let gateway = match proxy.namespace.as_str() {
                    "default" => "mesh",
                    _ => "consumer/ingress",
                };
                let arms = &proxy.stream_match.as_ref().unwrap().arms;
                assert_eq!(arms.len(), 1, "exportTo {export_to}");
                assert_eq!(arms[0].gateways, vec![gateway.to_string()]);
                assert_eq!(
                    proxy.backend_host, "mysql.default.svc.cluster.local",
                    "short destinations remain relative to the VirtualService namespace"
                );
            }
        }
    }

    #[test]
    fn virtual_service_l4_public_export_reaches_named_gateway_namespace() {
        let translated = translate_k8s_objects(
            &[
                object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["secure.example.com"],
                        "gateways": ["edge/ingress"],
                        "tls": [{
                            "match": [{
                                "sniHosts": ["secure.example.com"],
                                "sourceLabels": {"app": "client"},
                                "sourceNamespace": "consumer"
                            }],
                            "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                        }]
                    }),
                ),
                istio_gateway(
                    "edge",
                    "ingress",
                    serde_json::json!([{
                        "port": {"number": 443, "protocol": "TLS"},
                        "tls": {"mode": "PASSTHROUGH"},
                        "hosts": ["*.example.com"]
                    }]),
                ),
            ],
            options().with_source_namespaces(vec!["default".to_string(), "edge".to_string()]),
        )
        .expect("default public export reaches the named gateway namespace");
        let proxy = translated
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.listen_port == Some(443))
            .expect("named-gateway TLS proxy");
        assert_eq!(proxy.namespace, "edge");
        assert_eq!(
            proxy.stream_match.as_ref().unwrap().arms[0].gateways,
            vec!["edge/ingress".to_string()]
        );
        assert!(
            proxy.stream_match.as_ref().unwrap().arms[0]
                .source_labels
                .is_empty(),
            "sourceLabels is a mesh workload selector, independent of named gateways"
        );
        assert!(
            proxy.stream_match.as_ref().unwrap().arms[0]
                .source_namespace
                .is_none(),
            "sourceNamespace is a mesh workload selector, independent of named gateways"
        );
    }

    #[test]
    fn virtual_service_tls_route_empty_match_fails_closed() {
        // An empty `match: []` on a tls[] route carries no sniHosts to key SNI
        // routing on. It must be rejected (same as a missing match) rather than
        // silently emitting no proxy while status reports the VS accepted.
        let err = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["secure.example.com"],
                    "tls": [{
                        "match": [],
                        "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect_err("empty tls[] match must fail closed, not silently drop the route");
        assert!(
            format!("{err:?}").contains("non-empty match"),
            "expected a non-empty-match rejection, got {err:?}"
        );
    }

    #[test]
    fn virtual_service_l4_proxy_ids_do_not_collide_with_http_route_ids() {
        let http_vs = object_with_metadata(
            "VirtualService",
            "networking.istio.io/v1",
            "foo-tls",
            "default",
            serde_json::json!({
                "hosts": ["api.example.com"],
                "http": [{
                    "match": [
                        {"uri": {"prefix": "/v1"}},
                        {"uri": {"prefix": "/v2"}}
                    ],
                    "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                }]
            }),
        );
        let tls_vs = object_with_metadata(
            "VirtualService",
            "networking.istio.io/v1",
            "foo",
            "default",
            serde_json::json!({
                "hosts": ["secure.example.com"],
                "tls": [{
                    "match": [{"sniHosts": ["secure.example.com"], "port": 8443}],
                    "route": [{"destination": {"host": "secure.default.svc.cluster.local", "port": {"number": 443}}}]
                }]
            }),
        );

        let result = translate_k8s_objects(&[http_vs, tls_vs], options())
            .expect("HTTP and L4 VirtualServices translate without generated-ID shadowing");
        let ids: Vec<&str> = result
            .config
            .proxies
            .iter()
            .map(|proxy| proxy.id.as_str())
            .collect();

        assert!(
            ids.contains(&"istio-vs-default-foo-tls-0-0"),
            "HTTP route keeps its historical generated ID, got {ids:?}"
        );
        let l4_proxy = result
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.listen_port == Some(8443))
            .expect("TLS stream proxy must materialize instead of being shadowed");
        assert_eq!(l4_proxy.backend_host, "secure.default.svc.cluster.local");
        assert!(
            l4_proxy
                .id
                .starts_with("istio-vs-l4_tls__default__foo__0-0"),
            "L4 proxy must use a boundary-safe ID namespace, got {}",
            l4_proxy.id
        );
    }

    #[test]
    fn virtual_service_l4_proxy_ids_use_managed_prefix() {
        // Generated L4 stream proxies must carry the `istio-vs-` managed prefix
        // so the K8s reconciler's cleanup allowlist removes them on VS
        // delete/change instead of leaking + duplicating across reconciles.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["secure.example.com"],
                    "tls": [{
                        "match": [{"sniHosts": ["secure.example.com"], "port": 8443}],
                        "route": [{"destination": {"host": "backend.default.svc.cluster.local", "port": {"number": 443}}}]
                    }],
                    "tcp": [{
                        "match": [{"port": 9000}],
                        "route": [{"destination": {"host": "raw.default.svc.cluster.local", "port": {"number": 9000}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("VS L4 routing translates");
        let l4: Vec<&str> = result
            .config
            .proxies
            .iter()
            .filter(|p| p.listen_port == Some(8443) || p.listen_port == Some(9000))
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(l4.len(), 2, "both L4 proxies materialize, got {l4:?}");
        for id in &l4 {
            assert!(
                id.starts_with("istio-vs-") && !id.starts_with("__"),
                "L4 proxy id must use the managed istio-vs- prefix for reconciler cleanup, got {id}"
            );
        }
    }

    // -- VirtualService fault injection / retry / timeout ----------------

    /// Extract the per-rule `fault` from the first rule of a
    /// `mesh_route_dispatch` plugin config. URI-only matches produce a
    /// single catch-all rule with `match: {}`; that rule's `fault` field
    /// is what we assert in the VS fault tests below.
    fn dispatch_rule_fault(plugin: &PluginConfig) -> &Value {
        assert_eq!(plugin.plugin_name, "mesh_route_dispatch");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        let rule = rules.first().expect("at least one rule");
        rule.get("fault").expect("rule should carry fault action")
    }

    #[test]
    fn virtual_service_extracts_route_local_fault_abort() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percentage": {"value": 50.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        // VS fault is now carried per dispatch rule rather than as a
        // separate proxy-scoped `fault_injection` plugin. The translator
        // emits exactly one plugin (mesh_route_dispatch) for the URI-only
        // catch-all rule.
        assert_eq!(result.config.plugin_configs.len(), 1);
        let plugin = &result.config.plugin_configs[0];
        assert_eq!(plugin.plugin_name, "mesh_route_dispatch");
        assert_eq!(
            plugin.proxy_id.as_deref(),
            Some(result.config.proxies[0].id.as_str())
        );
        let fault = dispatch_rule_fault(plugin);
        let abort = fault.get("abort").expect("abort sub-action");
        assert_eq!(abort["status_code"], 503);
        assert_eq!(abort["percentage"], 50.0);
    }

    #[test]
    fn virtual_service_extracts_route_local_fault_delay() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "delay": {
                                "fixedDelay": "5s",
                                "percentage": {"value": 25.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.plugin_configs.len(), 1);
        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let delay = fault.get("delay").expect("delay sub-action");
        assert_eq!(delay["duration_ms"], 5000);
        assert_eq!(delay["percentage"], 25.0);
    }

    #[test]
    fn virtual_service_extracts_route_local_fault_abort_and_delay() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 500,
                                "percentage": {"value": 10.0}
                            },
                            "delay": {
                                "fixedDelay": "2s",
                                "percentage": {"value": 30.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        assert!(fault.get("abort").is_some());
        assert!(fault.get("delay").is_some());
        assert_eq!(fault["abort"]["status_code"], 500);
        assert_eq!(fault["delay"]["duration_ms"], 2000);
    }

    #[test]
    fn virtual_service_clamps_retries_to_ferrum_max() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 101,
                            "retryOn": "5xx"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0]
            .retry
            .as_ref()
            .expect("retry config should be set");
        assert_eq!(retry.max_retries, MAX_RETRIES);
    }

    #[test]
    fn virtual_service_maps_retries_to_proxy_retry_config() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 3,
                            "retryOn": "5xx,connect-failure"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        let proxy = &result.config.proxies[0];
        let retry = proxy.retry.as_ref().expect("retry config should be set");
        assert_eq!(retry.max_retries, 3);
        assert!(retry.retry_on_connect_failure);
        assert!(retry.retryable_status_codes.contains(&500));
        assert!(retry.retryable_status_codes.contains(&502));
        assert!(retry.retryable_status_codes.contains(&503));
        assert!(retry.retryable_status_codes.contains(&504));
    }

    #[test]
    fn virtual_service_maps_gateway_error_retry_on() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 2,
                            "retryOn": "gateway-error"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0]
            .retry
            .as_ref()
            .expect("retry config");
        assert_eq!(retry.max_retries, 2);
        assert!(retry.retryable_status_codes.contains(&502));
        assert!(retry.retryable_status_codes.contains(&503));
        assert!(retry.retryable_status_codes.contains(&504));
        assert!(!retry.retryable_status_codes.contains(&500));
        assert!(!retry.retry_on_connect_failure);
    }

    #[test]
    fn virtual_service_retriable_status_codes_uses_explicit_codes() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 2,
                            "retryOn": "retriable-status-codes",
                            "retriableStatusCodes": [409, 425, 503, 700]
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0]
            .retry
            .as_ref()
            .expect("retry config");
        assert_eq!(retry.retryable_status_codes, vec![409, 425, 503]);
        assert!(
            !retry.retry_on_connect_failure,
            "explicit status codes do not cover a failed connection"
        );
    }

    #[test]
    fn virtual_service_retry_5xx_covers_full_server_error_range() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 1,
                            "retryOn": "5xx"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0]
            .retry
            .as_ref()
            .expect("retry config");
        assert_eq!(retry.retryable_status_codes.len(), 100);
        assert!(retry.retryable_status_codes.contains(&500));
        assert!(retry.retryable_status_codes.contains(&599));
        assert!(
            !retry.retry_on_connect_failure,
            "5xx alone must not take bidirectional gRPC off the streaming path"
        );
    }

    #[test]
    fn virtual_service_retry_5xx_allows_explicit_non_5xx_codes() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 1,
                            "retryOn": "5xx,400,401,403,404,connect-failure"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0].retry.as_ref().expect("retry");
        assert_eq!(retry.retryable_status_codes.len(), 104);
        assert!(retry.retryable_status_codes.contains(&400));
        assert!(retry.retryable_status_codes.contains(&599));
        assert!(retry.retry_on_connect_failure);
        assert!(retry.validate_fields().is_ok());
    }

    #[test]
    fn virtual_service_zero_retry_attempts_produces_no_retry_config() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {"attempts": 0}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(result.config.proxies[0].retry.is_none());
    }

    #[test]
    fn virtual_service_retries_without_retry_on_defaults_to_connect_retry() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 3
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0].retry.as_ref().expect("retry");
        assert_eq!(retry.max_retries, 3);
        assert!(retry.retry_on_connect_failure);
        assert!(retry.retryable_status_codes.is_empty());
    }

    #[test]
    fn virtual_service_retries_refused_stream_sets_connect_retry() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 2,
                            "retryOn": "refused-stream"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let retry = result.config.proxies[0].retry.as_ref().expect("retry");
        assert!(retry.retry_on_connect_failure);
        assert!(retry.retryable_status_codes.is_empty());
    }

    #[test]
    fn virtual_service_retries_refuse_invalid_retry_on_tokens() {
        // Istio's validation refuses a retryOn token that is neither a retry
        // policy nor an HTTP status code; dropping it would report Accepted
        // while retrying on less than the operator asked for.
        for retry_on in ["503,9999", "42", "5xx,5XX", "5xx,", "connect_failure"] {
            let err = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [{
                            "match": [{"uri": {"prefix": "/v1"}}],
                            "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                            "retries": {
                                "attempts": 1,
                                "retryOn": retry_on
                            }
                        }]
                    }),
                )],
                options(),
            )
            .expect_err("invalid retryOn token must refuse the VirtualService");
            assert!(
                err.to_string().contains("http[].retries.retryOn"),
                "unexpected error for {retry_on:?}: {err}"
            );
        }
    }

    #[test]
    fn virtual_service_retries_keep_enforced_tokens_beside_unenforced_policies() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {
                            "attempts": 1,
                            "retryOn": "503,418,retriable-4xx,unavailable",
                            "perTryTimeout": "2s"
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("Istio-valid retry policies translate");

        let retry = result.config.proxies[0].retry.as_ref().expect("retry");
        assert_eq!(retry.retryable_status_codes, vec![418, 503]);
        assert!(
            !retry.retry_on_connect_failure,
            "a bare status code does not cover a failed connection"
        );
        assert_eq!(
            virtual_service_retry_deferred_fields(&serde_json::json!({
                "retryOn": "503,retriable-4xx",
                "perTryTimeout": "2s",
                "retryRemoteLocalities": true
            }))
            .len(),
            3
        );
        let deferred = virtual_service_retry_deferred_fields(&serde_json::json!({
            "attempts": 2,
            "retryOn": "5xx",
            "backoff": "250ms",
            "retryIgnorePreviousHosts": false
        }));
        assert_eq!(deferred.len(), 2, "{deferred:?}");
        assert!(deferred[0].starts_with("http[].retries.backoff "));
        assert!(deferred[1].starts_with("http[].retries.retryIgnorePreviousHosts "));
        assert!(
            virtual_service_retry_deferred_fields(&serde_json::json!({
                "attempts": 2,
                "retryOn": "5xx,connect-failure"
            }))
            .is_empty()
        );
    }

    #[test]
    fn virtual_service_http_route_without_destination_is_refused() {
        for routes in [
            serde_json::json!([{"weight": 100}]),
            serde_json::json!([
                {"destination": {"host": "api.default.svc.cluster.local"}, "weight": 100},
                {"weight": 0}
            ]),
        ] {
            let err = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [{"route": routes}]
                    }),
                )],
                options(),
            )
            .expect_err("a route[] entry without destination must refuse the VirtualService");
            assert!(err.to_string().contains("route[] requires a destination"));
        }
    }

    #[test]
    fn virtual_service_maps_timeout_to_backend_read_timeout() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "5s"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies[0].backend_read_timeout_ms, 5000);
    }

    #[test]
    fn virtual_service_clamps_timeout_to_ferrum_max() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "25h"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(
            result.config.proxies[0].backend_read_timeout_ms,
            MAX_TIMEOUT_MS
        );
    }

    #[test]
    fn virtual_service_maps_millisecond_timeout() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "500ms"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies[0].backend_read_timeout_ms, 500);
    }

    #[test]
    fn virtual_service_maps_fractional_second_timeout() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "1.5s"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies[0].backend_read_timeout_ms, 1500);
    }

    #[test]
    fn virtual_service_timeout_extended_units() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "2m"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies[0].backend_read_timeout_ms, 120_000);
    }

    #[test]
    fn virtual_service_timeout_and_retry_combined() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "timeout": "10s",
                        "retries": {"attempts": 2, "retryOn": "connect-failure,reset"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = &result.config.proxies[0];
        assert_eq!(proxy.backend_read_timeout_ms, 10_000);
        let retry = proxy.retry.as_ref().expect("retry config");
        assert_eq!(retry.max_retries, 2);
        assert!(retry.retry_on_connect_failure);
    }

    #[test]
    fn virtual_service_retry_shared_across_multiple_uri_matches() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/v1"}},
                            {"uri": {"prefix": "/v2"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "retries": {"attempts": 3, "retryOn": "5xx"},
                        "timeout": "3s"
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 2);
        for proxy in &result.config.proxies {
            assert_eq!(proxy.backend_read_timeout_ms, 3000);
            let retry = proxy.retry.as_ref().expect("retry config");
            assert_eq!(retry.max_retries, 3);
        }
    }

    #[test]
    fn virtual_service_no_fault_or_retry_or_timeout() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(result.config.plugin_configs.is_empty());
        assert!(result.config.proxies[0].retry.is_none());
        assert_eq!(result.config.proxies[0].backend_read_timeout_ms, 30_000);
    }

    #[test]
    fn virtual_service_weighted_destinations_with_retry() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [
                            {"destination": {"host": "api-v1.default.svc.cluster.local", "port": {"number": 8080}}, "weight": 80},
                            {"destination": {"host": "api-v2.default.svc.cluster.local", "port": {"number": 8081}}, "weight": 20}
                        ],
                        "retries": {"attempts": 2, "retryOn": "5xx"}
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.upstreams.len(), 1);
        let retry = result.config.proxies[0]
            .retry
            .as_ref()
            .expect("retry config");
        assert_eq!(retry.max_retries, 2);
    }

    #[test]
    fn virtual_service_fault_delay_ms_format() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "delay": {
                                "fixedDelay": "250ms",
                                "percent": 100.0
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let delay = fault.get("delay").expect("delay sub-action");
        assert_eq!(delay["duration_ms"], 250);
        assert_eq!(delay["percentage"], 100.0);
    }

    #[test]
    fn virtual_service_fault_delay_above_runtime_cap_is_clamped_and_warned() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "delay": {
                                "fixedDelay": "1h",
                                "percentage": {"value": 100.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        assert_eq!(fault["delay"]["duration_ms"], 60_000);
        assert_eq!(fault["delay"]["percentage"], 100.0);
        assert!(result.warnings.iter().any(|warning| {
            warning.contains("http[0].fault.delay.fixedDelay")
                && warning.contains("clamping")
                && warning.contains("60000 ms")
        }));
    }

    #[test]
    fn virtual_service_fault_abort_defaults_percentage_100() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let abort = fault.get("abort").expect("abort sub-action");
        assert_eq!(abort["percentage"], 100.0);
    }

    #[test]
    fn virtual_service_fault_abort_zero_percentage_skips_subfield() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percentage": {"value": 0.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(result.config.plugin_configs.is_empty());
    }

    #[test]
    fn virtual_service_fault_zero_abort_keeps_valid_delay() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percentage": {"value": 0.0}
                            },
                            "delay": {
                                "fixedDelay": "100ms",
                                "percentage": {"value": 25.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.plugin_configs.len(), 1);
        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        assert!(fault.get("abort").is_none());
        let delay = fault.get("delay").expect("delay sub-action");
        assert_eq!(delay["duration_ms"], 100);
        assert_eq!(delay["percentage"], 25.0);
    }

    #[test]
    fn virtual_service_fault_ignores_invalid_generated_plugin_config() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/zero-delay"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "delay": {
                                "fixedDelay": "0s",
                                "percentage": {"value": 100.0}
                            }
                        }
                    }, {
                        "match": [{"uri": {"prefix": "/zero-percent"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percentage": {"value": 0.0}
                            }
                        }
                    }, {
                        "match": [{"uri": {"prefix": "/bad-percent"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percent": 101.0
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert_eq!(result.config.proxies.len(), 3);
        assert!(result.config.plugin_configs.is_empty());
    }

    #[test]
    fn virtual_service_fault_abort_grpc_status_string() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["grpc.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {"host": "svc.default.svc.cluster.local", "port": {"number": 50051}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 200,
                                "grpcStatus": "UNAVAILABLE",
                                "percentage": {"value": 30.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let abort = fault.get("abort").expect("abort sub-action");
        assert_eq!(abort["grpc_status"], 14);
        assert_eq!(abort["status_code"], 200);
    }

    #[test]
    fn virtual_service_fault_abort_grpc_status_numeric() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["grpc.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {"host": "svc.default.svc.cluster.local", "port": {"number": 50051}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 200,
                                "grpcStatus": 13,
                                "percentage": {"value": 10.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let abort = fault.get("abort").expect("abort sub-action");
        assert_eq!(abort["grpc_status"], 13);
    }

    #[test]
    fn virtual_service_fault_abort_invalid_grpc_status_dropped() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["grpc.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/"}}],
                        "route": [{"destination": {"host": "svc.default.svc.cluster.local", "port": {"number": 50051}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "grpcStatus": "NOT_A_REAL_CODE",
                                "percentage": {"value": 10.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        let fault = dispatch_rule_fault(plugin);
        let abort = fault.get("abort").expect("abort sub-action");
        assert!(abort.get("grpc_status").is_none());
        assert_eq!(abort["status_code"], 503);
    }

    #[test]
    fn virtual_service_fault_plugin_scoped_to_proxy() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/v1"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}],
                        "fault": {
                            "abort": {
                                "httpStatus": 503,
                                "percentage": {"value": 10.0}
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = &result.config.plugin_configs[0];
        assert_eq!(plugin.plugin_name, "mesh_route_dispatch");
        assert!(matches!(
            plugin.scope,
            crate::config::types::PluginScope::Proxy
        ));
        assert_eq!(
            plugin.proxy_id.as_deref(),
            Some(result.config.proxies[0].id.as_str())
        );
        assert!(
            proxy_has_plugin(&result.config.proxies[0], plugin),
            "generated mesh_route_dispatch config must be associated with the proxy or PluginCache will not instantiate it"
        );
        // The route-local fault must ride on the dispatch rule.
        let fault = dispatch_rule_fault(plugin);
        assert_eq!(fault["abort"]["status_code"], 503);
    }

    // -- mesh_route_dispatch ----------------------------------------------

    #[test]
    fn virtual_service_method_match_emits_plugin_by_default() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "method": {"exact": "GET"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted");
        assert!(matches!(
            plugin.scope,
            crate::config::types::PluginScope::Proxy
        ));
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| plugin.proxy_id.as_deref() == Some(p.id.as_str()))
            .expect("plugin proxy exists");
        assert!(
            proxy_has_plugin(proxy, plugin),
            "generated mesh_route_dispatch config must be associated with its proxy"
        );
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        let methods = rules[0]["match"]["methods"]
            .as_array()
            .expect("methods array");
        assert_eq!(methods[0].as_str(), Some("GET"));
        // VirtualService match semantics: requests that miss the predicates
        // must NOT fall through to the proxy's default backend.
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "VS-emitted mesh_route_dispatch must enforce match semantics via reject_unmatched"
        );
    }

    #[test]
    fn virtual_service_method_match_preserves_exact_case() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "method": {"exact": "get"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        let methods = rules[0]["match"]["methods"]
            .as_array()
            .expect("methods array");
        assert_eq!(methods[0].as_str(), Some("get"));
    }

    #[test]
    fn virtual_service_method_regex_match_emits_plugin_with_tagged_regex() {
        // T1-B.2: VirtualService `method.regex` is now a first-class
        // mesh_route_dispatch predicate. The translator must emit the
        // tagged `{regex: "..."}` shape, NOT the legacy bare-string form
        // (which would compile as Exact), and the plugin construction must
        // succeed (regex compiled at config load time, not per request).
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "method": {"regex": "^(POST|PUT|PATCH)$"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for regex method");
        let methods = plugin.config["rules"][0]["match"]["methods"]
            .as_array()
            .expect("methods array");
        assert_eq!(methods.len(), 1);
        let method_entry = &methods[0];
        assert!(
            method_entry.is_object(),
            "regex method must emit as tagged StringMatch object, got: {method_entry}"
        );
        assert_eq!(
            method_entry["regex"].as_str(),
            Some("^(POST|PUT|PATCH)$"),
            "regex predicate must round-trip the pattern literally"
        );
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "method regex must NOT cause fail-closed request_termination anymore"
        );

        // The plugin must load successfully from the translator's JSON shape
        // (regex compiled at config-load time). A bad shape would error here.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_method_prefix_match_emits_plugin_with_tagged_prefix() {
        // T1-B.2 sibling of the regex case: `prefix` method matchers are
        // also now first-class. Tagged shape required for the plugin to
        // pick the Prefix matcher arm instead of Exact.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "method": {"prefix": "PO"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for prefix method");
        let methods = plugin.config["rules"][0]["match"]["methods"]
            .as_array()
            .expect("methods array");
        let method_entry = &methods[0];
        assert!(
            method_entry.is_object(),
            "prefix method must emit as tagged StringMatch object, got: {method_entry}"
        );
        assert_eq!(method_entry["prefix"].as_str(), Some("PO"));

        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_uri_only_match_does_not_emit_plugin() {
        // URI-only matches still get the env-var path translated, but no
        // mesh_route_dispatch plugin is emitted because there are no
        // non-URI predicates.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{"uri": {"prefix": "/api"}}],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        assert!(
            result
                .config
                .plugin_configs
                .iter()
                .all(|p| p.plugin_name != "mesh_route_dispatch"),
            "URI-only match should not emit mesh_route_dispatch"
        );
    }

    #[test]
    fn virtual_service_regex_uri_with_ignored_predicates_fails_closed() {
        // Unsupported non-URI match shapes cannot be enforced by
        // mesh_route_dispatch. A match entry with URI plus an unsupported
        // predicate (`sourceLabels`; regex method/header/queryParam values
        // are first-class now) must not materialize a naked URI proxy,
        // because that would forward every regex-URI request without the
        // gates.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"regex": "/v[0-9]+/api"},
                            "method": {"regex": "GET|POST"},
                            "headers": {"x-canary": {"regex": "v[0-9]+"}},
                            "queryParams": {"variant": {"regex": "beta|stable"}},
                            "sourceLabels": {"app": "billing"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        assert!(
            result
                .config
                .plugin_configs
                .iter()
                .all(|p| p.plugin_name != "mesh_route_dispatch"),
            "URI plus ignored predicates should not emit mesh_route_dispatch"
        );
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("~/v[0-9]+/api"))
            .expect("URI plus unsupported predicates materializes a terminating proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("unsupported predicates attach a termination plugin");
        assert!(proxy_has_plugin(proxy, plugin));
    }

    #[test]
    fn virtual_service_header_match_emits_plugin_with_headers() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "headers": {"x-canary": {"exact": "v2"}}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted");
        let headers = &plugin.config["rules"][0]["match"]["headers"];
        assert_eq!(headers["x-canary"].as_str(), Some("v2"));
    }

    #[test]
    fn virtual_service_header_regex_match_emits_plugin_with_tagged_regex() {
        // T1-B.1: VirtualService `headers.X.regex` is now a first-class
        // mesh_route_dispatch predicate. The translator must emit the
        // tagged `{regex: "..."}` shape, NOT the legacy bare-string form
        // (which would compile as Exact), and the plugin construction must
        // succeed (regex compiled at config load time, not per request).
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "headers": {"x-user": {"regex": "^admin-.*"}}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for regex header");
        let header_value = &plugin.config["rules"][0]["match"]["headers"]["x-user"];
        assert!(
            header_value.is_object(),
            "regex header must emit as tagged StringMatch object, got: {header_value}"
        );
        assert_eq!(
            header_value["regex"].as_str(),
            Some("^admin-.*"),
            "regex predicate must round-trip the pattern literally"
        );
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "header regex must NOT cause fail-closed request_termination anymore"
        );

        // The plugin must load successfully from the translator's JSON shape
        // (regex compiled at config-load time). A bad shape would error here.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_header_prefix_match_emits_plugin_with_tagged_prefix() {
        // T1-B.1 sibling of the regex case: `prefix` header matchers are
        // also now first-class. Tagged shape required for the plugin to
        // pick the Prefix matcher arm instead of Exact.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "headers": {"x-tenant": {"prefix": "admin-"}}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for prefix header");
        let header_value = &plugin.config["rules"][0]["match"]["headers"]["x-tenant"];
        assert!(
            header_value.is_object(),
            "prefix header must emit as tagged StringMatch object, got: {header_value}"
        );
        assert_eq!(header_value["prefix"].as_str(), Some("admin-"));

        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_mixed_uri_only_and_header_match_disables_reject_unmatched() {
        // Codex P1 (#3237393205): a VirtualService whose `match[]` mixes a
        // URI-only branch with a URI+header branch on the same URI must let
        // plain `/api` requests fall through to the proxy's default backend.
        // Istio `match[]` entries are ORed -- the URI-only entry is an
        // unconditional catch-all for this listen_path. With
        // `reject_unmatched: true` the silently dropped URI-only branch
        // turned legitimate traffic into 404s.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}},
                            {
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should still be emitted to surface predicates");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(
            rules.len(),
            1,
            "URI-only sibling does not become a rule; the header branch does"
        );
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(false),
            "URI-only catch-all sibling must disable reject_unmatched so plain `/api` traffic still reaches the default backend"
        );
    }

    #[test]
    fn virtual_service_match_rules_scoped_to_listen_path() {
        // Codex P1 (#3232888791): match entries from a sibling URI branch
        // must not bleed into a path-specific proxy. A `match[]` with
        // `[{uri:/api}, {uri:/v2, headers:...}]` produces two proxies
        // (`/api`, `/v2`); the header rule belongs only to the `/v2`
        // proxy. Without scoping, the `/v2` header rule fires on `/api`
        // requests too, violating VirtualService semantics.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}},
                            {
                                "uri": {"prefix": "/v2"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let api_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        let v2_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/v2"))
            .expect("/v2 proxy");

        // The /api branch is URI-only -- no rule applies to this proxy and
        // every request matches the unconditional URI branch, so we emit
        // no plugin at all (would-be plugin has zero rules).
        let api_plugin = result.config.plugin_configs.iter().find(|p| {
            p.plugin_name == "mesh_route_dispatch"
                && p.proxy_id.as_deref() == Some(api_proxy.id.as_str())
        });
        assert!(
            api_plugin.is_none(),
            "/api proxy has only a URI-only branch -- no mesh_route_dispatch plugin should be emitted"
        );

        // The /v2 branch has a header predicate. Its proxy must get a
        // plugin with the header rule AND `reject_unmatched: true` (no
        // URI-only sibling in scope for this listen_path).
        let v2_plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(v2_proxy.id.as_str())
            })
            .expect("/v2 proxy mesh_route_dispatch plugin");
        let v2_rules = v2_plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules");
        assert_eq!(v2_rules.len(), 1, "/v2 proxy sees only its own header rule");
        assert_eq!(
            v2_rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            v2_plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "/v2 has no URI-only sibling -- reject_unmatched stays on so traffic without x-canary 404s"
        );
    }

    #[test]
    fn virtual_service_unsupported_sibling_predicate_does_not_disable_reject_unmatched() {
        // Codex P1 (#3237631705): a `match[]` mixing one supported
        // `method.exact` rule with one unsupported sibling rule must NOT
        // collapse the unsupported entry onto the URI-only catch-all
        // branch. Doing so would flip `reject_unmatched` to false and
        // forward requests the operator gated (e.g., requests sneaking past
        // a route that only allows GET via `.exact` and hoped to allow
        // matching traffic via a sibling predicate the translator does not
        // honor). `method.regex` is now first-class supported (T1-B.2) and
        // `authority` is now first-class supported (T1-B.3); use
        // `sourceLabels` here (still unsupported -- sibling PRs cover
        // `sourceNamespace` / `ignoreUriCase` separately) to keep
        // exercising the fail-closed sibling path.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "method": {"exact": "GET"}},
                            {"uri": {"prefix": "/api"}, "sourceLabels": {"app": "billing"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for the GET branch");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(
            rules.len(),
            1,
            "supported method.exact rule emitted; unsupported sourceLabels sibling skipped"
        );
        assert_eq!(rules[0]["match"]["methods"][0].as_str(), Some("GET"));
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "unsupported predicate sibling must NOT relax reject_unmatched -- gated traffic should 404 instead of leaking through"
        );
    }

    #[test]
    fn virtual_service_authority_exact_match_emits_plugin_with_bare_string() {
        // T1-B.3: VirtualService `authority.exact` is now a first-class
        // mesh_route_dispatch predicate. The translator emits the
        // bare-string back-compat form for `exact` (matching how header
        // and method `exact` matchers are emitted), and the plugin
        // construction must succeed (predicate compiled at config-load
        // time, not per request).
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com", "*.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "authority": {"exact": "internal.example.com"}
                        }],
                        "route": [{"destination": {"host": "internal.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for authority predicate");
        let authority_value = &plugin.config["rules"][0]["match"]["authority"];
        assert!(
            authority_value.is_string(),
            "exact authority must emit as bare string for wire back-compat, got: {authority_value}"
        );
        assert_eq!(authority_value.as_str(), Some("internal.example.com"));
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "authority exact must NOT cause fail-closed request_termination anymore"
        );

        // The plugin must load successfully from the translator's JSON shape.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_authority_prefix_match_emits_plugin_with_tagged_prefix() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["*.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "authority": {"prefix": "api."}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for prefix authority");
        let authority_value = &plugin.config["rules"][0]["match"]["authority"];
        assert!(
            authority_value.is_object(),
            "prefix authority must emit as tagged StringMatch object, got: {authority_value}"
        );
        assert_eq!(authority_value["prefix"].as_str(), Some("api."));

        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_authority_regex_match_emits_plugin_with_tagged_regex() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["*.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "authority": {"regex": "^api\\.(prod|staging)\\.example\\.com$"}
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for regex authority");
        let authority_value = &plugin.config["rules"][0]["match"]["authority"];
        assert!(
            authority_value.is_object(),
            "regex authority must emit as tagged StringMatch object, got: {authority_value}"
        );
        assert_eq!(
            authority_value["regex"].as_str(),
            Some("^api\\.(prod|staging)\\.example\\.com$"),
            "regex predicate must round-trip the pattern literally"
        );

        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_uri_less_authority_only_match_materializes_catch_all_proxy() {
        // An `http.match[]` that contains only an `authority` predicate (no
        // URI) is now legitimate, just like the header-only catch-all case
        // already documented above: it routes "any URI with this authority"
        // on the listed hosts. Without first-class authority support, this
        // would have been silently dropped via the unsupported-key list.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["*.example.com"],
                    "http": [{
                        "match": [
                            {"authority": {"prefix": "api."}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // A URI-less, supported-predicate catch-all proxy materializes
        // and carries the mesh_route_dispatch plugin so the authority
        // predicate is actually enforced.
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin must be emitted for authority-only catch-all");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1, "single authority-only rule emitted");
        assert_eq!(
            rules[0]["match"]["authority"]["prefix"].as_str(),
            Some("api.")
        );
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "authority-only predicate must NOT cause fail-closed request_termination"
        );
    }

    #[test]
    fn virtual_service_unsupported_authority_shape_still_fails_closed() {
        // An `authority` value whose shape is not a StringMatch (e.g., a
        // bare string in the VS spec, which Istio's CRD does not accept,
        // or a typo'd operator) is treated as unsupported so the route
        // falls closed via `request_termination` rather than silently
        // accepting the route as URI-only.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "authority": "internal.example.com"}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // The unsupported-shape entry should NOT yield a mesh_route_dispatch
        // rule; instead the URI proxy is guarded by a request_termination so
        // gated traffic doesn't sneak through.
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        assert!(
            result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            }),
            "non-StringMatch authority shape must fail closed"
        );
    }

    #[test]
    fn virtual_service_unsupported_authority_operator_still_fails_closed() {
        // An `authority` object whose only operator is not in the
        // supported set (`exact` / `prefix` / `regex`) is treated as
        // unsupported. Istio does not expose other operators today, but
        // future-proofing here means an unknown operator can't leak past
        // the gate.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "authority": {"contains": "internal"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        assert!(
            result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            }),
            "unknown authority operator must fail closed"
        );
    }

    #[test]
    fn virtual_service_multi_operator_authority_still_fails_closed() {
        // Istio StringMatch objects carry exactly one operator. Do not
        // partially extract `exact` from a malformed object such as
        // `{exact, prefix}` or `{exact, contains}` — both would widen a route
        // the operator intended to gate.
        for (case, authority) in [
            (
                "two supported operators",
                serde_json::json!({"exact": "internal.example.com", "prefix": "internal."}),
            ),
            (
                "supported plus unknown operator",
                serde_json::json!({"exact": "internal.example.com", "contains": "internal"}),
            ),
        ] {
            let result = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [{
                            "match": [
                                {"uri": {"prefix": "/api"}, "authority": authority}
                            ],
                            "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }]
                    }),
                )],
                options(),
            )
            .expect("translation succeeds");

            let proxy = result
                .config
                .proxies
                .iter()
                .find(|p| p.listen_path.as_deref() == Some("/api"))
                .unwrap_or_else(|| panic!("{case}: /api proxy"));
            assert!(
                result.config.plugin_configs.iter().any(|p| {
                    p.plugin_name == "request_termination"
                        && p.proxy_id.as_deref() == Some(proxy.id.as_str())
                }),
                "{case}: malformed authority StringMatch must fail closed"
            );
        }
    }

    #[test]
    fn virtual_service_invalid_authority_values_fail_closed_before_plugin_load() {
        // Keep translator validation aligned with mesh_route_dispatch load-time
        // validation. If these shapes emitted a rule, plugin-cache rebuild would
        // reject the whole instance and leave the selected proxy forwarding to
        // its default backend instead of failing closed.
        for (case, authority) in [
            ("empty exact", serde_json::json!({"exact": ""})),
            ("empty prefix", serde_json::json!({"prefix": ""})),
            ("empty regex", serde_json::json!({"regex": ""})),
            ("invalid regex", serde_json::json!({"regex": "["})),
        ] {
            let result = translate_k8s_objects(
                &[object(
                    "VirtualService",
                    serde_json::json!({
                        "hosts": ["api.example.com"],
                        "http": [{
                            "match": [
                                {"uri": {"prefix": "/api"}, "authority": authority}
                            ],
                            "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }]
                    }),
                )],
                options(),
            )
            .expect("translation succeeds");

            let proxy = result
                .config
                .proxies
                .iter()
                .find(|p| p.listen_path.as_deref() == Some("/api"))
                .unwrap_or_else(|| panic!("{case}: /api proxy"));
            assert!(
                result.config.plugin_configs.iter().any(|p| {
                    p.plugin_name == "request_termination"
                        && p.proxy_id.as_deref() == Some(proxy.id.as_str())
                }),
                "{case}: invalid authority value must fail closed"
            );
            assert!(
                !result.config.plugin_configs.iter().any(|p| {
                    p.plugin_name == "mesh_route_dispatch"
                        && p.proxy_id.as_deref() == Some(proxy.id.as_str())
                }),
                "{case}: invalid authority value must not emit a plugin-cache-rejected rule"
            );
        }
    }

    #[test]
    fn virtual_service_unsupported_source_labels_predicate_does_not_disable_reject_unmatched() {
        // Codex P1 (#3237631705): an unsupported non-URI predicate must NOT
        // disable `reject_unmatched`. An entry consisting of `uri` plus an
        // unsupported predicate is NOT a URI-only catch-all -- it's URI
        // plus an unsupported predicate. Treating it as URI-only would
        // forward requests that don't carry the gated predicate.
        //
        // `authority` is now first-class supported (T1-B.3), so this test
        // uses `sourceLabels` (still unsupported -- sibling PRs cover
        // `sourceNamespace`, etc.) to keep exercising the fail-closed
        // sibling path.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "headers": {"x-canary": {"exact": "v2"}}},
                            {"uri": {"prefix": "/api"}, "sourceLabels": {"app": "billing"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(
            rules.len(),
            1,
            "only the supported header rule survives; sourceLabels-bearing sibling is skipped"
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "unsupported sibling predicate must NOT collapse onto URI-only catch-all"
        );
    }

    #[test]
    fn virtual_service_source_namespace_match_emits_plugin_with_string_predicate() {
        // T1-B.4: VirtualService `sourceNamespace` is now a first-class
        // mesh_route_dispatch predicate. The translator emits it as a bare
        // string under the `source_namespace` field (Istio: exact-only, no
        // `prefix`/`regex` arms in the CRD), and the plugin must load the
        // shape successfully (predicate compiled at config-load time, not
        // per request). Previously this predicate fell through to a
        // proxy-scoped `request_termination` instead of being enforced.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/api"},
                            "sourceNamespace": "prod"
                        }],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted for sourceNamespace");
        let source_ns = &plugin.config["rules"][0]["match"]["source_namespace"];
        assert!(
            source_ns.is_string(),
            "sourceNamespace must emit as a bare string for wire shape, got: {source_ns}"
        );
        assert_eq!(source_ns.as_str(), Some("prod"));
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "sourceNamespace must NOT cause fail-closed request_termination anymore"
        );

        // The plugin must load successfully from the translator's JSON shape.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_uri_less_source_namespace_only_match_materializes_catch_all_proxy() {
        // A URI-less entry whose only predicate is `sourceNamespace` is now
        // first-class supported. It routes "any URI from this namespace" on
        // the listed hosts, matching the existing header-only catch-all path
        // (`URI_LESS_MATCH_LISTEN_PATH`). Without first-class support, this
        // would have been silently dropped via the unsupported-key list.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"sourceNamespace": "prod"}
                        ],
                        "route": [{"destination": {"host": "prod.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect(
                "mesh_route_dispatch plugin must be emitted for sourceNamespace-only catch-all",
            );
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1, "single sourceNamespace-only rule emitted");
        assert_eq!(rules[0]["match"]["source_namespace"].as_str(), Some("prod"));
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == plugin.proxy_id.as_deref()
            }),
            "sourceNamespace-only predicate must NOT cause fail-closed request_termination"
        );
    }

    #[test]
    fn virtual_service_non_string_source_namespace_still_fails_closed() {
        // The Istio CRD types `sourceNamespace` as a bare string. Any other
        // JSON shape (object with operator keys, array, bool, number) is
        // outside the CRD and treated as unsupported so the route falls
        // closed via `request_termination` rather than silently widening.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "sourceNamespace": {"prefix": "prod"}}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        assert!(
            result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            }),
            "non-string sourceNamespace shape must fail closed"
        );
    }

    #[test]
    fn virtual_service_empty_string_source_namespace_fails_closed_not_open() {
        // Regression: an empty-string `sourceNamespace: ""` previously passed
        // the translator's "supported predicate" check (because `Value::as_str`
        // returns `Some("")`) and was emitted verbatim into the plugin rule.
        // The plugin's `normalize_source_namespace` then rejected it at
        // construction time, the whole `mesh_route_dispatch` plugin was
        // silently dropped at cache rebuild, and `reject_unmatched: true`
        // no longer fired — letting gated traffic flow to the default backend.
        //
        // The translator must classify empty / whitespace-only strings as
        // unsupported predicates so the route is gated by `request_termination`
        // (fail-closed) rather than relying on runtime plugin validation.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "sourceNamespace": ""}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        assert!(
            result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            }),
            "empty-string sourceNamespace must fail closed via request_termination"
        );
        // And the mesh_route_dispatch plugin (if any was emitted for the
        // proxy) must not carry an empty `source_namespace` rule that the
        // plugin would reject at construction.
        for plugin in &result.config.plugin_configs {
            if plugin.plugin_name != "mesh_route_dispatch"
                || plugin.proxy_id.as_deref() != Some(proxy.id.as_str())
            {
                continue;
            }
            let rules = plugin
                .config
                .get("rules")
                .and_then(Value::as_array)
                .expect("rules array");
            for rule in rules {
                let ns = rule
                    .get("match")
                    .and_then(|m| m.get("source_namespace"))
                    .and_then(Value::as_str);
                assert_ne!(
                    ns,
                    Some(""),
                    "translator must not emit empty source_namespace into plugin rule"
                );
            }
        }
    }

    #[test]
    fn virtual_service_whitespace_only_source_namespace_fails_closed_not_open() {
        // A whitespace-only `sourceNamespace: "   "` is also invalid (the
        // plugin's `normalize_source_namespace` rejects whitespace). Same
        // failure mode and same fail-closed remediation as empty-string.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "sourceNamespace": "   "}
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("/api proxy");
        assert!(
            result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            }),
            "whitespace-only sourceNamespace must fail closed via request_termination"
        );
    }

    #[test]
    fn virtual_service_header_only_match_materializes_catch_all() {
        // Codex P2 (#3237631709): a VirtualService whose `match[]`
        // contains only non-URI predicates (no `uri` block at all) is a
        // legitimate Istio configuration -- it routes "any URI with these
        // predicates" on the listed hosts. Previously the translator
        // dropped such routes entirely because match_paths was URI-driven.
        // Materialize a regex catch-all proxy + mesh_route_dispatch plugin
        // so the operator's predicates are actually enforced without
        // shadowing real prefix/regex routes.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"headers": {"x-canary": {"exact": "v2"}}}
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("regex catch-all proxy materialized for header-only match");
        assert_eq!(proxy.hosts, vec!["api.example.com".to_string()]);

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("plugin attached to the catch-all proxy");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "header-only match with no URI-only sibling keeps reject_unmatched on"
        );
    }

    #[test]
    fn virtual_service_header_only_match_decorates_later_default_route() {
        // Regression for the URI-less catch-all routing order: Ferrum routes
        // prefix paths before regex paths, so a generated `~.*` header-only
        // proxy loses to a later default `/` proxy. Attach the earlier
        // URI-less rule to the later default proxy as an override instead:
        // matching traffic diverts to canary, non-matching traffic stays on
        // the default backend.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [
                                {"headers": {"x-canary": {"exact": "v2"}}}
                            ],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("/")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later default proxy");

        let matched = crate::router_cache::RouterCache::new(&result.config, 0)
            .find_proxy(Some("api.example.com"), "/anything")
            .expect("default prefix proxy should match");
        assert_eq!(
            matched.proxy.id, stable_proxy.id,
            "the later default prefix is the proxy the hot router selects"
        );

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("prior URI-less rule decorates later default proxy");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
        assert_eq!(rules[0]["destination"]["backend_port"].as_u64(), Some(9090));
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(false),
            "misses must fall through to the selected default proxy backend"
        );
    }

    #[test]
    fn virtual_service_unsupported_uri_less_predicate_decorates_later_default_with_termination() {
        // Unsupported URI-less predicates cannot be represented by
        // mesh_route_dispatch. If they were skipped, the later default route
        // would serve requests that Istio gated. Collapse a terminating plugin
        // onto the selected default proxy instead. `authority` is now
        // first-class supported (T1-B.3); use `sourceLabels` (still
        // unsupported -- sibling PRs cover `sourceNamespace` separately) to
        // keep exercising the fail-closed path now that header regex/prefix
        // and authority are first-class predicates.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [
                                {"sourceLabels": {"app": "billing"}}
                            ],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("/")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later default proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("unsupported URI-less predicate terminates the selected proxy");
        assert!(proxy_has_plugin(stable_proxy, plugin));
        assert!(
            !result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "unsupported predicate must not emit a partial dispatch rule"
        );
    }

    #[test]
    fn virtual_service_ignore_uri_case_match_emits_case_insensitive_proxy_and_dispatch_rule() {
        // T1-B.5: `ignoreUriCase: true` is now first-class. The translator
        // widens the URI's listen_path to a case-insensitive regex so the
        // proxy router admits both casings, and emits a `mesh_route_dispatch`
        // rule carrying the original URI predicate + `ignore_uri_case: true`
        // so the plugin re-evaluates with ASCII case folding. A later
        // same-shape case-sensitive sibling must collapse onto the widened
        // proxy; otherwise Ferrum's prefix tier would select `/api` before
        // the widened regex and reverse Istio route order.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/Api"},
                                "ignoreUriCase": true,
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // The selected proxy uses the widened regex listen_path so both
        // `/Api*` and `/api*` hit one hot-router entry. Its default backend is
        // the later stable route; the prior canary route is guarded by the
        // dispatch plugin below.
        let widened_listen_path = "~(?i:/Api.*)";
        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some(widened_listen_path)
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("same-shape ignoreUriCase route collapses onto widened stable proxy");

        // The dispatch rules carry the prior guarded canary branch first,
        // then the later stable branch guarded by its original case-sensitive
        // URI. Without the second explicit URI predicate, widened `/API*`
        // traffic that misses the canary header would fall through to stable.
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch rule emitted for ignoreUriCase branch");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2, "canary rule plus guarded stable fallback");

        let match_obj = &rules[0]["match"];
        assert_eq!(match_obj["uri"]["prefix"].as_str(), Some("/Api"));
        assert_eq!(match_obj["ignore_uri_case"].as_bool(), Some(true));
        assert_eq!(match_obj["headers"]["x-canary"].as_str(), Some("v2"));
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
        assert_eq!(rules[1]["match"]["uri"]["prefix"].as_str(), Some("/api"));
        assert!(
            rules[1]["match"].get("ignore_uri_case").is_none(),
            "fallback route stays case-sensitive"
        );
        assert_eq!(
            rules[1]["destination"]["backend_host"].as_str(),
            Some("stable.default.svc.cluster.local")
        );
        assert_eq!(
            plugin.config["reject_unmatched"].as_bool(),
            Some(true),
            "widened proxy must reject casings that neither route admitted"
        );

        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("/api")),
            "the same-shape later route must not remain in the prefix tier"
        );

        // The plugin must construct from the translator's JSON shape — bad
        // schema or missing field would error here at load time.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_ignore_uri_case_collapsed_predicate_route_keeps_uri_guard() {
        // Same-shape collapse must guard every later route with its original
        // URI, not just URI-only fallbacks. Otherwise a later `/api` + method
        // rule installed on the widened `~(?i:/Api.*)` proxy would admit
        // `/API*` when the earlier case-insensitive canary misses.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/Api"},
                                "ignoreUriCase": true,
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "method": {"exact": "GET"}
                            }],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("~(?i:/Api.*)")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later predicate route collapses onto widened stable proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch plugin");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1]["match"]["methods"][0].as_str(), Some("GET"));
        assert_eq!(rules[1]["match"]["uri"]["prefix"].as_str(), Some("/api"));
        assert!(
            rules[1]["match"].get("ignore_uri_case").is_none(),
            "later predicate route must keep case-sensitive URI semantics"
        );
        assert_eq!(plugin.config["reject_unmatched"].as_bool(), Some(true));
    }

    #[test]
    fn virtual_service_ignore_uri_case_later_widened_route_guards_pending_case_sensitive_rule() {
        // Inverse order: the first route is case-sensitive `/api` with a
        // header gate; the later route is widened by `ignoreUriCase`. The
        // pending first-route rule is moved onto the widened proxy and must
        // carry its original `/api` URI guard, or `/API*` with the header
        // would incorrectly route to canary.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{
                                "uri": {"prefix": "/Api"},
                                "ignoreUriCase": true
                            }],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("~(?i:/Api.*)")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later widened route consumes pending case-sensitive route");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch plugin");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(rules[0]["match"]["uri"]["prefix"].as_str(), Some("/api"));
        assert!(
            rules[0]["match"].get("ignore_uri_case").is_none(),
            "pending case-sensitive route must not inherit ignore_uri_case"
        );
        assert_eq!(rules[1]["match"]["uri"]["prefix"].as_str(), Some("/Api"));
        assert_eq!(rules[1]["match"]["ignore_uri_case"].as_bool(), Some(true));
    }

    #[test]
    fn virtual_service_ignore_uri_case_later_exact_synthesizes_widened_prefix_proxy() {
        // The earlier route is a case-sensitive prefix; the later route is a
        // case-insensitive exact inside that prefix. Ferrum's prefix tier would
        // otherwise keep the stale `/api` proxy ahead of the later regex exact
        // route and return 404 on predicate misses instead of falling through.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{
                                "uri": {"exact": "/Api"},
                                "ignoreUriCase": true
                            }],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("/api")),
            "stale prefix proxy must be consumed by the synthesized widened proxy"
        );
        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("~(?i:/api.*)")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later exact route materializes on synthesized widened prefix proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch plugin");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["match"]["uri"]["prefix"].as_str(), Some("/api"));
        assert!(rules[0]["match"].get("ignore_uri_case").is_none());
        assert_eq!(rules[1]["match"]["uri"]["exact"].as_str(), Some("/Api"));
        assert_eq!(rules[1]["match"]["ignore_uri_case"].as_bool(), Some(true));
    }

    #[test]
    fn virtual_service_ignore_uri_case_chained_inverse_collapse_consumes_later_prefix() {
        // The second route synthesizes a widened prefix to consume the first
        // route. A third route inside that widened prefix must also collapse;
        // otherwise Ferrum's prefix tier would select `/api/foo` before the
        // widened regex proxy and bypass the earlier ordered rules.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{
                                "uri": {"exact": "/Api"},
                                "ignoreUriCase": true
                            }],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api/foo"}}],
                            "route": [{"destination": {"host": "foo.default.svc.cluster.local", "port": {"number": 7070}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| { matches!(p.listen_path.as_deref(), Some("/api") | Some("/api/foo")) }),
            "case-sensitive prefix-tier siblings must be consumed by the widened proxy"
        );
        let foo_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("~(?i:/api.*)")
                    && p.backend_host == "foo.default.svc.cluster.local"
            })
            .expect("third route materializes on the synthesized widened prefix proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(foo_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch plugin");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["match"]["uri"]["prefix"].as_str(), Some("/api"));
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert!(rules[0]["match"].get("ignore_uri_case").is_none());
        assert_eq!(rules[1]["match"]["uri"]["exact"].as_str(), Some("/Api"));
        assert_eq!(rules[1]["match"]["ignore_uri_case"].as_bool(), Some(true));
        assert_eq!(
            rules[2]["match"]["uri"]["prefix"].as_str(),
            Some("/api/foo")
        );
        assert!(rules[2]["match"].get("ignore_uri_case").is_none());
        assert_eq!(plugin.config["reject_unmatched"].as_bool(), Some(true));
    }

    #[test]
    fn virtual_service_ignore_uri_case_prefix_collapses_later_exact_route() {
        // Ferrum routes exact/prefix tiers before regex. A later exact route
        // inside an earlier widened prefix must therefore collapse onto the
        // widened proxy, with the exact route guarded by its original URI, so
        // the exact tier cannot bypass the earlier VirtualService route.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/Api"},
                                "ignoreUriCase": true,
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"exact": "/api/admin"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("=/api/admin")),
            "later exact route must not stay in the exact tier"
        );
        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("~(?i:/Api.*)")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later exact route collapses onto widened proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("mesh_route_dispatch plugin");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(
            rules[1]["match"]["uri"]["exact"].as_str(),
            Some("/api/admin")
        );
        assert!(rules[1]["match"].get("ignore_uri_case").is_none());
    }

    #[test]
    fn virtual_service_ignore_uri_case_exact_emits_anchored_case_insensitive_regex() {
        // `uri.exact: "/Api"` + `ignoreUriCase: true` widens to
        // `~(?i:/Api)`, which auto-anchors to `^(?i:/Api)$` — full-equality
        // matching, case-insensitive. Different from prefix (which ends
        // with `.*`).
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"exact": "/Api"},
                            "ignoreUriCase": true
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("~(?i:/Api)"))
            .expect("ignoreUriCase exact emits a regex listen_path without `.*`");
        assert_eq!(proxy.backend_host, "canary.default.svc.cluster.local");

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("dispatch rule emitted for exact ignoreUriCase");
        let match_obj = &plugin.config["rules"][0]["match"];
        assert_eq!(match_obj["uri"]["exact"].as_str(), Some("/Api"));
        assert_eq!(match_obj["ignore_uri_case"].as_bool(), Some(true));
    }

    #[test]
    fn virtual_service_ignore_uri_case_prefix_escapes_literal_regex_chars() {
        // Istio prefix operands are literal strings. After widening into the
        // regex router tier, characters like `.` and `+` must remain literal
        // rather than becoming regex operators that admit unrelated paths.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/v1.0+"},
                            "ignoreUriCase": true
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(r"~(?i:/v1\.0\+.*)"))
            .expect("literal prefix chars are regex-escaped");
        assert_eq!(proxy.backend_host, "canary.default.svc.cluster.local");
    }

    #[test]
    fn virtual_service_operator_case_insensitive_regex_is_not_literal_collapse_shape() {
        // Only translator-generated ignoreUriCase exact/prefix paths are
        // eligible for literal containment collapse. Operator-authored regex
        // listen_paths may also start with `(?i:...)`, but real regex syntax
        // such as alternation is not a literal URI shape and must not be fed
        // through the exact/prefix containment helpers.
        assert!(!listen_paths_overlap_for_route_order(
            &Some("~(?i:/api|/store)".to_string()),
            &Some("/api".to_string())
        ));
        assert!(!can_collapse_listen_path_into(
            &Some("~(?i:/api|/store)".to_string()),
            &Some("~(?i:/api.*)".to_string())
        ));
    }

    #[test]
    fn virtual_service_ignore_uri_case_without_uri_predicate_is_gracefully_ignored() {
        // `ignoreUriCase: true` has no semantic meaning without a `uri`
        // predicate — the flag changes URI case folding, and there's no URI
        // to fold. The translator silently drops the flag and emits a normal
        // dispatch rule for the supported sibling predicates (here a header
        // exact match) so the rest of the match remains routable. We do
        // NOT emit `ignore_uri_case: true` on the dispatch rule — the
        // plugin would reject `ignore_uri_case: true` without `uri` at
        // load time, which would break the gateway.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "ignoreUriCase": true,
                            "headers": {"x-canary": {"exact": "v2"}}
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // URI-less entry lands on the synthetic catch-all proxy.
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("URI-less header-only entry creates the synthetic catch-all proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("dispatch rule emitted for header-only entry");
        let match_obj = &plugin.config["rules"][0]["match"];
        assert_eq!(match_obj["headers"]["x-canary"].as_str(), Some("v2"));
        assert!(
            match_obj.get("uri").is_none(),
            "no URI predicate to fold — `uri` must be omitted from the dispatch rule"
        );
        assert!(
            match_obj.get("ignore_uri_case").is_none(),
            "the flag is meaningless without a URI predicate and must NOT be emitted \
             (the plugin would reject `ignore_uri_case: true` without `uri`)"
        );

        // The plugin must construct from the translator's JSON shape.
        use crate::plugins::mesh_route_dispatch::MeshRouteDispatch;
        let _ = MeshRouteDispatch::new(&plugin.config)
            .expect("translator output must construct the plugin");
    }

    #[test]
    fn virtual_service_ignore_uri_case_regex_keeps_operator_regex_case_sensitive() {
        // Istio documents `ignoreUriCase` as exact/prefix-only. Regex URI
        // matches keep the operator-supplied regex unchanged and the dispatch
        // rule does not carry `ignore_uri_case`.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"regex": "^/api/v[0-9]+"},
                            "ignoreUriCase": true
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("~^/api/v[0-9]+"))
            .expect("ignoreUriCase regex keeps the raw regex listen_path");
        assert_eq!(proxy.backend_host, "canary.default.svc.cluster.local");
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.config
                        .pointer("/rules/0/match/ignore_uri_case")
                        .and_then(Value::as_bool)
                        == Some(true)
            }),
            "regex URI matches must not receive exact/prefix-only ignore_uri_case"
        );
    }

    #[test]
    fn virtual_service_ignore_uri_case_false_uses_regular_uri_match() {
        // Explicit `ignoreUriCase: false` is equivalent to Istio's default
        // case-sensitive path matching and must not be treated as unsupported.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/Api"},
                            "ignoreUriCase": false
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/Api"))
            .expect("regular case-sensitive URI proxy");
        assert_eq!(proxy.backend_host, "canary.default.svc.cluster.local");
        assert!(
            !result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "request_termination"),
            "ignoreUriCase=false must not emit fail-closed termination"
        );
    }

    #[test]
    fn virtual_service_ignore_uri_case_false_with_other_unsupported_predicate_stays_uri_scoped() {
        // If some other predicate is unsupported, an explicit
        // `ignoreUriCase: false` should not broaden the fail-closed proxy to
        // the synthetic URI-less catch-all. `method.regex` is now first-class
        // supported (T1-B.2) and `authority` is now first-class supported
        // (T1-B.3); use `sourceLabels` (still unsupported) to keep
        // exercising the fail-closed sibling path.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [{
                            "uri": {"prefix": "/Api"},
                            "ignoreUriCase": false,
                            "sourceLabels": {"app": "billing"}
                        }],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/Api"))
            .expect("fail-closed proxy stays scoped to the URI match");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("unsupported sourceLabels predicate terminates the URI-scoped proxy");
        assert!(proxy_has_plugin(proxy, plugin));
        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH)),
            "ignoreUriCase=false must not force URI-less fail-closed broadening"
        );
    }

    #[test]
    fn virtual_service_same_path_guarded_route_decorates_later_default() {
        // Ordered Istio http[] routes with the same URI must behave like
        // route-list fall-through: a canary header branch can divert matches,
        // while misses continue to the later stable route. Two Ferrum proxies
        // with the same host+listen_path cannot express that, so the earlier
        // guarded branch is collapsed into a dispatch rule on the later proxy.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let api_proxies: Vec<&Proxy> = result
            .config
            .proxies
            .iter()
            .filter(|p| p.listen_path.as_deref() == Some("/api"))
            .collect();
        assert_eq!(
            api_proxies.len(),
            1,
            "same-path ordered routes must collapse to one proxy"
        );
        let stable_proxy = api_proxies[0];
        assert_eq!(
            stable_proxy.backend_host,
            "stable.default.svc.cluster.local"
        );

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("canary branch decorates the stable proxy");
        assert!(proxy_has_plugin(stable_proxy, plugin));
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
        assert_eq!(rules[0]["destination"]["backend_port"].as_u64(), Some(9090));
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(false),
            "predicate misses must fall through to the later stable backend"
        );
    }

    #[test]
    fn virtual_service_same_path_mixed_supported_and_unsupported_match_fails_closed_on_miss() {
        // If one match entry on a route is representable and a sibling on the
        // same listen_path is not, preserve the supported dispatch rule but
        // keep reject_unmatched enabled after collapse. Otherwise traffic that
        // might have matched the unsupported predicate would leak to the later
        // default route. `method.regex` is now first-class supported
        // (T1-B.2) and `authority` is now first-class supported (T1-B.3);
        // use `sourceLabels` (still unsupported) here to keep exercising the
        // fail-closed sibling path.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [
                                {"uri": {"prefix": "/api"}, "method": {"exact": "GET"}},
                                {"uri": {"prefix": "/api"}, "sourceLabels": {"app": "billing"}}
                            ],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let api_proxies: Vec<&Proxy> = result
            .config
            .proxies
            .iter()
            .filter(|p| p.listen_path.as_deref() == Some("/api"))
            .collect();
        assert_eq!(api_proxies.len(), 1);
        let stable_proxy = api_proxies[0];
        assert_eq!(
            stable_proxy.backend_host,
            "stable.default.svc.cluster.local"
        );

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("supported rule decorates the stable proxy");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["match"]["methods"][0].as_str(), Some("GET"));
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "unsupported sibling must make predicate misses fail closed"
        );
        assert!(
            !result.config.plugin_configs.iter().any(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            }),
            "a supported dispatch rule can fail closed with reject_unmatched instead of terminating every request"
        );
    }

    #[test]
    fn virtual_service_same_path_guarded_route_carries_local_timeout_on_rule() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "timeout": "250ms",
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("route-local timeout is represented on the dispatch rule");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("/api")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later stable proxy");
        assert_eq!(stable_proxy.backend_read_timeout_ms, 30_000);
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("canary branch decorates stable proxy");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["timeout_ms"].as_u64(), Some(250));
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
    }

    #[test]
    fn virtual_service_same_path_guarded_route_without_timeout_sets_timeout_disabled() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{
                                "uri": {"prefix": "/api"},
                                "headers": {"x-canary": {"exact": "v2"}}
                            }],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"uri": {"prefix": "/api"}}],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("route without timeout must not force dispatch timeout");

        let stable_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| {
                p.listen_path.as_deref() == Some("/api")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later stable proxy");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("canary branch decorates stable proxy");
        let rules = plugin.config["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["timeout_disabled"].as_bool(), Some(true));
        assert!(
            rules[0].get("timeout_ms").is_none(),
            "unconfigured VirtualService timeout should clear inherited proxy timeout instead"
        );
    }

    #[test]
    fn virtual_service_multiple_uri_less_routes_collapse_in_order() {
        // Multiple URI-less guarded routes all materialize as `~.*`; emitting
        // one proxy per route would make the first reject misses before the
        // second can match. Collapse them into one ordered rule list.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [{"headers": {"x-canary": {"exact": "v2"}}}],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [{"headers": {"x-region": {"exact": "east"}}}],
                            "route": [{"destination": {"host": "east.default.svc.cluster.local", "port": {"number": 8081}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let catch_all_proxies: Vec<&Proxy> = result
            .config
            .proxies
            .iter()
            .filter(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .collect();
        assert_eq!(
            catch_all_proxies.len(),
            1,
            "URI-less guarded route list must collapse to one catch-all proxy"
        );
        let proxy = catch_all_proxies[0];
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("collapsed catch-all has dispatch plugin");
        assert!(proxy_has_plugin(proxy, plugin));
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
        assert_eq!(
            rules[1]["match"]["headers"]["x-region"].as_str(),
            Some("east")
        );
        assert_eq!(
            rules[1]["destination"]["backend_host"].as_str(),
            Some("east.default.svc.cluster.local")
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "with no later default route, misses must still fail closed"
        );
    }

    #[test]
    fn virtual_service_header_only_match_does_not_shadow_later_regex_route() {
        // Codex P1 (#3238865239): regex routes are first-match in config
        // order. An earlier URI-less rule materialized as `~.*` must be
        // deferred after later regex URI routes; otherwise it wins routing
        // and 404s predicate misses before the later regex route can run.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [
                        {
                            "match": [
                                {"headers": {"x-canary": {"exact": "v2"}}}
                            ],
                            "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                        },
                        {
                            "match": [
                                {"uri": {"regex": "/v[0-9]+/api"}}
                            ],
                            "route": [{"destination": {"host": "stable.default.svc.cluster.local", "port": {"number": 8080}}}]
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let stable_index = result
            .config
            .proxies
            .iter()
            .position(|p| {
                p.listen_path.as_deref() == Some("~/v[0-9]+/api")
                    && p.backend_host == "stable.default.svc.cluster.local"
            })
            .expect("later regex URI proxy");
        let catch_all_index = result
            .config
            .proxies
            .iter()
            .position(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("deferred URI-less catch-all proxy");
        assert!(
            stable_index < catch_all_index,
            "later regex URI proxy must be indexed before the synthetic catch-all"
        );

        let stable_proxy = &result.config.proxies[stable_index];
        let matched = crate::router_cache::RouterCache::new(&result.config, 0)
            .find_proxy(Some("api.example.com"), "/v1/api")
            .expect("regex URI proxy should match");
        assert_eq!(
            matched.proxy.id, stable_proxy.id,
            "the hot router should select the later regex route, not the `~.*` catch-all"
        );

        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(stable_proxy.id.as_str())
            })
            .expect("prior URI-less rule decorates later regex proxy");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2")
        );
        assert_eq!(
            rules[0]["destination"]["backend_host"].as_str(),
            Some("canary.default.svc.cluster.local")
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(false),
            "predicate misses must fall through to the selected regex route backend"
        );
    }

    #[test]
    fn virtual_service_header_only_match_materializes_by_default() {
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"headers": {"x-canary": {"exact": "v2"}}}
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        assert!(
            result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH)),
            "catch-all materialized for header-only match"
        );
        assert!(
            result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "mesh_route_dispatch emitted for header-only match"
        );
    }

    #[test]
    fn virtual_service_header_only_match_with_unsupported_predicates_fails_closed() {
        // A URI-less entry whose only predicate type is unsupported cannot
        // be enforced by mesh_route_dispatch. Materializing a catch-all to
        // the route's backend would silently widen past the operator's
        // intent. Emit a terminating catch-all instead, so a later broader
        // route cannot accidentally serve the guarded traffic. `authority`
        // is now first-class supported (T1-B.3); use `sourceLabels` (still
        // unsupported -- sibling PRs cover `sourceNamespace` separately).
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"sourceLabels": {"app": "billing"}}
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        assert!(
            !result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "unsupported predicates must not emit a partial dispatch plugin"
        );
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("terminating catch-all proxy materialized");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("termination plugin attached");
        assert!(proxy_has_plugin(proxy, plugin));
    }

    #[test]
    fn virtual_service_header_only_match_with_partial_unsupported_predicates_fails_closed() {
        // A URI-less entry with one exact predicate and one unsupported
        // predicate is unsafe to materialize: mesh_route_dispatch would skip
        // the partial rule, leaving an unguarded catch-all proxy behind. The
        // translator emits a terminating catch-all instead. Header regex /
        // prefix and `authority` are now first-class supported predicates, so
        // we use a still-unsupported sibling key (`sourceLabels`) to keep
        // exercising partial-extraction fail-closed.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {
                                "headers": {
                                    "x-canary": {"exact": "v2"}
                                },
                                "sourceLabels": {"app": "billing"}
                            }
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("terminating catch-all proxy materialized");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "request_termination"
                    && p.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .expect("termination plugin attached");
        assert!(proxy_has_plugin(proxy, plugin));
        assert!(
            !result
                .config
                .plugin_configs
                .iter()
                .any(|p| p.plugin_name == "mesh_route_dispatch"),
            "partial URI-less predicates must not emit a dispatch plugin"
        );
    }

    #[test]
    fn virtual_service_mixed_uri_and_header_only_match_emits_both_proxies() {
        // A `match[]` mixing one URI entry and one URI-less header entry
        // must produce BOTH proxies: the URI-derived `/api` AND a regex
        // catch-all for the URI-less header rule. Without the catch-all,
        // `/other` requests carrying the header would 404 even though
        // Istio semantics route them via the URI-less branch.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}},
                            {"headers": {"x-canary": {"exact": "v2"}}}
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let api_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some("/api"))
            .expect("URI-derived /api proxy");
        let catch_all = result
            .config
            .proxies
            .iter()
            .find(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH))
            .expect("URI-less catch-all proxy");
        assert_ne!(api_proxy.id, catch_all.id);

        // The catch-all proxy MUST have a plugin (the URI-less header
        // rule). The `/api` proxy ALSO has a plugin because the URI-less
        // header entry applies to every listen_path of this http rule,
        // and the URI-only `/api` entry triggers has_uri_only_match.
        let api_plugin = result.config.plugin_configs.iter().find(|p| {
            p.plugin_name == "mesh_route_dispatch"
                && p.proxy_id.as_deref() == Some(api_proxy.id.as_str())
        });
        let catch_all_plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(catch_all.id.as_str())
            })
            .expect("catch-all proxy has the URI-less header rule attached");

        // /api proxy: URI-only branch keeps reject_unmatched off so
        // unrelated traffic to /api still routes.
        if let Some(plugin) = api_plugin {
            assert_eq!(
                plugin
                    .config
                    .get("reject_unmatched")
                    .and_then(Value::as_bool),
                Some(false),
                "URI-only sibling on /api proxy disables reject_unmatched"
            );
        }
        assert_eq!(
            catch_all_plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
            "catch-all proxy has no URI-only sibling in scope, so reject_unmatched stays on"
        );
    }

    #[test]
    fn virtual_service_mixed_regex_uri_and_header_only_uses_regex_catch_all() {
        // Ferrum routes prefixes before regexes. If the URI-less header
        // branch were materialized as prefix `/`, it would shadow the real
        // regex URI branch and reject requests that should match it.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"regex": "/v[0-9]+/api"}},
                            {"headers": {"x-canary": {"exact": "v2"}}}
                        ],
                        "route": [{"destination": {"host": "canary.default.svc.cluster.local", "port": {"number": 9090}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("~/v[0-9]+/api")),
            "regex URI branch must still materialize"
        );
        assert!(
            result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some(URI_LESS_MATCH_LISTEN_PATH)),
            "URI-less branch should use regex catch-all"
        );
        assert!(
            !result
                .config
                .proxies
                .iter()
                .any(|p| p.listen_path.as_deref() == Some("/")),
            "URI-less branch must not become prefix `/`, which shadows regex routes"
        );
    }

    #[test]
    fn virtual_service_partial_predicate_extraction_skips_rule() {
        // Codex P1 (#3237631705) follow-on: an entry with one supported
        // and one unsupported predicate is also unsafe to emit as a
        // partial rule. `method=GET + sourceLabels` cannot be honored
        // (the sourceLabels predicate is dropped), so emitting a rule with
        // only `methods=[GET]` would silently widen the route to match GET
        // regardless of the gated workload. Skip the entry entirely;
        // `reject_unmatched: true` 404s the request, which is the
        // fail-closed VirtualService semantic. Header regex / prefix and
        // `authority` are now first-class supported predicates, so we use a
        // still-unsupported sibling key (`sourceLabels`) to exercise this
        // partial-extraction path.
        let result = translate_k8s_objects(
            &[object(
                "VirtualService",
                serde_json::json!({
                    "hosts": ["api.example.com"],
                    "http": [{
                        "match": [
                            {"uri": {"prefix": "/api"}, "headers": {"x-canary": {"exact": "v2"}}},
                            {
                                "uri": {"prefix": "/api"},
                                "method": {"exact": "GET"},
                                "sourceLabels": {"app": "billing"}
                            }
                        ],
                        "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let plugin = result
            .config
            .plugin_configs
            .iter()
            .find(|p| p.plugin_name == "mesh_route_dispatch")
            .expect("mesh_route_dispatch plugin should be emitted");
        let rules = plugin
            .config
            .get("rules")
            .and_then(Value::as_array)
            .expect("rules array");
        assert_eq!(
            rules.len(),
            1,
            "only the fully-supported header rule emits; the partial-extraction entry is skipped"
        );
        assert_eq!(
            rules[0]["match"]["headers"]["x-canary"].as_str(),
            Some("v2"),
            "the emitted rule is the fully-supported one"
        );
        assert!(
            rules[0]["match"].get("methods").is_none(),
            "method=GET from the partial entry must NOT leak onto the surviving rule"
        );
        assert_eq!(
            plugin
                .config
                .get("reject_unmatched")
                .and_then(Value::as_bool),
            Some(true),
        );
    }

    #[test]
    fn istio_duration_secs_max_is_the_largest_projected_value() {
        // `u64::MAX` milliseconds is the parser's saturation point; mesh slice
        // decode bounds a carried CORS `max_age` by this value.
        assert_eq!(
            parse_istio_duration_secs("18446744073709551615ms"),
            Some(crate::config_sources::k8s::ISTIO_DURATION_SECS_MAX)
        );
        assert_eq!(parse_istio_duration_secs("1e30ms"), None);
    }

    #[test]
    fn parse_istio_duration_ms_formats() {
        assert_eq!(parse_istio_duration_ms("5s"), Some(5000));
        assert_eq!(parse_istio_duration_ms("1.5s"), Some(1500));
        assert_eq!(parse_istio_duration_ms("500ms"), Some(500));
        assert_eq!(parse_istio_duration_ms("0s"), Some(0));
        assert_eq!(parse_istio_duration_ms("0ms"), Some(0));
        assert_eq!(parse_istio_duration_ms("-1s"), None);
        assert_eq!(parse_istio_duration_ms("-500ms"), None);
        assert_eq!(parse_istio_duration_ms("NaN s"), None);
        assert_eq!(parse_istio_duration_ms("10"), None);
        assert_eq!(parse_istio_duration_ms("30m"), Some(1_800_000));
        assert_eq!(parse_istio_duration_ms("2h"), Some(7_200_000));
        assert_eq!(parse_istio_duration_ms("1.5h"), Some(5_400_000));
        assert_eq!(parse_istio_duration_ms("5000us"), Some(5));
        assert_eq!(parse_istio_duration_ms("100us"), Some(1));
        assert_eq!(parse_istio_duration_ms("999ns"), Some(1));
    }

    #[test]
    fn translates_authorization_policy_request_principals() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "requestPrincipals": [
                            "https://accounts.google.com/*",
                            "https://auth.example.com/admin"
                        ]
                    }
                }]
            }]
        }));

        assert_eq!(policy.rules.len(), 1);
        assert_eq!(
            policy.rules[0].request_principals,
            vec![
                "https://accounts.google.com/*".to_string(),
                "https://auth.example.com/admin".to_string(),
            ]
        );
    }

    #[test]
    fn translates_authorization_policy_request_principals_empty() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{"source": {"principals": ["spiffe://cluster.local/ns/default/sa/web"]}}]
            }]
        }));

        assert!(
            policy.rules[0].request_principals.is_empty(),
            "no requestPrincipals should produce empty list"
        );
    }

    #[test]
    fn translates_authorization_policy_source_negation_and_ip_blocks() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "principals": ["spiffe://cluster.local/ns/default/sa/web"],
                        "notPrincipals": ["cluster.local/ns/default/sa/legacy"],
                        "notNamespaces": ["kube-system"],
                        "ipBlocks": ["10.0.0.0/8"],
                        "notIpBlocks": ["10.1.0.0/16"],
                        "remoteIpBlocks": ["203.0.113.0/24"],
                        "notRemoteIpBlocks": ["198.51.100.0/24"],
                        "notRequestPrincipals": ["https://issuer/admin"]
                    }
                }]
            }]
        }));

        assert_eq!(policy.rules.len(), 1);
        let rule = &policy.rules[0];
        assert_eq!(rule.from.len(), 1, "positive principal preserved");
        assert_eq!(
            rule.not_request_principals,
            vec!["https://issuer/admin".to_string()]
        );
        let neg = &rule.source_negation;
        assert_eq!(
            neg.not_spiffe_id_patterns,
            vec!["cluster.local/ns/default/sa/legacy".to_string()]
        );
        assert_eq!(neg.not_namespace_patterns, vec!["kube-system".to_string()]);
        assert_eq!(
            neg.ip_blocks,
            vec![ParsedCidr::parse("10.0.0.0/8").unwrap()]
        );
        assert_eq!(
            neg.not_ip_blocks,
            vec![ParsedCidr::parse("10.1.0.0/16").unwrap()]
        );
        assert_eq!(
            neg.remote_ip_blocks,
            vec![ParsedCidr::parse("203.0.113.0/24").unwrap()]
        );
        assert_eq!(
            neg.not_remote_ip_blocks,
            vec![ParsedCidr::parse("198.51.100.0/24").unwrap()]
        );
    }

    #[test]
    fn authorization_policy_rejects_unsupported_source_field() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "from": [{"source": {"someFutureField": ["x"]}}]
                    }]
                }),
            )],
            options(),
        );
        let err = result.expect_err("unsupported source field must reject the resource");
        assert!(
            err.to_string()
                .contains("source[\"someFutureField\"] is unsupported"),
            "error should name the unsupported field, got: {err}"
        );
    }

    #[test]
    fn authorization_policy_rejects_malformed_ip_block() {
        let result = translate_k8s_objects(
            &[object(
                "AuthorizationPolicy",
                serde_json::json!({
                    "action": "ALLOW",
                    "rules": [{
                        "from": [{"source": {"ipBlocks": ["10.0.0.0/40"]}}]
                    }]
                }),
            )],
            options(),
        );
        let err = result.expect_err("malformed CIDR must reject the resource");
        assert!(
            err.to_string().contains("ipBlocks") && err.to_string().contains("invalid"),
            "error should flag the bad CIDR, got: {err}"
        );
    }

    #[test]
    fn authorization_policy_remote_ip_blocks_enforced_end_to_end() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{"source": {"remoteIpBlocks": ["203.0.113.0/24"]}}]
            }]
        }));
        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };
        let inside = MeshAuthzRequest {
            remote_ip: Some("203.0.113.9".parse().unwrap()),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &inside),
            MeshAuthzDecision::Allow
        );
        let outside = MeshAuthzRequest {
            remote_ip: Some("198.51.100.9".parse().unwrap()),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &outside),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn authorization_policy_from_entries_remain_or_alternatives() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [
                    {"source": {"principals": ["spiffe://cluster.local/ns/default/sa/web"]}},
                    {"source": {"requestPrincipals": ["https://auth.example.com/admin"]}}
                ]
            }]
        }));

        assert_eq!(
            policy.rules.len(),
            2,
            "each from[] source should become its own OR alternative"
        );
        assert_eq!(policy.rules[0].from.len(), 1);
        assert!(policy.rules[0].request_principals.is_empty());
        assert!(policy.rules[1].from.is_empty());
        assert_eq!(
            policy.rules[1].request_principals,
            vec!["https://auth.example.com/admin".to_string()]
        );

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        let spiffe_only = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/web").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &spiffe_only),
            MeshAuthzDecision::Allow
        );

        let jwt_only = MeshAuthzRequest {
            request_principal: Some("https://auth.example.com/admin".to_string()),
            protocol: MeshAuthzProtocol::Http,
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &jwt_only),
            MeshAuthzDecision::Allow
        );

        assert_eq!(
            evaluate_mesh_authorization(&slice, &MeshAuthzRequest::default()),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn authorization_policy_from_entry_keeps_principal_and_jwt_together() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "principals": ["spiffe://cluster.local/ns/default/sa/web"],
                        "requestPrincipals": ["https://auth.example.com/admin"]
                    }
                }]
            }]
        }));

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        let spiffe_only = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/web").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &spiffe_only),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );

        let both = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/web").expect("spiffe id"),
            ),
            request_principal: Some("https://auth.example.com/admin".to_string()),
            protocol: MeshAuthzProtocol::Http,
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &both),
            MeshAuthzDecision::Allow
        );
    }

    #[test]
    fn authorization_policy_from_entry_ands_principals_and_namespaces() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "principals": ["cluster.local/ns/default/sa/web"],
                        "namespaces": ["default"]
                    }
                }]
            }]
        }));

        let rule = &policy.rules[0];
        assert_eq!(rule.from.len(), 1);
        assert_eq!(
            rule.from[0].spiffe_id_pattern.as_deref(),
            Some("cluster.local/ns/default/sa/web")
        );
        assert_eq!(rule.from[0].namespace_pattern.as_deref(), Some("default"));

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        let web = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/web").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &web),
            MeshAuthzDecision::Allow
        );

        let same_namespace_other_sa = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/other").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &same_namespace_other_sa),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn authorization_policy_service_accounts_match_istio_source_identity() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "serviceAccounts": ["web", "payments/api"]
                    }
                }]
            }]
        }));

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        let default_web = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/web").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &default_web),
            MeshAuthzDecision::Allow
        );

        let payments_api = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://partner.local/ns/payments/sa/api").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &payments_api),
            MeshAuthzDecision::Allow
        );

        let other = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/other/sa/web").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &other),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn authorization_policy_trust_domains_and_not_service_accounts_apply() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {
                        "trustDomains": ["cluster.*"],
                        "notTrustDomains": ["cluster.bad"],
                        "notServiceAccounts": ["legacy"]
                    }
                }]
            }]
        }));

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        let client = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &client),
            MeshAuthzDecision::Allow
        );

        let denied_sa = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.local/ns/default/sa/legacy").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &denied_sa),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );

        let denied_td = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://cluster.bad/ns/default/sa/client").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &denied_td),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );

        let outside_td = MeshAuthzRequest {
            source_principal: Some(
                SpiffeId::new("spiffe://partner.local/ns/default/sa/client").expect("spiffe id"),
            ),
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &outside_td),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );
    }

    #[test]
    fn request_principals_block_anonymous_requests_in_authz_evaluation() {
        let policy = translated_authorization_policy(serde_json::json!({
            "action": "ALLOW",
            "rules": [{
                "from": [{
                    "source": {"requestPrincipals": ["*"]}
                }]
            }]
        }));

        let slice = MeshSlice {
            mesh_policies: vec![policy],
            ..MeshSlice::default()
        };

        // `requestPrincipals` is HTTP-only, so this must be an HTTP-family
        // request for "anonymous" to mean "no JWT presented" rather than
        // "the attribute is unreadable on this path".
        let anon = MeshAuthzRequest {
            protocol: MeshAuthzProtocol::Http,
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &anon),
            MeshAuthzDecision::Deny {
                policy: "implicit-deny".to_string()
            }
        );

        let authed = MeshAuthzRequest {
            request_principal: Some("https://auth.example.com/user".to_string()),
            protocol: MeshAuthzProtocol::Http,
            ..MeshAuthzRequest::default()
        };
        assert_eq!(
            evaluate_mesh_authorization(&slice, &authed),
            MeshAuthzDecision::Allow
        );
    }

    #[test]
    fn parse_istio_duration_rejects_negative_non_finite_and_overflow() {
        assert_eq!(parse_istio_duration_ms("-1s"), None);
        assert_eq!(parse_istio_duration_ms("NaNs"), None);
        assert_eq!(parse_istio_duration_ms("infms"), None);
        assert_eq!(
            parse_istio_duration_ms("999999999999999999999999999999m"),
            None
        );
    }

    #[test]
    fn parse_istio_duration_secs_rounds_positive_subseconds_up() {
        assert_eq!(parse_istio_duration_secs("0.5s"), Some(1));
        assert_eq!(parse_istio_duration_secs("1.1s"), Some(2));
        assert_eq!(parse_istio_duration_secs("0s"), Some(0));
    }

    #[test]
    fn destination_rule_outlier_interval_rejects_zero_and_rounds_subsecond() {
        let zero_error = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "outlierDetection": {
                            "interval": "0s"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero outlier interval must fail closed");
        assert!(
            zero_error
                .to_string()
                .contains("outlierDetection.interval must be a positive duration string")
        );

        let subsecond_interval = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "outlierDetection": {
                            "interval": "0.5s"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let mesh = subsecond_interval.config.mesh.expect("mesh config");
        assert_eq!(
            mesh.destination_rules[0]
                .traffic_policy
                .as_ref()
                .and_then(|policy| policy.outlier_detection.as_ref())
                .and_then(|outlier| outlier.interval_seconds),
            Some(1)
        );
    }

    // ── ProxyConfig translation ─────────────────────────────────────────

    #[test]
    fn translates_proxy_config_with_all_fields_populated() {
        let result = translate_k8s_objects(
            &[object(
                "ProxyConfig",
                serde_json::json!({
                    "selector": {"matchLabels": {"app": "api"}},
                    "concurrency": 4,
                    "image": {"imageType": "distroless"},
                    "environmentVariables": {
                        "GOMAXPROCS": "4",
                        "PILOT_ENABLE_FOO": "true"
                    },
                    "tracing": {"sampling": 42.5}
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        let pc = &mesh.proxy_configs[0];
        assert_eq!(pc.name, "sample");
        assert_eq!(pc.namespace, "default");
        match &pc.scope {
            PolicyScope::WorkloadSelector { selector } => {
                assert_eq!(selector.labels.get("app").map(String::as_str), Some("api"));
                assert_eq!(selector.namespace.as_deref(), Some("default"));
            }
            other => panic!("expected WorkloadSelector scope, got {other:?}"),
        }
        assert_eq!(pc.concurrency, Some(4));
        assert_eq!(pc.image.as_deref(), Some("distroless"));
        assert_eq!(
            pc.environment.get("GOMAXPROCS").map(String::as_str),
            Some("4")
        );
        assert_eq!(
            pc.environment.get("PILOT_ENABLE_FOO").map(String::as_str),
            Some("true")
        );
        assert_eq!(pc.tracing_sampling, Some(42.5));
    }

    #[test]
    fn translates_proxy_config_without_selector_is_namespace_default() {
        let result = translate_k8s_objects(
            &[object(
                "ProxyConfig",
                serde_json::json!({
                    "concurrency": 2
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        let pc = &mesh.proxy_configs[0];
        match &pc.scope {
            PolicyScope::Namespace { namespace } => {
                assert_eq!(namespace, "default");
            }
            other => panic!("expected Namespace scope, got {other:?}"),
        }
        assert_eq!(pc.namespace, "default");
        assert_eq!(pc.concurrency, Some(2));
    }

    #[test]
    fn translates_proxy_config_omits_unset_fields() {
        let result =
            translate_k8s_objects(&[object("ProxyConfig", serde_json::json!({}))], options())
                .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        let pc = &mesh.proxy_configs[0];
        match &pc.scope {
            PolicyScope::Namespace { namespace } => assert_eq!(namespace, "default"),
            other => panic!("expected Namespace scope, got {other:?}"),
        }
        assert!(pc.concurrency.is_none());
        assert!(pc.image.is_none());
        assert!(pc.environment.is_empty());
        assert!(pc.tracing_sampling.is_none());
    }

    #[test]
    fn translates_root_namespace_proxy_config_without_selector_is_mesh_wide() {
        // A ProxyConfig in the Istio root namespace with no selector is the
        // canonical Istio pattern for a mesh-wide default. The previous
        // namespace-only filter dropped this entirely; PolicyScope::MeshWide
        // is the fix.
        let result = translate_k8s_objects(
            &[K8sObject {
                api_version: "networking.istio.io/v1beta1".to_string(),
                kind: "ProxyConfig".to_string(),
                metadata: K8sMetadata {
                    name: "mesh-default".to_string(),
                    uid: String::new(),
                    namespace: "istio-config".to_string(),
                    generation: None,
                    labels: HashMap::new(),
                    creation_timestamp: None,
                    deletion_timestamp: None,
                    annotations: HashMap::new(),
                },
                spec: serde_json::json!({"tracing": {"sampling": 5.0}}),
                status: Value::Object(serde_json::Map::new()),
            }],
            options_for_namespace("default")
                .with_istio_root_namespace("istio-config".to_string())
                .with_source_namespaces(vec!["default".to_string(), "istio-config".to_string()]),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        let pc = &mesh.proxy_configs[0];
        assert!(
            matches!(pc.scope, PolicyScope::MeshWide),
            "expected MeshWide, got {:?}",
            pc.scope
        );
        assert_eq!(pc.tracing_sampling, Some(5.0));
    }

    #[test]
    fn translates_root_namespace_proxy_config_with_selector_is_mesh_wide_selector() {
        // A ProxyConfig in the Istio root namespace with a selector applies
        // to matching workloads across all namespaces. Encoded as
        // PolicyScope::WorkloadSelector with namespace=None — same pattern
        // as Telemetry / RequestAuthentication.
        let result = translate_k8s_objects(
            &[K8sObject {
                api_version: "networking.istio.io/v1beta1".to_string(),
                kind: "ProxyConfig".to_string(),
                metadata: K8sMetadata {
                    name: "mesh-api".to_string(),
                    uid: String::new(),
                    namespace: "istio-config".to_string(),
                    generation: None,
                    labels: HashMap::new(),
                    creation_timestamp: None,
                    deletion_timestamp: None,
                    annotations: HashMap::new(),
                },
                spec: serde_json::json!({
                    "selector": {"matchLabels": {"app": "api"}},
                    "tracing": {"sampling": 50.0}
                }),
                status: Value::Object(serde_json::Map::new()),
            }],
            options_for_namespace("default")
                .with_istio_root_namespace("istio-config".to_string())
                .with_source_namespaces(vec!["default".to_string(), "istio-config".to_string()]),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        let pc = &mesh.proxy_configs[0];
        match &pc.scope {
            PolicyScope::WorkloadSelector { selector } => {
                assert_eq!(selector.labels.get("app").map(String::as_str), Some("api"));
                assert!(
                    selector.namespace.is_none(),
                    "root-namespace selector must drop namespace pin"
                );
            }
            other => panic!("expected WorkloadSelector with no namespace, got {other:?}"),
        }
        assert_eq!(pc.tracing_sampling, Some(50.0));
    }

    #[test]
    fn proxy_config_concurrency_overflow_is_rejected() {
        // Out-of-range concurrency must surface as an InvalidResource error
        // instead of silently clamping to u32::MAX.
        let err = translate_k8s_objects(
            &[object(
                "ProxyConfig",
                serde_json::json!({"concurrency": 9_999_999_999_u64}),
            )],
            options(),
        )
        .expect_err("overflow must be rejected");

        match err {
            K8sTranslateError::InvalidResource { kind, message, .. } => {
                assert_eq!(kind, "ProxyConfig");
                assert!(
                    message.contains("concurrency"),
                    "error message must mention concurrency: {message}"
                );
            }
            other => panic!("expected InvalidResource, got {other:?}"),
        }
    }

    #[test]
    fn proxy_config_concurrency_invalid_json_forms_are_rejected() {
        // A present-but-invalid concurrency value must surface as
        // InvalidResource — not silently dropped via the `as_u64` filter.
        let bad_values = [
            ("string", serde_json::json!("4")),
            ("float", serde_json::json!(4.5)),
            ("negative", serde_json::json!(-1)),
            ("bool", serde_json::json!(true)),
            ("array", serde_json::json!([4])),
            ("object", serde_json::json!({"n": 4})),
        ];

        for (label, bad) in bad_values {
            let err = translate_k8s_objects(
                &[object(
                    "ProxyConfig",
                    serde_json::json!({"concurrency": bad}),
                )],
                options(),
            )
            .expect_err(&format!("expected InvalidResource for {label}"));
            match err {
                K8sTranslateError::InvalidResource { kind, message, .. } => {
                    assert_eq!(kind, "ProxyConfig", "case {label}");
                    assert!(
                        message.contains("concurrency"),
                        "case {label}: error must mention concurrency: {message}"
                    );
                }
                other => panic!("case {label}: expected InvalidResource, got {other:?}"),
            }
        }
    }

    #[test]
    fn proxy_config_concurrency_null_is_treated_as_unset() {
        // Explicit JSON null is semantically equivalent to omitting the
        // field — both mean "use the data plane default."
        let result = translate_k8s_objects(
            &[object(
                "ProxyConfig",
                serde_json::json!({"concurrency": serde_json::Value::Null}),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.proxy_configs.len(), 1);
        assert!(mesh.proxy_configs[0].concurrency.is_none());
    }

    #[test]
    fn proxy_config_tracing_sampling_rejects_unusable_values() {
        // Mirror Telemetry.tracing.randomSamplingPercentage and the
        // concurrency fail-closed contract: a present-but-unusable sampling
        // value must surface as InvalidResource so FerrumAccepted=False
        // rather than silently dropping (string) or pushing an out-of-range
        // percentage into every matching workload's workload_metrics.
        //
        // Istio's v1beta1 ProxyConfig CRD has no `tracing` property in its
        // structural spec schema, so on a real cluster the API server prunes
        // `spec.tracing` before the watcher sees it. These cases pin the
        // translator contract for non-pruned object feeds; they are not a
        // claim that an operator can set this field via `kubectl apply`.
        let bad_values = [
            ("out_of_range_high", serde_json::json!(5000.0)),
            ("out_of_range_low", serde_json::json!(-1.0)),
            ("string", serde_json::json!("50")),
            ("bool", serde_json::json!(true)),
            ("array", serde_json::json!([50.0])),
            ("object", serde_json::json!({"n": 50.0})),
        ];

        for (label, bad) in bad_values {
            let err = translate_k8s_objects(
                &[object(
                    "ProxyConfig",
                    serde_json::json!({ "tracing": { "sampling": bad } }),
                )],
                options(),
            )
            .expect_err(&format!("expected InvalidResource for {label}"));
            match err {
                K8sTranslateError::InvalidResource { kind, message, .. } => {
                    assert_eq!(kind, "ProxyConfig", "case {label}");
                    assert!(
                        message.contains("spec.tracing.sampling"),
                        "case {label}: error must name tracing.sampling: {message}"
                    );
                }
                other => panic!("case {label}: expected InvalidResource, got {other:?}"),
            }
        }

        // Inclusive bounds and an integer JSON number stay accepted.
        for accepted in [
            serde_json::json!(0.0),
            serde_json::json!(100.0),
            serde_json::json!(50),
        ] {
            let result = translate_k8s_objects(
                &[object(
                    "ProxyConfig",
                    serde_json::json!({ "tracing": { "sampling": accepted } }),
                )],
                options(),
            )
            .unwrap_or_else(|error| panic!("sampling {accepted} must be accepted: {error}"));
            let mesh = result.config.mesh.expect("mesh config");
            assert_eq!(
                mesh.proxy_configs[0].tracing_sampling,
                accepted.as_f64(),
                "accepted sampling must round-trip"
            );
        }

        // Explicit JSON null is unset, matching concurrency semantics.
        let result = translate_k8s_objects(
            &[object(
                "ProxyConfig",
                serde_json::json!({ "tracing": { "sampling": serde_json::Value::Null } }),
            )],
            options(),
        )
        .expect("null sampling is unset");
        assert!(
            result.config.mesh.unwrap().proxy_configs[0]
                .tracing_sampling
                .is_none()
        );
    }

    #[test]
    fn proxy_config_workload_selector_wins_over_namespace_default() {
        // Two ProxyConfigs in same namespace: one namespace-default (no
        // selector), one with a workload selector. Slice resolution must
        // prefer the workload-scoped one for a matching workload.
        use crate::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
        use std::collections::BTreeMap;

        let result = translate_k8s_objects(
            &[
                object(
                    "ProxyConfig",
                    serde_json::json!({"tracing": {"sampling": 10.0}}),
                ),
                K8sObject {
                    api_version: "networking.istio.io/v1beta1".to_string(),
                    kind: "ProxyConfig".to_string(),
                    metadata: K8sMetadata {
                        name: "api-overrides".to_string(),
                        uid: String::new(),
                        namespace: "default".to_string(),
                        generation: None,
                        labels: HashMap::new(),
                        creation_timestamp: None,
                        deletion_timestamp: None,
                        annotations: HashMap::new(),
                    },
                    spec: serde_json::json!({
                        "selector": {"matchLabels": {"app": "api"}},
                        "tracing": {"sampling": 99.0}
                    }),
                    status: Value::Object(serde_json::Map::new()),
                },
            ],
            options(),
        )
        .expect("translation succeeds");
        let gateway_config = result.config;
        assert_eq!(gateway_config.mesh.as_ref().unwrap().proxy_configs.len(), 2);

        let request = MeshSliceRequest {
            node_id: "node-a".to_string(),
            namespace: "default".to_string(),
            workload_spiffe_id: None,
            labels: BTreeMap::from([("app".to_string(), "api".to_string())]),
            cluster_domain: "cluster.local".to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        let slice = MeshSlice::from_gateway_config(&gateway_config, request);
        // Both should match — namespace-default applies to any workload, and
        // the workload-scoped one applies to `app=api`.
        assert_eq!(slice.proxy_configs.len(), 2);

        let resolved = slice
            .resolved_proxy_config()
            .expect("expected resolved proxy_config");
        assert_eq!(resolved.tracing_sampling, Some(99.0));
        assert_eq!(resolved.name, "api-overrides");
    }
    // ── DestinationRule trafficPolicy.tls ───────────────────────────────

    #[test]
    fn translates_destination_rule_tls_simple_with_ca() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "caCertificates": "k8s://default/reviews-tls#ca.crt",
                            "sni": "reviews.example.com"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert_eq!(tls.mode, MtlsMode::Simple);
        assert_eq!(
            tls.ca_certificates.as_deref(),
            Some("k8s://default/reviews-tls#ca.crt")
        );
        assert_eq!(tls.sni.as_deref(), Some("reviews.example.com"));
        assert!(tls.client_certificate.is_none());
        assert!(tls.private_key.is_none());
        assert!(!tls.insecure_skip_verify);
    }

    #[test]
    fn translates_destination_rule_tls_mutual_with_cert_and_key() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "MUTUAL",
                            "caCertificates": "k8s://default/reviews-tls#ca.crt",
                            "clientCertificate": "k8s://default/reviews-tls#tls.crt",
                            "privateKey": "k8s://default/reviews-tls#tls.key",
                            "subjectAltNames": ["spiffe://example/sa/reviews"],
                            "insecureSkipVerify": false
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert_eq!(tls.mode, MtlsMode::Mutual);
        assert_eq!(
            tls.client_certificate.as_deref(),
            Some("k8s://default/reviews-tls#tls.crt")
        );
        assert_eq!(
            tls.private_key.as_deref(),
            Some("k8s://default/reviews-tls#tls.key")
        );
        assert_eq!(
            tls.ca_certificates.as_deref(),
            Some("k8s://default/reviews-tls#ca.crt")
        );
        assert_eq!(
            tls.subject_alt_names,
            vec!["spiffe://example/sa/reviews".to_string()]
        );
        assert!(!tls.insecure_skip_verify);
    }

    #[test]
    fn translates_destination_rule_tls_rejects_too_many_subject_alt_names() {
        let too_many_sans: Vec<String> = (0..=MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES)
            .map(|i| format!("san-{i}.example.com"))
            .collect();
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "subjectAltNames": too_many_sans
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("too many subjectAltNames must fail");

        assert!(
            err.to_string()
                .contains("subjectAltNames must not have more than"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_rejects_overlong_subject_alt_name() {
        let overlong_san = format!(
            "{}.example.com",
            "a".repeat(MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH)
        );
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "subjectAltNames": [overlong_san]
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("overlong subjectAltNames entry must fail");

        assert!(
            err.to_string()
                .contains("subjectAltNames[0] must not exceed"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_rejects_invalid_sni() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "sni": "*.mesh.internal"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("wildcard SNI must fail");

        assert!(
            err.to_string().contains("trafficPolicy.tls.sni"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_rejects_invalid_san_content() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "subjectAltNames": ["spiffe://cluster.local"]
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("SPIFFE URI without path must fail");

        assert!(err.to_string().contains("subjectAltNames[0]"), "got: {err}");
    }

    #[test]
    fn translates_destination_rule_tls_mutual_rejects_missing_cert_or_key() {
        // MUTUAL requires BOTH clientCertificate AND privateKey.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "MUTUAL",
                            "clientCertificate": "/etc/certs/client.pem"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("MUTUAL without privateKey must fail");
        assert!(
            err.to_string()
                .contains("MUTUAL requires both clientCertificate and privateKey"),
            "got: {err}"
        );

        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "MUTUAL",
                            "privateKey": "/etc/certs/client.key"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("MUTUAL without clientCertificate must fail");
        assert!(
            err.to_string()
                .contains("MUTUAL requires both clientCertificate and privateKey"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_istio_mutual() {
        // ISTIO_MUTUAL must not carry explicit cert/key/CA — Istio reuses
        // the workload's SPIFFE identity material.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "ISTIO_MUTUAL",
                            "sni": "reviews.example.com"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert_eq!(tls.mode, MtlsMode::IstioMutual);
        assert!(tls.client_certificate.is_none());
        assert!(tls.private_key.is_none());
        assert!(tls.ca_certificates.is_none());
        assert_eq!(tls.sni.as_deref(), Some("reviews.example.com"));
    }

    #[test]
    fn translates_destination_rule_tls_istio_mutual_rejects_explicit_cert() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "ISTIO_MUTUAL",
                            "clientCertificate": "/etc/certs/client.pem",
                            "privateKey": "/etc/certs/client.key"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("ISTIO_MUTUAL with explicit cert/key must fail");
        assert!(
            err.to_string()
                .contains("ISTIO_MUTUAL must not set clientCertificate/privateKey/caCertificates"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_istio_mutual_rejects_explicit_ca() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "ISTIO_MUTUAL",
                            "caCertificates": "/etc/certs/ca.pem"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("ISTIO_MUTUAL with explicit CA must fail");
        assert!(
            err.to_string()
                .contains("ISTIO_MUTUAL must not set clientCertificate/privateKey/caCertificates"),
            "got: {err}"
        );
    }

    #[test]
    fn translates_destination_rule_tls_disable() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {"mode": "DISABLE"}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert_eq!(tls.mode, MtlsMode::Disable);
    }

    #[test]
    fn translates_destination_rule_tls_insecure_skip_verify() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "insecureSkipVerify": true
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert!(tls.insecure_skip_verify);
    }

    #[test]
    fn destination_rule_rejects_system_roots_with_insecure_skip_verify() {
        let error = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "caCertificates": "system://",
                            "insecureSkipVerify": true
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("system roots with verification disabled must fail translation");

        let diagnostic = error.to_string();
        assert!(diagnostic.contains("caCertificates"), "{diagnostic}");
        assert!(diagnostic.contains("insecureSkipVerify"), "{diagnostic}");
        assert!(diagnostic.contains("system://"), "{diagnostic}");
    }

    #[test]
    fn destination_rule_rejects_noncanonical_system_roots_source() {
        let error = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {
                            "mode": "SIMPLE",
                            "caCertificates": "system://corp-ca.pem"
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("a system trust source with a path suffix must fail translation");

        assert!(
            error.to_string().contains("must be exactly `system://`"),
            "{error}"
        );
    }

    #[test]
    fn destination_rule_without_tls_translates_to_none() {
        // Preserves today's behavior: no tls block in DR -> MeshTrafficPolicy.tls is None.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "loadBalancer": {"simple": "ROUND_ROBIN"}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tp = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy");
        assert!(tp.tls.is_none());
    }

    #[test]
    fn destination_rule_rejects_unsupported_tls_mode() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {"mode": "BANANA"}
                    }
                }),
            )],
            options(),
        )
        .expect_err("unsupported TLS mode must fail");
        assert!(
            err.to_string()
                .contains("trafficPolicy.tls.mode \"BANANA\" is unsupported"),
            "got: {err}"
        );
    }

    #[test]
    fn destination_rule_subset_tls_is_parsed_without_warning() {
        // Per-subset trafficPolicy.tls is now applied per-subset by the
        // cold-path apply in `src/modes/mesh/mod.rs::resolve_subset_traffic_policy_tls`
        // and projected onto `Proxy.resolved_tls` for proxies that select the
        // subset via `upstream_subset`. The translator parses it onto
        // `MeshSubset.traffic_policy.tls` with no warning.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "tls": {
                                "mode": "SIMPLE",
                                "caCertificates": "k8s://default/reviews-v1-tls#ca.crt"
                            }
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let subset = &mesh.destination_rules[0].subsets[0];
        let tls = subset
            .traffic_policy
            .as_ref()
            .expect("subset traffic policy")
            .tls
            .as_ref()
            .expect("subset tls");
        assert_eq!(tls.mode, MtlsMode::Simple);
        assert_eq!(
            tls.ca_certificates.as_deref(),
            Some("k8s://default/reviews-v1-tls#ca.crt")
        );

        // No translator-level warning is emitted because the per-subset TLS
        // overlay is applied on the cold path.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("trafficPolicy.tls is parsed but not yet applied per-subset")),
            "expected no per-subset tls warning, got: {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_tls_defaults_to_simple_mode() {
        // Istio defaults `tls.mode` to SIMPLE when the field is omitted from
        // the block. Preserve that semantics.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "tls": {"caCertificates": "k8s://default/reviews-tls#ca.crt"}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let tls = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .expect("traffic policy")
            .tls
            .as_ref()
            .expect("tls block");
        assert_eq!(tls.mode, MtlsMode::Simple);
    }

    // ── Service.spec.ports[].name resolution ──────────────────────────────

    fn service_with_named_ports(name: &str, namespace: &str, ports: &[(&str, u16)]) -> K8sObject {
        let ports_json: Vec<Value> = ports
            .iter()
            .map(|(name, port)| serde_json::json!({"name": name, "port": *port}))
            .collect();
        K8sObject {
            api_version: "v1".to_string(),
            kind: "Service".to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: namespace.to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: serde_json::json!({ "ports": ports_json }),
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn virtual_service_with_destination(name: &str, destination: Value) -> K8sObject {
        K8sObject {
            api_version: "networking.istio.io/v1".to_string(),
            kind: "VirtualService".to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: serde_json::json!({
                "hosts": ["api.example.com"],
                "http": [{
                    "match": [{"uri": {"prefix": "/api"}}],
                    "route": [{"destination": destination}]
                }]
            }),
            status: Value::Object(serde_json::Map::new()),
        }
    }

    #[test]
    fn vs_destination_port_name_resolves_against_collected_service() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080), ("grpc", 9090)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );

        let result = translate_k8s_objects(&[svc, vs], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn vs_destination_port_number_still_wins_over_name() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"number": 7777, "name": "http"}
            }),
        );

        let result = translate_k8s_objects(&[svc, vs], options()).expect("translation succeeds");
        // Explicit `number` takes precedence even when both are set.
        assert_eq!(result.config.proxies[0].backend_port, 7777);
    }

    #[test]
    fn vs_destination_port_name_short_host_uses_vs_namespace() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews",
                "port": {"name": "http"}
            }),
        );

        let result = translate_k8s_objects(&[svc, vs], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn vs_destination_port_name_unknown_fails_closed() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "missing-port"}
            }),
        );

        let err = translate_k8s_objects(&[svc, vs], options())
            .expect_err("unknown port name must fail closed");
        assert!(
            err.to_string().contains("missing-port"),
            "error must name the missing port: {err}"
        );
    }

    #[test]
    fn vs_destination_no_port_defaults_to_80() {
        // No port block at all — preserve today's "default to 80" behavior
        // regardless of whether a matching Service exists.
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local"
            }),
        );

        let result = translate_k8s_objects(&[vs], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies[0].backend_port, 80);
    }

    #[test]
    fn service_object_is_not_translated_as_warning() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let result = translate_k8s_objects(&[svc], options()).expect("translation succeeds");
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("Ignoring unsupported Kubernetes resource kind 'Service'")),
            "Service kind must be consumed by the port-name pre-pass, not warned: {:?}",
            result.warnings
        );
    }

    #[test]
    fn vs_destination_port_name_isolates_services_by_namespace() {
        // Two services named `reviews` in different namespaces with the same
        // port name but different port numbers; lookup must resolve against
        // the namespace embedded in the destination host, not the first match.
        let svc_default = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let mut svc_prod = service_with_named_ports("reviews", "prod", &[("http", 9090)]);
        // Selector-backed, with pod discovery on and `prod` inside the Pod
        // watch, so the EndpointSlice attribution a cross-namespace
        // destination needs (issue #7499) admits it.
        svc_prod.spec["selector"] = serde_json::json!({"app": "reviews"});
        let mut vs_default = virtual_service_with_destination(
            "reviews-default",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );
        vs_default.spec["hosts"] = serde_json::json!(["reviews-default.example.com"]);
        let mut vs_prod = virtual_service_with_destination(
            "reviews-prod",
            serde_json::json!({
                "host": "reviews.prod.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );
        vs_prod.spec["hosts"] = serde_json::json!(["reviews-prod.example.com"]);
        // Cross-namespace destination admitted by a ReferenceGrant in `prod`
        // (issue #7499): VS in `default` pointing at a Service in `prod` —
        // must resolve to the prod port number.
        vs_prod.metadata.namespace = "default".to_string();
        let grant = object_with_metadata(
            "ReferenceGrant",
            "gateway.networking.k8s.io/v1beta1",
            "allow-default-virtual-services",
            "prod",
            serde_json::json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "VirtualService",
                    "namespace": "default"
                }],
                "to": [{"group": "", "kind": "Service", "name": "reviews"}]
            }),
        );
        let result = translate_k8s_objects(
            &[svc_default, svc_prod, grant, vs_default, vs_prod],
            options()
                .with_source_namespaces(vec!["default".to_string(), "prod".to_string()])
                .with_pod_discovery_enabled(true),
        )
        .expect("translation succeeds");
        let default_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.id.contains("reviews-default"))
            .expect("default-namespace proxy materialized");
        let prod_proxy = result
            .config
            .proxies
            .iter()
            .find(|p| p.id.contains("reviews-prod"))
            .expect("prod-namespace proxy materialized");
        assert_eq!(default_proxy.backend_port, 8080);
        assert_eq!(prod_proxy.backend_port, 9090);
    }

    #[test]
    fn vs_destination_short_host_isolates_services_by_vs_namespace() {
        // Short host (`reviews`) must inherit the VS's own namespace, NOT the
        // first matching service in any namespace. Two services with the same
        // name in different namespaces; the short-host VS in `prod` must pick
        // the `prod` service.
        let svc_default = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let svc_prod = service_with_named_ports("reviews", "prod", &[("http", 9090)]);
        let mut vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews",
                "port": {"name": "http"}
            }),
        );
        vs.metadata.namespace = "prod".to_string();
        let result = translate_k8s_objects(
            &[svc_default, svc_prod, vs],
            options().with_source_namespaces(vec!["default".to_string(), "prod".to_string()]),
        )
        .expect("translation succeeds");
        assert_eq!(result.config.proxies.len(), 1);
        assert_eq!(result.config.proxies[0].backend_port, 9090);
    }

    #[test]
    fn service_with_unnamed_ports_does_not_panic_and_lookup_misses() {
        // K8s allows Service ports without a `name` field. Those entries are
        // silently skipped by the indexer (no panic, no error). A VS that
        // references such a Service by port name must still fail closed
        // because the name was never indexed.
        let svc = K8sObject {
            api_version: "v1".to_string(),
            kind: "Service".to_string(),
            metadata: K8sMetadata {
                name: "reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: serde_json::json!({
                "ports": [
                    {"port": 8080},                           // no name
                    {"name": "grpc", "port": 9090}            // named entry survives
                ]
            }),
            status: Value::Object(serde_json::Map::new()),
        };
        let vs_missing = virtual_service_with_destination(
            "vs-missing",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );
        let err = translate_k8s_objects(&[svc.clone(), vs_missing], options())
            .expect_err("unnamed Service ports must not satisfy a name lookup");
        assert!(
            err.to_string().contains("http"),
            "error must name the missing port: {err}"
        );

        // The named entry is still indexed and resolvable.
        let vs_grpc = virtual_service_with_destination(
            "vs-grpc",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "grpc"}
            }),
        );
        let result =
            translate_k8s_objects(&[svc, vs_grpc], options()).expect("named entry still resolves");
        assert_eq!(result.config.proxies[0].backend_port, 9090);
    }

    #[test]
    fn service_with_no_ports_field_does_not_panic() {
        // Service objects with no `spec.ports` array at all must not panic
        // the pre-pass — we just index an empty entry.
        let svc = K8sObject {
            api_version: "v1".to_string(),
            kind: "Service".to_string(),
            metadata: K8sMetadata {
                name: "reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: serde_json::json!({}),
            status: Value::Object(serde_json::Map::new()),
        };
        let result =
            translate_k8s_objects(&[svc], options()).expect("Service with no ports must not panic");
        assert!(result.config.proxies.is_empty());
    }

    #[test]
    fn vs_destination_port_name_resolves_with_trailing_dot_fqdn() {
        // Trailing dot is a valid DNS-FQDN form (root anchor); the host parser
        // must treat `reviews.default.svc.cluster.local.` the same as the
        // non-anchored FQDN. Otherwise hand-written Istio configs that copy
        // from `dig` output fail closed for no good reason.
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local.",
                "port": {"name": "http"}
            }),
        );
        let result = translate_k8s_objects(&[svc, vs], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn vs_destination_port_name_resolves_with_svc_only_suffix() {
        // `<svc>.<ns>.svc` (no cluster domain) is another canonical short
        // form Istio docs reference — the parser must take only the first
        // two labels and discard the `.svc` suffix.
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc",
                "port": {"name": "http"}
            }),
        );
        let result = translate_k8s_objects(&[svc, vs], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn service_objects_are_processed_regardless_of_input_order() {
        // The pre-pass design must tolerate arbitrary input order — a
        // VirtualService that appears BEFORE its Service in the input slice
        // must still resolve the port name. Two-pass translation guarantees
        // this, but a regression to single-pass would silently fail closed.
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let result = translate_k8s_objects(&[vs, svc], options()).expect("translation succeeds");
        assert_eq!(result.config.proxies[0].backend_port, 8080);
    }

    #[test]
    fn vs_destination_port_name_rejects_external_host() {
        // External hosts that happen to share a first/second label with a
        // real in-cluster Service must NOT trigger a service lookup. Before
        // this guard, `api.example.com` would silently parse as service=api,
        // namespace=example and either resolve against an unrelated Service
        // or emit a misleading "Service example/api not found" error.
        let svc = service_with_named_ports("api", "example", &[("http", 8080)]);
        let vs = virtual_service_with_destination(
            "external-vs",
            serde_json::json!({
                "host": "api.example.com",
                "port": {"name": "http"}
            }),
        );
        let err = translate_k8s_objects(&[svc, vs], options())
            .expect_err("external host must not be resolved against a Service");
        let msg = err.to_string();
        assert!(
            msg.contains("not a recognized in-cluster service form"),
            "error must explain the host shape rejection: {msg}"
        );
        assert!(
            msg.contains("api.example.com"),
            "error must echo the offending host: {msg}"
        );
    }

    #[test]
    fn vs_destination_port_name_rejects_partial_cluster_suffix() {
        // `<svc>.<ns>.cluster.local` (missing the `.svc.` infix) and
        // `<svc>.<ns>.svc.cluster` (missing the `.local` tail) are NOT valid
        // Kubernetes service DNS forms — accepting them silently encourages
        // operator typos to resolve against real services.
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        for host in [
            "reviews.default.cluster.local",
            "reviews.default.svc.cluster",
            "reviews.default.svc.cluster.local.extra",
        ] {
            let vs = virtual_service_with_destination(
                "reviews-vs",
                serde_json::json!({
                    "host": host,
                    "port": {"name": "http"}
                }),
            );
            let err = translate_k8s_objects(&[svc.clone(), vs], options())
                .err()
                .unwrap_or_else(|| panic!("host {host:?} must be rejected"));
            assert!(
                err.to_string()
                    .contains("not a recognized in-cluster service form"),
                "host {host:?} must hit shape rejection: {err}"
            );
        }
    }

    #[test]
    fn vs_destination_port_name_rejects_empty_labels() {
        // Leading dots, consecutive dots, and lone-dot hosts produce empty
        // labels — the parser must reject these rather than picking the empty
        // string up as a service name.
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        for host in [".reviews", "reviews..default", "."] {
            let vs = virtual_service_with_destination(
                "reviews-vs",
                serde_json::json!({
                    "host": host,
                    "port": {"name": "http"}
                }),
            );
            let err = translate_k8s_objects(&[svc.clone(), vs], options())
                .expect_err("empty-label host must be rejected");
            assert!(
                err.to_string()
                    .contains("not a recognized in-cluster service form"),
                "host {host:?} must hit shape rejection: {err}"
            );
        }
    }

    #[test]
    fn vs_destination_port_name_accepts_trailing_dot_on_short_forms() {
        // Trailing dot applies to single-label and `.svc` Service forms; a
        // rooted two-label host (`reviews.default.`) is an absolute external
        // FQDN (matching cross-namespace admission and the mesh host
        // classifier) and must be refused for Kubernetes named-port lookup
        // even when a matching Service exists.
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        for host in [
            "reviews.",
            "reviews.default",
            "reviews.default.svc.",
            "reviews.default.svc.cluster.local.",
        ] {
            let vs = virtual_service_with_destination(
                "reviews-vs",
                serde_json::json!({
                    "host": host,
                    "port": {"name": "http"}
                }),
            );
            let result = translate_k8s_objects(&[svc.clone(), vs], options())
                .unwrap_or_else(|e| panic!("supported host {host:?} must resolve: {e}"));
            assert_eq!(result.config.proxies[0].backend_port, 8080);
        }

        let external_two_label = virtual_service_with_destination(
            "reviews-external-vs",
            serde_json::json!({
                "host": "reviews.default.",
                "port": {"name": "http"}
            }),
        );
        let err = translate_k8s_objects(&[svc, external_two_label], options())
            .expect_err("absolute two-label host must not resolve a Kubernetes Service port.name");
        assert!(
            err.to_string()
                .contains("not a recognized in-cluster service form"),
            "unexpected error for absolute two-label host: {err}"
        );
    }

    #[test]
    fn vs_destination_port_name_resolves_custom_cluster_domain() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let opts = options().with_cluster_domain("corp.example".to_string());
        for host in [
            "reviews.default.svc.corp.example",
            "reviews.default.svc.corp.example.",
        ] {
            let vs = virtual_service_with_destination(
                "reviews-vs",
                serde_json::json!({
                    "host": host,
                    "port": {"name": "http"}
                }),
            );
            let result = translate_k8s_objects(&[svc.clone(), vs], opts.clone())
                .unwrap_or_else(|e| panic!("custom domain host {host:?} must resolve: {e}"));
            assert_eq!(result.config.proxies[0].backend_port, 8080);
        }
    }

    #[test]
    fn vs_destination_port_name_rejects_wrong_cluster_domain() {
        let svc = service_with_named_ports("reviews", "default", &[("http", 8080)]);
        let opts = options().with_cluster_domain("corp.example".to_string());
        let vs = virtual_service_with_destination(
            "reviews-vs",
            serde_json::json!({
                "host": "reviews.default.svc.cluster.local",
                "port": {"name": "http"}
            }),
        );
        let err = translate_k8s_objects(&[svc, vs], opts)
            .expect_err("cluster.local must be rejected when domain is corp.example");
        let msg = err.to_string();
        assert!(
            msg.contains("not a recognized in-cluster service form"),
            "error must explain shape rejection: {msg}"
        );
        assert!(
            msg.contains("corp.example"),
            "error must show the configured cluster domain: {msg}"
        );
    }

    // ── DestinationRule connectionPool TCP (maxConnections, tcpKeepalive) ─

    #[test]
    fn destination_rule_translates_top_level_tcp_max_connections() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "connectTimeout": "1s",
                                "maxConnections": 50
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        assert_eq!(tp.connect_timeout_ms, Some(1000));
        assert_eq!(tp.max_connections, Some(50));
        assert!(tp.tcp_keepalive.is_none());
    }

    #[test]
    fn destination_rule_translates_top_level_tcp_keepalive_full() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "tcpKeepalive": {
                                    "time": "300s",
                                    "interval": "30s",
                                    "probes": 3
                                }
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        let keepalive = tp.tcp_keepalive.as_ref().expect("tcp_keepalive");
        assert_eq!(keepalive.time_seconds, Some(300));
        assert_eq!(keepalive.interval_seconds, Some(30));
        assert_eq!(keepalive.probes, Some(3));
    }

    #[test]
    fn destination_rule_translates_top_level_tcp_idle_timeout() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "idleTimeout": "1h"
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        assert_eq!(tp.tcp_idle_timeout_seconds, Some(3600));
    }

    #[test]
    fn destination_rule_translates_tcp_idle_timeout_zero_as_disabled() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "idleTimeout": "0s"
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        assert_eq!(tp.tcp_idle_timeout_seconds, Some(0));
    }

    #[test]
    fn destination_rule_rejects_sub_second_tcp_idle_timeout() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"idleTimeout": "500ms"}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("sub-second TCP idleTimeout must fail");
        assert!(
            err.to_string().contains("whole number of seconds"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_tcp_idle_timeout_above_cap() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"idleTimeout": "25h"}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("over-cap TCP idleTimeout must fail");
        assert!(
            err.to_string()
                .contains("exceeds the proxy idle-timeout cap"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_translates_partial_tcp_keepalive() {
        // Operators commonly tune only `time` (idle delay) and rely on
        // sysctl defaults for the rest. Each subfield independently optional.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {
                                "tcpKeepalive": {"time": "600s"}
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let keepalive = dr
            .traffic_policy
            .as_ref()
            .unwrap()
            .tcp_keepalive
            .as_ref()
            .unwrap();
        assert_eq!(keepalive.time_seconds, Some(600));
        assert!(keepalive.interval_seconds.is_none());
        assert!(keepalive.probes.is_none());
    }

    #[test]
    fn destination_rule_translates_port_level_tcp_max_connections() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {
                                    "tcp": {
                                        "maxConnections": 25,
                                        "tcpKeepalive": {
                                            "time": "120s",
                                            "interval": "10s",
                                            "probes": 5
                                        }
                                    }
                                }
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let port_policy = dr.port_level_settings.get(&8080).expect("port 8080 entry");
        assert_eq!(port_policy.max_connections, Some(25));
        let keepalive = port_policy.tcp_keepalive.as_ref().expect("keepalive");
        assert_eq!(keepalive.time_seconds, Some(120));
        assert_eq!(keepalive.interval_seconds, Some(10));
        assert_eq!(keepalive.probes, Some(5));
    }

    #[test]
    fn destination_rule_rejects_negative_max_connections() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"tcp": {"maxConnections": -1}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("negative cap must fail");
        assert!(
            err.to_string().contains("maxConnections must be positive"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_zero_max_connections() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"tcp": {"maxConnections": 0}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero cap must fail");
        assert!(
            err.to_string().contains("maxConnections must be positive"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_sub_second_tcp_keepalive_time() {
        // TCP_KEEPIDLE / TCP_KEEPALIVE are second-granular on every supported
        // OS. Silently rounding `500ms` to `1s` would change the operator's
        // configured idle delay; rejecting at translate time surfaces the
        // misconfiguration immediately.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"tcpKeepalive": {"time": "500ms"}}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("sub-second keepalive time must fail");
        assert!(
            err.to_string().contains("whole number of seconds"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_zero_tcp_keepalive_interval() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"tcpKeepalive": {"interval": "0s"}}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero keepalive interval must fail");
        assert!(
            err.to_string().contains("must be at least 1s"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_zero_tcp_keepalive_probes() {
        // `TCP_KEEPCNT` requires at least one probe — zero would yield no
        // detection at all (the socket would never declare the peer dead).
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"tcpKeepalive": {"probes": 0}}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero probes must fail");
        assert!(
            err.to_string().contains("probes must be positive"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_translates_negative_keepalive_duration_rejected() {
        // Negative durations fall out of `parse_istio_duration_ms` as `None`,
        // which the translator surfaces as a "not a valid Istio duration"
        // error rather than silently dropping the field.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "tcp": {"tcpKeepalive": {"time": "-1s"}}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("negative duration must fail");
        assert!(
            err.to_string().contains("not a valid Istio duration"),
            "unexpected: {err}"
        );
    }

    // ── DestinationRule portLevelSettings ────────────────────────────────

    #[test]
    fn destination_rule_translates_single_port_level_setting() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {"tcp": {"connectTimeout": "750ms"}},
                                "loadBalancer": {"simple": "LEAST_REQUEST"},
                                "tls": {"mode": "ISTIO_MUTUAL"}
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        assert_eq!(dr.port_level_settings.len(), 1);
        let policy = dr.port_level_settings.get(&8080).expect("port 8080 entry");
        assert_eq!(policy.connect_timeout_ms, Some(750));
        assert!(matches!(
            policy.load_balancer,
            Some(MeshLoadBalancer::Simple(MeshSimpleLb::LeastRequest))
        ));
        // portLevelSettings[].tls is now resolved onto the per-port override and
        // applied per-port (see src/modes/mesh/mod.rs), so it parses into the
        // port policy and must NOT emit the old "not enforced per-port" warning.
        assert!(
            policy.tls.is_some(),
            "port-level tls must parse into the port policy, got {policy:?}"
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("not enforced per-port")),
            "stale per-port tls warning must be gone, got {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_translates_two_distinct_port_level_settings() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {"tcp": {"connectTimeout": "750ms"}},
                                "loadBalancer": {"simple": "LEAST_REQUEST"}
                            },
                            {
                                "port": {"number": 9090},
                                "connectionPool": {"tcp": {"connectTimeout": "2s"}},
                                "loadBalancer": {"simple": "RANDOM"}
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        assert_eq!(dr.port_level_settings.len(), 2);

        let p8080 = dr.port_level_settings.get(&8080).expect("port 8080 entry");
        assert_eq!(p8080.connect_timeout_ms, Some(750));
        assert!(matches!(
            p8080.load_balancer,
            Some(MeshLoadBalancer::Simple(MeshSimpleLb::LeastRequest))
        ));

        let p9090 = dr.port_level_settings.get(&9090).expect("port 9090 entry");
        assert_eq!(p9090.connect_timeout_ms, Some(2000));
        assert!(matches!(
            p9090.load_balancer,
            Some(MeshLoadBalancer::Simple(MeshSimpleLb::Random))
        ));
    }

    #[test]
    fn destination_rule_rejects_port_level_settings_port_out_of_range() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 70000},
                                "connectionPool": {"tcp": {"connectTimeout": "1s"}}
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect_err("port out of range must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("portLevelSettings") && msg.contains("between 1 and 65535"),
            "expected port out-of-range error, got {msg}"
        );

        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 0},
                                "connectionPool": {"tcp": {"connectTimeout": "1s"}}
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect_err("port zero must fail");
        assert!(
            err.to_string().contains("between 1 and 65535"),
            "expected port zero error, got {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_port_level_settings_without_port_number() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "connectionPool": {"tcp": {"connectTimeout": "1s"}}
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect_err("port.number missing must fail");
        assert!(
            err.to_string().contains("port.number is required"),
            "expected port.number required error, got {err}"
        );
    }

    // ── DestinationRule connectionPool HTTP (T1-C) ───────────────────────

    #[test]
    fn destination_rule_translates_top_level_connection_pool_http_supported_fields() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": {
                                "maxRequestsPerConnection": 100,
                                "idleTimeout": "300s",
                                "http2MaxRequests": 1000
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        let tp = dr.traffic_policy.as_ref().expect("traffic policy");
        let http = tp.connection_pool_http.as_ref().expect("http overlay");
        assert_eq!(http.idle_timeout_ms, Some(300_000));
        assert_eq!(http.http2_max_requests, Some(1000));
        assert!(
            result
                .warnings
                .iter()
                .any(|w| { w.contains("maxRequestsPerConnection") && w.contains("not applied") }),
            "unsupported maxRequestsPerConnection must warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_translates_partial_connection_pool_http() {
        // Operators commonly set only one knob — verify that partial overlays
        // round-trip without auto-filling other fields.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": {"http2MaxRequests": 500}
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let http = dr
            .traffic_policy
            .as_ref()
            .unwrap()
            .connection_pool_http
            .as_ref()
            .unwrap();
        assert_eq!(http.http2_max_requests, Some(500));
        assert!(http.idle_timeout_ms.is_none());
    }

    #[test]
    fn destination_rule_translates_port_level_connection_pool_http() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {
                                    "http": {
                                        "maxRequestsPerConnection": 50,
                                        "idleTimeout": "60s",
                                        "http2MaxRequests": 200
                                    }
                                }
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let port_policy = dr.port_level_settings.get(&8080).expect("port 8080 entry");
        let http = port_policy
            .connection_pool_http
            .as_ref()
            .expect("port http overlay");
        assert_eq!(http.idle_timeout_ms, Some(60_000));
        assert_eq!(http.http2_max_requests, Some(200));
        assert!(
            result
                .warnings
                .iter()
                .any(|w| { w.contains("maxRequestsPerConnection") && w.contains("not applied") }),
            "port-level unsupported maxRequestsPerConnection must warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_skips_empty_connection_pool_http_block() {
        // An operator who writes `connectionPool: { http: {} }` should not
        // wind up with an `Some(overlay)` that gets materialised onto every
        // port — empty overlays must collapse to `None` so the apply pass
        // sees "no HTTP overlay configured".
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {}}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let dr = &result.config.mesh.unwrap().destination_rules[0];
        assert!(
            dr.traffic_policy
                .as_ref()
                .and_then(|tp| tp.connection_pool_http.as_ref())
                .is_none(),
            "empty connectionPool.http must collapse to None"
        );
    }

    #[test]
    fn destination_rule_rejects_negative_max_requests_per_connection() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"maxRequestsPerConnection": -5}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("negative maxRequestsPerConnection must fail");
        assert!(
            err.to_string()
                .contains("maxRequestsPerConnection must be non-negative"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_accepts_zero_max_requests_per_connection_but_defers_it() {
        // Istio's documented "unlimited" sentinel for maxRequestsPerConnection
        // is `0`; keep accepting it for validation compatibility, but do not
        // carry the unsupported field into the mesh overlay.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"maxRequestsPerConnection": 0}}
                    }
                }),
            )],
            options(),
        )
        .expect("zero maxRequestsPerConnection (Istio unlimited) must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        assert!(
            dr.traffic_policy.is_none(),
            "maxRequestsPerConnection-only trafficPolicy must not synthesize an effective policy"
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|w| { w.contains("maxRequestsPerConnection") && w.contains("not applied") }),
            "unsupported maxRequestsPerConnection must warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_drops_port_level_max_requests_only_policy() {
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {
                                    "http": {"maxRequestsPerConnection": 2}
                                }
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect("maxRequestsPerConnection-only port policy must translate");

        let mesh = result.config.mesh.expect("mesh config");
        let dr = &mesh.destination_rules[0];
        assert!(
            dr.traffic_policy.is_none(),
            "top-level trafficPolicy containing only portLevelSettings must not become a default policy"
        );
        assert!(
            dr.port_level_settings.is_empty(),
            "maxRequestsPerConnection-only portLevelSettings entry must not synthesize an effective port policy"
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|w| { w.contains("maxRequestsPerConnection") && w.contains("not applied") }),
            "unsupported maxRequestsPerConnection must warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_rejects_duplicate_port_level_settings_even_when_first_is_deferred_only() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "portLevelSettings": [
                            {
                                "port": {"number": 8080},
                                "connectionPool": {
                                    "http": {"maxRequestsPerConnection": 2}
                                }
                            },
                            {
                                "port": {"number": 8080},
                                "connectionPool": {
                                    "http": {"idleTimeout": "30s"}
                                }
                            }
                        ]
                    }
                }),
            )],
            options(),
        )
        .expect_err("duplicate port must still fail");

        assert!(
            err.to_string().contains("duplicate port \"8080\""),
            "unexpected duplicate-port error: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_zero_http2_max_requests() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"http2MaxRequests": 0}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero http2MaxRequests must fail");
        assert!(
            err.to_string()
                .contains("http2MaxRequests must be positive"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_sub_second_idle_timeout() {
        // `Proxy.pool_idle_timeout_seconds` is whole-second granular —
        // silently rounding `500ms` to `1s` would not match the operator's
        // configured idle window, so reject at translate time.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"idleTimeout": "500ms"}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("sub-second idleTimeout must fail");
        assert!(
            err.to_string().contains("whole number of seconds"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_zero_idle_timeout() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"idleTimeout": "0s"}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero idleTimeout must fail");
        assert!(
            err.to_string().contains("idleTimeout must be at least 1s"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_unparseable_idle_timeout() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"idleTimeout": "not-a-duration"}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("unparseable idleTimeout must fail");
        assert!(
            err.to_string().contains("not a valid Istio duration"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_idle_timeout_above_proxy_cap() {
        // The proxy-level `pool_idle_timeout_seconds` validator caps the
        // field at `MAX_POOL_IDLE_TIMEOUT` (1 h). The per-target Cow-clone
        // in `resolve_effective_proxy_for_target` writes the resolved seconds
        // value directly onto a `Proxy` clone without re-running
        // `validate_fields()`, so an `idleTimeout` above that cap would
        // bypass the validator silently. Reject in the translator so the K8s
        // surface stays consistent with admin-API admission.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"idleTimeout": "7200s"}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("idleTimeout above proxy cap must fail");
        assert!(
            err.to_string()
                .contains("exceeds the proxy idle-timeout cap"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_projects_top_level_http_connection_pool_knobs_without_warning() {
        // After F5.1's final knob, ALL of `maxRetries`, `h2UpgradePolicy`, and
        // `http1MaxPendingRequests` are projected at top-level/portLevelSettings
        // and must NOT warn. Only `maxRequestsPerConnection` and
        // `useClientProtocol` are deferred connectionPool.http knobs. Every
        // supported field lands on the overlay.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": {
                                "http1MaxPendingRequests": 1024,
                                "maxRetries": 5,
                                "h2UpgradePolicy": "UPGRADE",
                                "http2MaxRequests": 250
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        // None of the top-level connectionPool.http knobs warn anymore.
        for field in ["http1MaxPendingRequests", "maxRetries", "h2UpgradePolicy"] {
            assert!(
                !result.warnings.iter().any(|w| w.contains(field)),
                "{field} is projected now and must not warn; warnings = {:?}",
                result.warnings
            );
        }
        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let http = dr
            .traffic_policy
            .as_ref()
            .unwrap()
            .connection_pool_http
            .as_ref()
            .unwrap();
        // Every supported field landed on the overlay, including the new one.
        assert_eq!(http.http2_max_requests, Some(250));
        assert_eq!(http.max_retries, Some(5));
        assert_eq!(
            http.h2_upgrade_policy,
            Some(crate::config::types::H2UpgradePolicy::Upgrade)
        );
        assert_eq!(http.http1_max_pending_requests, Some(1024));
        // Unset fields stay None.
        assert!(http.idle_timeout_ms.is_none());
    }

    #[test]
    fn destination_rule_rejects_zero_http1_max_pending_requests() {
        // A `0` pending cap would shed every H1 request; reject at translate
        // time like the other uint32 knobs rather than silently disabling.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": { "http1MaxPendingRequests": 0 }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect_err("zero http1MaxPendingRequests must fail closed");
        assert!(
            err.to_string().contains("http1MaxPendingRequests"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn destination_rule_translates_h2_upgrade_policy_and_max_retries() {
        use crate::config::types::H2UpgradePolicy;
        // DO_NOT_UPGRADE + maxRetries on the top-level connectionPool.http.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {
                            "http": {
                                "h2UpgradePolicy": "DO_NOT_UPGRADE",
                                "maxRetries": 2
                            }
                        }
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let http = dr
            .traffic_policy
            .as_ref()
            .unwrap()
            .connection_pool_http
            .as_ref()
            .unwrap();
        assert_eq!(http.h2_upgrade_policy, Some(H2UpgradePolicy::DoNotUpgrade));
        assert_eq!(http.max_retries, Some(2));
        // No warning for the now-projected fields.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("h2UpgradePolicy") || w.contains("maxRetries")),
            "projected fields must not warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_h2_upgrade_policy_default_is_carried_explicitly() {
        use crate::config::types::H2UpgradePolicy;
        // Istio's `DEFAULT` means "probe-driven" at the dispatch fork, but it is
        // carried as the explicit `H2UpgradePolicy::Default` variant (NOT
        // collapsed to `None`) so an EXPLICIT port-level `DEFAULT` can later
        // clear an inherited top-level `UPGRADE`/`DO_NOT_UPGRADE` for that port.
        // (codex round-1 Finding 3.)
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"h2UpgradePolicy": "DEFAULT"}}
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let http = dr
            .traffic_policy
            .as_ref()
            .and_then(|p| p.connection_pool_http.as_ref())
            .expect("explicit DEFAULT synthesizes an overlay carrying Default");
        assert_eq!(http.h2_upgrade_policy, Some(H2UpgradePolicy::Default));
        // No warning: DEFAULT is a recognized value, not deferred.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("h2UpgradePolicy")),
            "DEFAULT must not warn; warnings = {:?}",
            result.warnings
        );
    }

    #[test]
    fn destination_rule_port_level_default_clears_inherited_top_level_policy() {
        use crate::config::types::H2UpgradePolicy;
        // codex round-1 Finding 3: a top-level `UPGRADE` plus a port-level
        // EXPLICIT `DEFAULT` must resolve that port to probe-driven (Default),
        // NOT inherit the top-level UPGRADE. We assert the TRANSLATION carries
        // the distinction (top-level Upgrade, port-level explicit Default); the
        // mesh-apply layering (`apply_connection_pool_http_to_port_override`)
        // then overwrites the inherited slot — covered by the mesh port-policy
        // integration test.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"h2UpgradePolicy": "UPGRADE"}},
                        "portLevelSettings": [{
                            "port": {"number": 8080},
                            "connectionPool": {"http": {"h2UpgradePolicy": "DEFAULT"}}
                        }]
                    }
                }),
            )],
            options(),
        )
        .expect("translation succeeds");
        let dr = &result.config.mesh.unwrap().destination_rules[0];
        // Top-level carries Upgrade.
        assert_eq!(
            dr.traffic_policy
                .as_ref()
                .unwrap()
                .connection_pool_http
                .as_ref()
                .unwrap()
                .h2_upgrade_policy,
            Some(H2UpgradePolicy::Upgrade)
        );
        // Port 8080 carries explicit Default (distinguishable from absent) so
        // the apply layer can clear the inherited Upgrade for that port.
        assert_eq!(
            dr.port_level_settings
                .get(&8080)
                .unwrap()
                .connection_pool_http
                .as_ref()
                .unwrap()
                .h2_upgrade_policy,
            Some(H2UpgradePolicy::Default)
        );
    }

    #[test]
    fn destination_rule_subset_http_connection_pool_knobs_are_preserved() {
        use crate::config::types::H2UpgradePolicy;
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    // Top-level: applied, must NOT warn.
                    "trafficPolicy": {
                        "connectionPool": {"http": {"h2UpgradePolicy": "UPGRADE", "maxRetries": 4, "http1MaxPendingRequests": 32}}
                    },
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        // Subset: preserved for cold-path precedence resolution.
                        "trafficPolicy": {
                            "connectionPool": {"http": {
                                "h2UpgradePolicy": "DO_NOT_UPGRADE",
                                "maxRetries": 9,
                                "http1MaxPendingRequests": 16
                            }}
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        for field in ["h2UpgradePolicy", "maxRetries", "http1MaxPendingRequests"] {
            assert!(
                !result
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(field)),
                "applied subset field {field} must not emit a deferral warning: {:?}",
                result.warnings
            );
        }

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        // Top-level fields ARE applied (carried on the overlay).
        let top = dr
            .traffic_policy
            .as_ref()
            .unwrap()
            .connection_pool_http
            .as_ref()
            .unwrap();
        assert_eq!(top.h2_upgrade_policy, Some(H2UpgradePolicy::Upgrade));
        assert_eq!(top.max_retries, Some(4));
        assert_eq!(top.http1_max_pending_requests, Some(32));

        let subset = dr.subsets[0]
            .traffic_policy
            .as_ref()
            .and_then(|tp| tp.connection_pool_http.as_ref())
            .expect("subset HTTP overlay preserved");
        assert_eq!(
            subset.h2_upgrade_policy,
            Some(H2UpgradePolicy::DoNotUpgrade)
        );
        assert_eq!(subset.max_retries, Some(9));
        assert_eq!(subset.http1_max_pending_requests, Some(16));
    }

    #[test]
    fn destination_rule_subset_port_level_settings_warn_and_are_dropped() {
        // Subset-scoped portLevelSettings are unsupported. Translation must
        // succeed (other subset fields still apply), emit a value-redacted
        // warning, and never project the nested policy.
        let result = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "connectionPool": {"http": {"maxRetries": 2}},
                            "portLevelSettings": [{
                                "port": {"number": 8080},
                                "connectionPool": {"http": {"h2UpgradePolicy": "UPGRADE"}}
                            }]
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect("subset portLevelSettings must not reject translation");

        assert!(
            result.warnings.iter().any(|w| {
                w.contains("subsets[].trafficPolicy.portLevelSettings") && w.contains("not applied")
            }),
            "subset portLevelSettings must warn; warnings = {:?}",
            result.warnings
        );
        // Hostile/operator values must not be echoed in the diagnostic.
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("8080") || w.contains("UPGRADE")),
            "subset portLevelSettings warning must not echo operator values; warnings = {:?}",
            result.warnings
        );

        let dr = &result.config.mesh.unwrap().destination_rules[0];
        let subset_tp = dr.subsets[0]
            .traffic_policy
            .as_ref()
            .expect("subset connectionPool still translates");
        assert_eq!(
            subset_tp
                .connection_pool_http
                .as_ref()
                .and_then(|http| http.max_retries),
            Some(2),
            "supported subset connectionPool fields must still project"
        );
        // Top-level port map is empty — subset portLevelSettings never land there.
        assert!(
            dr.port_level_settings.is_empty(),
            "subset portLevelSettings must not populate top-level port_level_settings"
        );
    }

    #[test]
    fn destination_rule_subset_invalid_h2_upgrade_policy_still_fails_closed() {
        // A malformed subset value fails closed at translate time.
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "trafficPolicy": {
                            "connectionPool": {"http": {"h2UpgradePolicy": "NOPE"}}
                        }
                    }]
                }),
            )],
            options(),
        )
        .expect_err("invalid subset h2UpgradePolicy must fail closed");
        assert!(
            err.to_string().contains("h2UpgradePolicy")
                && err.to_string().contains("not a valid value")
                && !err.to_string().contains("NOPE"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_rejects_invalid_h2_upgrade_policy() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"h2UpgradePolicy": "MAYBE"}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("unknown h2UpgradePolicy must fail closed");
        assert!(
            err.to_string().contains("h2UpgradePolicy")
                && err.to_string().contains("not a valid value")
                && !err.to_string().contains("MAYBE"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn destination_rule_accepts_zero_max_retries_as_disabling_cap() {
        let translation = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"maxRetries": 0}}
                    }
                }),
            )],
            options(),
        )
        .expect("zero maxRetries is an explicit disabling cap");
        let mesh = translation.config.mesh.expect("mesh config");
        let http = mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|policy| policy.connection_pool_http.as_ref())
            .expect("HTTP connection-pool policy translated");
        assert_eq!(http.max_retries, Some(0));
    }

    #[test]
    fn destination_rule_rejects_negative_max_retries() {
        let err = translate_k8s_objects(
            &[object(
                "DestinationRule",
                serde_json::json!({
                    "host": "reviews.default.svc.cluster.local",
                    "trafficPolicy": {
                        "connectionPool": {"http": {"maxRetries": -1}}
                    }
                }),
            )],
            options(),
        )
        .expect_err("negative maxRetries must fail");
        assert!(
            err.to_string().contains("maxRetries must be non-negative")
                && !err.to_string().contains("-1"),
            "unexpected: {err}"
        );
    }

    // ── Sidecar translator ──────────────────────────────────────────────

    #[test]
    fn sidecar_with_workload_selector_and_egress_translates_correctly() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "workloadSelector": {
                        "labels": {"app": "frontend"}
                    },
                    "egress": [
                        {
                            "hosts": [
                                "./reviews.default.svc.cluster.local",
                                "*/external.example.com"
                            ],
                            "port": {"number": 8080}
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        // Sidecar must NOT produce the old Phase-D warning. Port scoping is
        // parsed into the mesh model and enforced later when the Sidecar
        // enforcement gate is enabled.
        assert!(
            !result.warnings.iter().any(|w| w.contains("Phase D")),
            "Sidecar translation must not emit the deferred warning; warnings = {:?}",
            result.warnings
        );
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("egress port scoping")),
            "Sidecar egress port should not emit a stale unsupported warning; warnings = {:?}",
            result.warnings
        );

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.sidecars.len(), 1);
        let sc = &mesh.sidecars[0];
        assert_eq!(sc.name, "sample");
        assert_eq!(sc.namespace, "default");
        let selector = sc
            .workload_selector
            .as_ref()
            .expect("workload selector parsed");
        assert_eq!(
            selector.labels.get("app").map(String::as_str),
            Some("frontend")
        );
        assert_eq!(selector.namespace.as_deref(), Some("default"));
        assert!(!sc.egress_inherits_defaults);
        assert_eq!(sc.egress.len(), 1);
        assert_eq!(
            sc.egress[0].hosts,
            vec![
                "./reviews.default.svc.cluster.local".to_string(),
                "*/external.example.com".to_string(),
            ]
        );
        assert_eq!(sc.egress[0].port, Some(8080));
    }

    #[test]
    fn sidecar_without_workload_selector_is_namespace_default() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"hosts": ["./reviews.default.svc.cluster.local"]}
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.sidecars.len(), 1);
        assert!(mesh.sidecars[0].workload_selector.is_none());
        assert!(!mesh.sidecars[0].egress_inherits_defaults);
        assert_eq!(mesh.sidecars[0].egress[0].port, None);
    }

    #[test]
    fn sidecar_with_omitted_egress_inherits_outbound_defaults() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "workloadSelector": {"labels": {"app": "frontend"}},
                    "ingress": [
                        {"port": {"number": 8080, "protocol": "HTTP", "name": "http"}}
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.sidecars.len(), 1);
        assert!(mesh.sidecars[0].egress_inherits_defaults);
        assert!(mesh.sidecars[0].egress.is_empty());
    }

    #[test]
    fn sidecar_translator_emits_no_warning_for_valid_resource() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"hosts": ["*/*"]}
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        assert!(
            result.warnings.is_empty(),
            "valid Sidecar must produce no warnings; got {:?}",
            result.warnings
        );
    }

    #[test]
    fn sidecar_in_root_namespace_translates_without_scope_warning() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"hosts": ["*/*"]}
                    ]
                }),
            )],
            options().with_istio_root_namespace("default".to_string()),
        )
        .expect("translation succeeds");

        assert!(
            result.warnings.is_empty(),
            "root namespace Sidecar is now a supported cluster-wide default; warnings = {:?}",
            result.warnings
        );
        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.istio_root_namespace, "default");
        assert_eq!(mesh.sidecars.len(), 1);
        assert_eq!(mesh.sidecars[0].namespace, "default");
    }

    #[test]
    fn sidecar_root_namespace_workload_selector_is_namespace_scoped() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "workloadSelector": {"labels": {"app": "frontend"}},
                    "egress": [
                        {"hosts": ["*/*"]}
                    ]
                }),
            )],
            options().with_istio_root_namespace("default".to_string()),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let selector = mesh.sidecars[0]
            .workload_selector
            .as_ref()
            .expect("selector should be preserved");
        assert_eq!(selector.namespace.as_deref(), Some("default"));
        assert_eq!(
            selector.labels.get("app").map(String::as_str),
            Some("frontend")
        );
    }

    #[test]
    fn sidecar_with_empty_workload_selector_labels_is_namespace_default() {
        // workloadSelector present but labels empty → treat as no
        // selector. Mirrors Istio: a Sidecar with an empty selector applies
        // to every workload in the namespace (i.e. namespace-default).
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "workloadSelector": {"labels": {}},
                    "egress": [
                        {"hosts": ["*/*"]}
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.sidecars.len(), 1);
        assert!(
            mesh.sidecars[0].workload_selector.is_none(),
            "empty labels should round-trip to no selector"
        );
    }

    #[test]
    fn sidecar_matchlabels_selector_remains_compatibility_fallback() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "workloadSelector": {"matchLabels": {"app": "frontend"}},
                    "egress": [
                        {"hosts": ["*/*"]}
                    ]
                }),
            )],
            options(),
        )
        .expect("translation succeeds");

        let mesh = result.config.mesh.expect("mesh config");
        let selector = mesh.sidecars[0]
            .workload_selector
            .as_ref()
            .expect("fallback matchLabels selector should be preserved");
        assert_eq!(
            selector.labels.get("app").map(String::as_str),
            Some("frontend")
        );
    }

    #[test]
    fn sidecar_with_invalid_port_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {
                            "hosts": ["./svc.default.svc.cluster.local"],
                            "port": {"number": 0}
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect_err("port 0 should be rejected");
        assert!(
            err.to_string().contains("Sidecar egress[].port.number"),
            "error must reference the field; got {err}"
        );
    }

    #[test]
    fn sidecar_egress_missing_hosts_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"port": {"number": 8080}}
                    ]
                }),
            )],
            options(),
        )
        .expect_err("missing hosts should be rejected");
        assert!(
            err.to_string().contains("Sidecar egress[].hosts"),
            "error must reference hosts; got {err}"
        );
    }

    #[test]
    fn sidecar_egress_empty_hosts_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"hosts": []}
                    ]
                }),
            )],
            options(),
        )
        .expect_err("empty hosts should be rejected");
        assert!(
            err.to_string().contains("Sidecar egress[].hosts"),
            "error must reference hosts; got {err}"
        );
    }

    #[test]
    fn sidecar_egress_non_string_hosts_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "egress": [
                        {"hosts": ["./svc.default.svc.cluster.local", 42]}
                    ]
                }),
            )],
            options(),
        )
        .expect_err("non-string hosts should be rejected");
        assert!(
            err.to_string().contains("Sidecar egress[].hosts"),
            "error must reference hosts; got {err}"
        );
    }

    #[test]
    fn sidecar_ingress_translates_listener_fields() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [
                        {
                            "port": {"number": 8443, "protocol": "HTTP", "name": "https"},
                            "bind": "127.0.0.1",
                            "defaultEndpoint": "127.0.0.1:8080"
                        },
                        {
                            "port": {"number": 9000, "protocol": "GRPC"},
                            "defaultEndpoint": "unix:///var/run/grpc.sock"
                        }
                    ]
                }),
            )],
            options(),
        )
        .expect("ingress translation succeeds");
        let mesh = result.config.mesh.expect("mesh config");
        let sc = &mesh.sidecars[0];
        assert_eq!(sc.ingress.len(), 2);
        assert_eq!(sc.ingress[0].port, 8443);
        assert_eq!(sc.ingress[0].protocol, AppProtocol::Http);
        assert_eq!(sc.ingress[0].name.as_deref(), Some("https"));
        assert_eq!(sc.ingress[0].bind.as_deref(), Some("127.0.0.1"));
        assert_eq!(sc.ingress[0].default_endpoint, "127.0.0.1:8080");
        // The unix-socket entry is parsed for later Sidecar resolution; an
        // admissible path is materialized when the data plane enables an
        // allowed containment root, while an inadmissible path is deferred.
        assert_eq!(sc.ingress[1].port, 9000);
        assert_eq!(sc.ingress[1].default_endpoint, "unix:///var/run/grpc.sock");
    }

    #[test]
    fn sidecar_ingress_missing_port_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect_err("ingress without a port must be rejected");
        assert!(
            err.to_string().contains("Sidecar ingress[].port"),
            "error must reference the missing port; got {err}"
        );
    }

    #[test]
    fn sidecar_ingress_zero_port_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 0}, "defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect_err("ingress port 0 must be rejected");
        assert!(
            err.to_string().contains("ingress[].port.number"),
            "error must reference the invalid port; got {err}"
        );
    }

    #[test]
    fn sidecar_ingress_non_array_rejected() {
        let err = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({"ingress": {"port": {"number": 8443}}}),
            )],
            options(),
        )
        .expect_err("non-array ingress must be rejected");
        assert!(
            err.to_string().contains("Sidecar ingress must be an array"),
            "error must reference the array shape; got {err}"
        );
    }

    #[test]
    fn sidecar_ingress_omitted_default_endpoint_accepted() {
        // Istio allows omitting defaultEndpoint; the translator accepts it
        // (the entry is deferred — not modeled — at resolution).
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 8443, "protocol": "HTTP"}}]
                }),
            )],
            options(),
        )
        .expect("omitted defaultEndpoint is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        assert_eq!(mesh.sidecars[0].ingress.len(), 1);
        assert!(mesh.sidecars[0].ingress[0].default_endpoint.is_empty());
    }

    #[test]
    fn sidecar_explicit_empty_ingress_is_declared() {
        // Codex round-2 P1: an explicit `ingress: []` is DISTINCT from an omitted
        // ingress block. Istio treats a declared (even empty) ingress as
        // replacing the default per-service-port inbound listeners, so the
        // translator records the declaration via `ingress_declared` — the slice
        // builder then suppresses the default inbound routes (fail-closed) rather
        // than exposing the service-port defaults.
        let result = translate_k8s_objects(
            &[object("Sidecar", serde_json::json!({ "ingress": [] }))],
            options(),
        )
        .expect("explicit empty ingress is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        let sc = &mesh.sidecars[0];
        assert!(sc.ingress.is_empty(), "no listener entries resolved");
        assert!(
            sc.ingress_declared,
            "explicit `ingress: []` must mark the Sidecar as having DECLARED ingress"
        );
    }

    #[test]
    fn sidecar_omitted_ingress_is_not_declared() {
        // The complement: an OMITTED ingress block keeps the automatic
        // per-service-port inbound defaults, so `ingress_declared` stays false.
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({ "egress": [{"hosts": ["./*"]}] }),
            )],
            options(),
        )
        .expect("sidecar without ingress is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        let sc = &mesh.sidecars[0];
        assert!(sc.ingress.is_empty());
        assert!(
            !sc.ingress_declared,
            "an omitted ingress block must NOT mark ingress as declared"
        );
    }

    #[test]
    fn sidecar_nonempty_ingress_is_declared() {
        // A non-empty ingress always declares (independent of the explicit-empty
        // marker), so the existing non-empty translation path keeps suppressing
        // the defaults.
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 8443, "protocol": "HTTP"}, "defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect("non-empty ingress is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        assert!(mesh.sidecars[0].ingress_declared);
    }

    #[test]
    fn sidecar_ingress_https_protocol_is_http_family() {
        // Codex round-2 P2 (preserve round-1): an HTTPS listener is a recognized
        // HTTP-family protocol and is modeled (mapped to a routable AppProtocol),
        // NOT deferred.
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 8443, "protocol": "HTTPS"}, "defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect("https ingress is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        let entry = &mesh.sidecars[0].ingress[0];
        assert!(
            crate::modes::mesh::config::is_http_family_app_protocol(entry.protocol),
            "an HTTPS ingress listener must be HTTP-family (modeled), got {:?}",
            entry.protocol
        );
        assert!(
            entry.resolve().is_ok(),
            "an HTTPS listener with a loopback defaultEndpoint must resolve to a route"
        );
    }

    #[test]
    fn sidecar_ingress_unrecognized_protocol_is_deferred() {
        // A TYPO like `HTPS` must NOT be routed as HTTP or guessed as TCP. The
        // ingress-specific classifier maps it to `Unknown` so resolution defers
        // it (`UnmodeledProtocol`) instead of exposing a mistyped listener.
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 8443, "protocol": "HTPS"}, "defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect("the resource is still accepted; the entry is deferred");
        let mesh = result.config.mesh.expect("mesh config");
        let entry = &mesh.sidecars[0].ingress[0];
        assert_eq!(
            entry.protocol,
            AppProtocol::Unknown,
            "a mistyped protocol must land on Unknown, got {:?}",
            entry.protocol
        );
        assert!(
            matches!(
                entry.resolve(),
                Err(crate::modes::mesh::config::IngressListenerUnsupported::UnmodeledProtocol)
            ),
            "a mistyped protocol must defer, not route"
        );
    }

    #[test]
    fn sidecar_ingress_missing_protocol_defaults_to_tcp_stream() {
        // A MISSING protocol on a custom inbound listener defaults to TCP
        // (Istio's unset-port default) and is stream-modeled (#3260) rather than
        // guessed as HTTP. Distinct from the service-port default path, where an
        // unknown appProtocol stays HTTP.
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 8443}, "defaultEndpoint": "127.0.0.1:8080"}]
                }),
            )],
            options(),
        )
        .expect("the resource is accepted");
        let mesh = result.config.mesh.expect("mesh config");
        let entry = &mesh.sidecars[0].ingress[0];
        assert_eq!(
            entry.protocol,
            AppProtocol::Tcp,
            "a missing protocol defaults to Tcp, got {:?}",
            entry.protocol
        );
        let resolved = entry
            .resolve()
            .expect("missing protocol + loopback endpoint resolves as stream");
        assert!(resolved.is_stream_family());
        assert!(!resolved.is_http_family());
    }

    #[test]
    fn sidecar_ingress_tcp_protocol_resolves_as_stream() {
        let result = translate_k8s_objects(
            &[object(
                "Sidecar",
                serde_json::json!({
                    "ingress": [{"port": {"number": 6379, "protocol": "TCP"}, "defaultEndpoint": "127.0.0.1:6379"}]
                }),
            )],
            options(),
        )
        .expect("accepted");
        let mesh = result.config.mesh.expect("mesh config");
        let entry = &mesh.sidecars[0].ingress[0];
        assert_eq!(entry.protocol, AppProtocol::Tcp);
        let resolved = entry.resolve().expect("TCP ingress resolves");
        assert_eq!(resolved.port, 6379);
        assert_eq!(resolved.endpoint_port, 6379);
        assert!(resolved.is_stream_family());
    }

    #[test]
    fn sidecar_ingress_protocol_classifier_lockstep() {
        // The status-writer predicates and the translator's carried-protocol
        // mapping must agree on HTTP / stream / modeled for every class.
        for (proto, want_http, want_stream) in [
            (Some("HTTP"), true, false),
            (Some("http2"), true, false),
            (Some("GRPC"), true, false),
            (Some("HTTPS"), true, false),
            (Some("TCP"), false, true),
            (Some("TLS"), false, true),
            (Some("REDIS"), false, true),
            (Some("HTPS"), false, false), // typo
            (Some("nonsense"), false, false),
            (None, false, true), // missing → TCP default → stream-modeled
        ] {
            let status_http = sidecar_ingress_protocol_is_http_family(proto);
            let status_stream = sidecar_ingress_protocol_is_stream_family(proto);
            let status_modeled =
                crate::config_sources::k8s::sidecar_ingress_protocol_is_modeled(proto);
            let carried = sidecar_ingress_app_protocol(proto);
            assert_eq!(
                status_http,
                crate::modes::mesh::config::is_http_family_app_protocol(carried),
                "HTTP lock-step failed for {proto:?}"
            );
            assert_eq!(
                status_stream,
                crate::modes::mesh::config::is_stream_family_app_protocol(carried),
                "stream lock-step failed for {proto:?}"
            );
            assert_eq!(
                status_modeled,
                crate::modes::mesh::config::is_modeled_ingress_app_protocol(carried),
                "modeled lock-step failed for {proto:?}"
            );
            assert_eq!(status_http, want_http, "HTTP mismatch for {proto:?}");
            assert_eq!(status_stream, want_stream, "stream mismatch for {proto:?}");
            assert_eq!(
                status_modeled,
                want_http || want_stream,
                "modeled mismatch for {proto:?}"
            );
        }
    }
}
