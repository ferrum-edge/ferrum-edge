//! Admission of the plugin configs and upstreams one route object generates.
//!
//! A data plane refuses the whole snapshot of a namespace when one plugin
//! config in it cannot be constructed, and so does the controller's publication
//! gate (`k8s_controller::reconciler`), which then has to treat the namespace as
//! a unit. Every route object is therefore held to the same checks on its own,
//! before anything it generates joins the translation: field validation, the
//! FIPS policy, and the plugin-construction gate that publication runs. A route
//! that fails is refused like any other route the translator cannot serve, with
//! its own status, and the other routes of the namespace keep updating.
//!
//! The checks run on what this route generates, not on the plugin config several
//! routes are later merged into. [`refuse_route_proxy_requests`] is the
//! publication gate's answer to a generated config that fails nevertheless.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Mutex, PoisonError};

use serde_json::{Value, json};

use super::gateway_api::gamma::is_gamma_route_proxy_id;
use super::{
    K8sAccumulator, K8sObject, K8sTranslateError, UNSUPPORTED_SHAPE_MARKER,
    attach_route_plugins_to_proxy, invalid_resource, mesh_route_dispatch_plugin_from_rules,
};
use crate::config::types::{GatewayConfig, PluginConfig, Upstream};
use crate::config::validation_pipeline::collect_rejecting_generated_plugin_config_errors;
use crate::fips::approved::Sha256;

/// Most errors a refusal quotes, and most characters of each. A condition
/// message is bounded by the Kubernetes API, and a predicate can be long.
const MAX_QUOTED_ERRORS: usize = 3;
const MAX_QUOTED_ERROR_CHARS: usize = 1024;

/// Digests of the generated plugin configs that passed so far.
///
/// One translation runs a pass per round of refusals and builds every route
/// again in each. A config that passed once is not constructed again: the checks
/// depend on the config and on process settings only.
#[derive(Default)]
pub(super) struct AdmittedPluginConfigs(Mutex<HashSet<[u8; 32]>>);

impl AdmittedPluginConfigs {
    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(digest)
    }

    fn extend(&self, digests: Vec<[u8; 32]>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(digests);
    }
}

/// Every field a check reads. The timestamps are the time of translation.
fn plugin_config_digest(plugin: &PluginConfig) -> Option<[u8; 32]> {
    serde_json::to_vec(&(
        &plugin.id,
        &plugin.plugin_name,
        &plugin.namespace,
        &plugin.config,
        &plugin.scope,
        &plugin.proxy_id,
        plugin.enabled,
        plugin.priority_override,
        &plugin.trigger,
        &plugin.labels,
    ))
    .ok()
    .map(Sha256::digest)
}

/// Remove the ordering metadata dispatch rules carry during translation. The
/// finished translation loses it in `K8sAccumulator::finish`.
fn strip_translation_metadata(plugin: &mut PluginConfig) {
    let rules = plugin.config.get_mut("rules").and_then(Value::as_array_mut);
    for rule in rules.into_iter().flatten().filter_map(Value::as_object_mut) {
        rule.retain(|key, _| !key.starts_with("_ferrum_"));
    }
}

/// Refuse `route` when a data plane would refuse a plugin config or upstream it
/// generates. Call before any of them joins the translation.
pub(super) fn admit_route_resources(
    acc: &K8sAccumulator,
    route: &K8sObject,
    plugins: &[PluginConfig],
    upstreams: &[Upstream],
) -> Result<(), K8sTranslateError> {
    let errors = route_resource_errors(&acc.admitted_plugin_configs, plugins, upstreams);
    if errors.is_empty() {
        return Ok(());
    }
    let quoted: Vec<String> = errors
        .iter()
        .take(MAX_QUOTED_ERRORS)
        .map(|error| error.chars().take(MAX_QUOTED_ERROR_CHARS).collect())
        .collect();
    Err(invalid_resource(
        route,
        format!(
            "a configuration generated from this route {UNSUPPORTED_SHAPE_MARKER}: {}",
            quoted.join("; ")
        ),
    ))
}

fn route_resource_errors(
    admitted: &AdmittedPluginConfigs,
    plugins: &[PluginConfig],
    upstreams: &[Upstream],
) -> Vec<String> {
    let mut digests = Vec::new();
    let mut candidate = GatewayConfig {
        upstreams: upstreams.to_vec(),
        ..GatewayConfig::default()
    };
    for plugin in plugins {
        let digest = plugin_config_digest(plugin);
        if digest.is_some_and(|digest| admitted.contains(&digest)) {
            continue;
        }
        digests.extend(digest);
        let mut plugin = plugin.clone();
        strip_translation_metadata(&mut plugin);
        candidate.plugin_configs.push(plugin);
    }
    if candidate.plugin_configs.is_empty() && candidate.upstreams.is_empty() {
        return Vec::new();
    }
    // The publication gate checks the normalized configuration.
    candidate.normalize_fields();
    let mut errors = candidate
        .validate_all_fields_without_node_local_checks()
        .err()
        .unwrap_or_default();
    if let Err(error) = crate::fips::policy::check_gateway_config(&candidate) {
        errors.push(format!("FIPS policy: {error}"));
    }
    record_generated_plugin_checks(candidate.plugin_configs.len());
    errors.extend(
        collect_rejecting_generated_plugin_config_errors(&candidate)
            .into_iter()
            .map(|rejected| rejected.message),
    );
    if errors.is_empty() {
        admitted.extend(digests);
    }
    errors
}

/// Answer every request of `proxies` (`(namespace, id)` of generated route
/// proxies) with a 500, in place of the plugins their routes generated.
///
/// The proxies and their route-table slots stay. Withdrawing one instead would
/// hand its requests to whichever route has the next less specific match, which
/// can belong to someone else or lack the filters this one had.
pub(crate) fn refuse_route_proxy_requests(
    config: &mut GatewayConfig,
    proxies: &BTreeSet<(String, String)>,
) {
    let refused =
        |namespace: &str, id: &str| proxies.contains(&(namespace.to_string(), id.to_string()));
    config.plugin_configs.retain(|plugin| {
        plugin
            .proxy_id
            .as_deref()
            .is_none_or(|proxy_id| !refused(&plugin.namespace, proxy_id))
    });
    for proxy in &mut config.proxies {
        if !refused(&proxy.namespace, &proxy.id) {
            continue;
        }
        proxy.plugins.clear();
        // The abort answers before anything is dialled. Naming the proxy's own
        // backend keeps the route on every mesh data plane that carries it now.
        let destination = match proxy.upstream_id.as_deref() {
            Some(upstream_id) => json!({ "upstream_id": upstream_id }),
            None => json!({
                "backend_host": proxy.backend_host,
                "backend_port": proxy.backend_port,
            }),
        };
        let refuse_every_request = json!({
            "match": {},
            "destination": destination,
            "fault": {
                "abort": {
                    "status_code": 500,
                    "percentage": 100.0,
                    "body": json!({
                        "error": "The configuration generated for this route is invalid",
                    })
                    .to_string(),
                },
            },
        });
        // Mesh data planes rely on a Service-parent (GAMMA) route rejecting the
        // requests no rule matches.
        let reject_unmatched = is_gamma_route_proxy_id(&proxy.id);
        if let Some(plugin) = mesh_route_dispatch_plugin_from_rules(
            &proxy.id,
            &proxy.namespace,
            vec![refuse_every_request],
            reject_unmatched,
        ) {
            attach_route_plugins_to_proxy(proxy, std::slice::from_ref(&plugin));
            config.plugin_configs.push(plugin);
        }
    }
}

#[cfg(feature = "test-support")]
thread_local! {
    static GENERATED_PLUGIN_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many generated plugin configs `f` ran through the construction gate on
/// the current thread.
#[cfg(feature = "test-support")]
pub fn count_generated_plugin_checks<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = GENERATED_PLUGIN_CHECKS.with(std::cell::Cell::get);
    let result = f();
    let after = GENERATED_PLUGIN_CHECKS.with(std::cell::Cell::get);
    (result, after.saturating_sub(before))
}

#[cfg(feature = "test-support")]
fn record_generated_plugin_checks(count: usize) {
    GENERATED_PLUGIN_CHECKS.with(|checks| checks.set(checks.get().saturating_add(count)));
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_generated_plugin_checks(_count: usize) {}
