//! Admission of configured regular expressions on admin writes.
//!
//! Constructing a plugin compiles its patterns, which is CPU work, and the
//! per-namespace budget of [`config_pattern`] is a property of the whole
//! namespace rather than of the submitted rows. This module gives the write
//! handlers both: a bounded lane on the blocking pool for plugin validation,
//! and the namespace check against the stored graph.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use tokio::sync::Semaphore;

use super::crud::AfterValidateError;
use crate::config::config_pattern::{self, PatternError};
use crate::config::types::{GatewayConfig, PluginConfig, Proxy};
use crate::fips::approved::Sha256;
use crate::plugins::PluginHttpClient;

/// Plugin validations that may run at once. A small number keeps a burst of
/// expensive writes from occupying every core the proxy serves with.
const VALIDATION_LANES: usize = 2;
static LANES: Semaphore = Semaphore::const_new(VALIDATION_LANES);

/// Measured costs kept for unchanged rows; the map is cleared when full.
const COST_CACHE_ENTRIES: usize = 4096;
static COST_CACHE: OnceLock<Mutex<HashMap<[u8; 32], u64>>> = OnceLock::new();

/// Run plugin validation on the blocking pool, off the async workers that
/// carry requests. The lane is held until `work` returns, even when the caller
/// is cancelled, so an abandoned request still counts.
pub(crate) async fn run_plugin_validation<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let lane = LANES
        .acquire()
        .await
        .map_err(|_| "plugin validation is unavailable".to_string())?;
    tokio::task::spawn_blocking(move || {
        let _lane = lane;
        work()
    })
    .await
    .map_err(|_| "plugin validation did not complete".to_string())
}

/// Whether a write submits anything that counts against its namespace budget.
/// Nearly every write does not, and then never pays for a namespace load.
pub(crate) async fn counts_against_namespace_budget(
    http_client: &PluginHttpClient,
    proxies: &[Proxy],
    plugins: &[PluginConfig],
) -> Result<bool, AfterValidateError> {
    let submitted = GatewayConfig {
        proxies: proxies
            .iter()
            .filter(|proxy| is_regex_route(proxy))
            .cloned()
            .collect(),
        plugin_configs: plugins
            .iter()
            .filter(|plugin| plugin.enabled)
            .cloned()
            .collect(),
        ..GatewayConfig::default()
    };
    if submitted.proxies.is_empty() && submitted.plugin_configs.is_empty() {
        return Ok(false);
    }
    let http_client = http_client.clone();
    let cost = run_plugin_validation(move || graph_cost(&submitted, &http_client))
        .await
        .map_err(unavailable)?;
    Ok(cost > 0)
}

/// Refuse a write that leaves its namespace over the budget. A write that
/// lowers the cost of a namespace already over it is admitted, so an operator
/// can repair one step by step.
pub(crate) async fn enforce_namespace_budget(
    http_client: &PluginHttpClient,
    before: GatewayConfig,
    apply: impl FnOnce(GatewayConfig) -> GatewayConfig + Send + 'static,
) -> Result<(), AfterValidateError> {
    let http_client = http_client.clone();
    let admitted = run_plugin_validation(move || {
        let current = graph_cost(&before, &http_client);
        let prospective = graph_cost(&apply(before), &http_client);
        prospective <= config_pattern::MAX_NAMESPACE_PATTERN_COST || prospective < current
    })
    .await
    .map_err(unavailable)?;
    if admitted {
        Ok(())
    } else {
        Err(AfterValidateError::BadRequest(vec![
            PatternError::NamespaceBudget.to_string(),
        ]))
    }
}

fn unavailable(error: String) -> AfterValidateError {
    AfterValidateError::Db(anyhow::anyhow!(error))
}

fn is_regex_route(proxy: &Proxy) -> bool {
    proxy
        .listen_path
        .as_deref()
        .is_some_and(|path| path.starts_with('~'))
}

/// What a graph's patterns count against its namespace budget.
fn graph_cost(graph: &GatewayConfig, http_client: &PluginHttpClient) -> u64 {
    let routes = graph
        .regex_listen_paths()
        .map(|(_, pattern)| config_pattern::check(&pattern).unwrap_or(0));
    let plugins = graph
        .plugin_configs
        .iter()
        .map(|plugin| plugin_cost(plugin, http_client));
    routes
        .chain(plugins)
        .map(config_pattern::namespace_share)
        .fold(0, u64::saturating_add)
}

/// The cost of the patterns one enabled plugin row compiles, measured by
/// building it once and remembered by content.
fn plugin_cost(plugin: &PluginConfig, http_client: &PluginHttpClient) -> u64 {
    if !plugin.enabled {
        return 0;
    }
    let key = cost_key(plugin);
    if let Some(key) = key
        && let Some(cost) = with_cost_cache(|cache| cache.get(&key).copied())
    {
        return cost;
    }
    let (_, cost) = config_pattern::measure(|| {
        if let Some(trigger) = plugin.trigger.as_ref() {
            trigger.validate()?;
        }
        crate::plugins::validate_plugin_config_with_http_client(
            &plugin.plugin_name,
            &plugin.config,
            http_client.clone(),
        )
    });
    if let Some(key) = key {
        with_cost_cache(|cache| {
            if cache.len() >= COST_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(key, cost);
        });
    }
    cost
}

fn with_cost_cache<T>(work: impl FnOnce(&mut HashMap<[u8; 32], u64>) -> T) -> T {
    let mut cache = COST_CACHE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    work(&mut cache)
}

/// `None` for a row whose validation also depends on other rows: its measured
/// cost is not a property of its own content.
fn cost_key(plugin: &PluginConfig) -> Option<[u8; 32]> {
    if crate::plugins::transaction_log_schema::participates_in_config_graph(plugin) {
        return None;
    }
    let content =
        serde_json::to_vec(&(&plugin.plugin_name, &plugin.config, &plugin.trigger)).ok()?;
    Some(Sha256::digest(content))
}
