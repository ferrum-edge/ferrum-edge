use crate::config::BackendEgressPolicy;
use crate::config::config_pattern::NamespacePatternBudgets;
use crate::config::types::{CountryMmdbValidationGeneration, GatewayConfig};
use crate::startup::sanitize_startup_cause;
use std::collections::{HashMap, HashSet};
use tracing::{error, warn};

pub(crate) enum ValidationAction<'a> {
    Collect,
    Warn,
    FatalCount(&'a str),
}

enum ValidationStep<'a> {
    NormalizeFields,
    ResourceIds {
        action: ValidationAction<'a>,
    },
    AllFieldsWithIpPolicy {
        cert_expiry_warning_days: u64,
        backend_allow_ips: &'a BackendEgressPolicy,
        /// `false` for operator admission (restore): same errors, without the
        /// #5454 `allowed_ws_origins` grandfathering warning.
        warn_legacy_allowed_ws_origins: bool,
        action: ValidationAction<'a>,
    },
    UniqueResourceIds {
        action: ValidationAction<'a>,
    },
    Hosts {
        action: ValidationAction<'a>,
    },
    RegexListenPaths {
        action: ValidationAction<'a>,
    },
    ListenPathEncodings {
        action: ValidationAction<'a>,
    },
    UniqueListenPaths {
        action: ValidationAction<'a>,
    },
    UniqueConsumerIdentities {
        action: ValidationAction<'a>,
    },
    UniqueConsumerCredentials {
        action: ValidationAction<'a>,
    },
    UniqueUpstreamNames {
        action: ValidationAction<'a>,
    },
    UniqueProxyNames {
        action: ValidationAction<'a>,
    },
    UpstreamReferences {
        action: ValidationAction<'a>,
    },
    MeshRouteDispatchReferences {
        action: ValidationAction<'a>,
    },
    PluginReferences {
        action: ValidationAction<'a>,
    },
    PluginConfigs {
        backend_allow_ips: &'a BackendEgressPolicy,
        action: ValidationAction<'a>,
    },
    PluginFileDependencies {
        action: ValidationAction<'a>,
    },
    StreamProxies {
        action: ValidationAction<'a>,
    },
}

pub(crate) struct ValidationPipeline<'a> {
    config: &'a mut GatewayConfig,
    steps: Vec<ValidationStep<'a>>,
}

/// Run the potentially large MMDB read, verification, and full-record scan on
/// Tokio's blocking pool. Async database and reload paths pass ownership of the
/// candidate config through this helper so runtime workers never perform the
/// synchronous node-local dependency work.
pub(crate) async fn validate_plugin_file_dependencies_off_thread(
    mut config: GatewayConfig,
    action: ValidationAction<'static>,
) -> Result<GatewayConfig, anyhow::Error> {
    tokio::task::spawn_blocking(move || -> Result<GatewayConfig, anyhow::Error> {
        ValidationPipeline::new(&mut config)
            .validate_plugin_file_dependencies(action)
            .run()?;
        Ok(config)
    })
    .await
    .map_err(|error| anyhow::anyhow!("MaxMind database validation worker failed: {error}"))?
}

/// One enabled plugin config the shared plugin-construction gate refuses.
pub(crate) struct RejectedPluginConfig {
    /// Index into [`GatewayConfig::plugin_configs`].
    pub index: usize,
    /// Operator-facing message, identical in shape to the one the admin API
    /// returns for a rejected `POST /plugins`.
    pub message: String,
}

/// Run the real plugin construction/shape gate — the same one file mode runs at
/// startup and the same one `plugin_cache::try_create_plugin` runs while
/// staging a `PluginCache` — over every enabled plugin config whose
/// registration policy rejects publication.
///
/// Mirrors `try_create_plugin`'s failure handling exactly, so CP admission and
/// data-plane publication share ONE contract (issue #4526):
///
/// * `OptionalFailOpen` plugins are skipped: a serving mode omits them from the
///   published cache with a warning rather than rejecting the generation.
/// * `FailClosed`, `KeepLastKnownGood`, and unknown/retired plugin names all
///   reject, because every serving mode refuses the whole generation for them.
///
/// Constructors that need node-local resources (the `geo_restriction` MMDB, the
/// `body_validator` / `ai_response_guard` / `ai_transcript_audit` descriptor
/// sets, `udp_logging` DTLS material, `oidc_relying_party` discovery, the
/// `transaction_log_schema` registry, and the `serverless_function` cloud
/// credentials) are already routed to their shape-only entry points inside
/// `validate_plugin_config_with_http_client`, so this never requires a
/// data-plane file or credential to exist on the admitting node.
/// `adaptive_concurrency` construction is pure shape parsing plus a fresh
/// limiter, so it needs no special case.
pub(crate) fn collect_rejecting_plugin_config_errors(
    config: &GatewayConfig,
    http_client: &crate::plugins::PluginHttpClient,
    pattern_budgets: &mut NamespacePatternBudgets,
) -> Vec<RejectedPluginConfig> {
    collect_plugin_config_errors(config, false, http_client, pattern_budgets)
}

/// [`collect_rejecting_plugin_config_errors`] for plugin configs the Kubernetes
/// translator generated, checked apart from the rest of the configuration: per
/// route while it translates, and per generated config when the publication gate
/// looks for the routes behind a rejected namespace.
///
/// Those checks run per route object, so they share one construction client for
/// the life of the process; building it costs milliseconds. Its inputs are
/// process configuration and do not change. A process whose compression policy
/// does not parse has no such client: nothing is reported here, and the full
/// contract ([`collect_rejecting_runtime_config_errors`]) refuses every
/// namespace with that error.
pub(crate) fn collect_rejecting_generated_plugin_config_errors(
    config: &GatewayConfig,
) -> Vec<RejectedPluginConfig> {
    static CLIENT: std::sync::OnceLock<crate::plugins::PluginHttpClient> =
        std::sync::OnceLock::new();
    let client = match CLIENT.get() {
        Some(client) => client,
        None => match crate::config::CompressionAdmissionPolicy::from_process_env() {
            Ok(policy) => CLIENT.get_or_init(|| validation_http_client(policy)),
            Err(_) => return Vec::new(),
        },
    };
    collect_rejecting_plugin_config_errors(config, client, &mut NamespacePatternBudgets::default())
}

/// The one plugin-construction client a validation sweep uses.
///
/// Backend egress policy is node-local environment configuration. An
/// admitting CP whose `FERRUM_BACKEND_ALLOW_IPS` differs from the serving
/// node's must not refuse a row over an address policy it does not own, so
/// validation screens SCHEMA and construction only; the serving mode still
/// applies its own egress screen when it builds the cache. Construction
/// still routes through the policy-carrying DNS resolver instead of the
/// cache-less OS-DNS client (#6651): constructor side-effect fetches get the
/// same screened resolution as the runtime client. It carries the real-IP
/// header like the runtime client, so every validator in the sweep sees the
/// same construction inputs.
///
/// Built once per sweep and shared by the transaction-log graph validator,
/// the construction gate and the composition check (issue #7209): each
/// client owns its own DNS cache, and CP delta admission runs the sweep per
/// namespace per accepted batch.
fn validation_http_client(
    compression_policy: crate::config::CompressionAdmissionPolicy,
) -> crate::plugins::PluginHttpClient {
    crate::plugins::PluginHttpClient::default_with_backend_allow_ips(
        BackendEgressPolicy::unrestricted(),
    )
    .with_real_ip_header(crate::config::env_config::resolve_real_ip_header())
    .with_compression_admission_policy(compression_policy)
}

fn collect_plugin_config_errors(
    config: &GatewayConfig,
    optional_fail_open_only: bool,
    http_client: &crate::plugins::PluginHttpClient,
    pattern_budgets: &mut NamespacePatternBudgets,
) -> Vec<RejectedPluginConfig> {
    // Unrestricted for the reason on `validation_http_client`.
    let backend_allow_ips = BackendEgressPolicy::unrestricted();

    // The rejecting sweep's caller reports graph refusals itself; the
    // quarantine sweep needs the rows among them that may be omitted.
    let mut unconstructible_referrers = if optional_fail_open_only {
        crate::plugins::transaction_log_schema::unconstructible_optional_referrers(
            config,
            http_client,
        )
    } else {
        HashMap::new()
    };
    let mut rejected = Vec::new();
    for (index, plugin_config) in config.plugin_configs.iter().enumerate() {
        // Disabled rows skip construction, but a native librdkafka key is
        // refused on them too (issue #6539). Never quarantined: it rejects.
        if !optional_fail_open_only
            && let Some(error) = crate::plugins::kafka_logging::disabled_config_native_key_refusal(
                &plugin_config.plugin_name,
                &plugin_config.config,
            )
        {
            rejected.push(RejectedPluginConfig {
                index,
                message: format!(
                    "Plugin {:?} (`id`={:?}): {error}",
                    plugin_config.plugin_name, plugin_config.id
                ),
            });
            continue;
        }
        if !plugin_config.enabled {
            continue;
        }
        let failure_policy = crate::plugins::plugin_failure_policy(&plugin_config.plugin_name);
        if optional_fail_open_only
            != (failure_policy == Some(crate::plugins::PluginFailurePolicy::OptionalFailOpen))
        {
            continue;
        }
        if let Some(message) = unconstructible_referrers.remove(&index) {
            rejected.push(RejectedPluginConfig { index, message });
            continue;
        }
        // The schema graph pass already validated schema definitions and their
        // referrers in definition-first order against an isolated staged
        // registry. Re-validating a participant here would consult the live
        // registry after that bracket was aborted, so only the policy-only
        // admission checks apply.
        let result = if crate::plugins::transaction_log_schema::participates_in_config_graph(
            plugin_config,
        ) {
            crate::plugins::validate_plugin_config_policy_only(
                &plugin_config.plugin_name,
                &plugin_config.config,
                &backend_allow_ips,
            )
        } else {
            pattern_budgets
                .run(&plugin_config.namespace, || {
                    crate::plugins::validate_plugin_config_with_http_client(
                        &plugin_config.plugin_name,
                        &plugin_config.config,
                        http_client.clone(),
                    )
                })
                .and_then(|()| {
                    crate::plugins::validate_plugin_config_policy_only(
                        &plugin_config.plugin_name,
                        &plugin_config.config,
                        &backend_allow_ips,
                    )
                })
        };
        if let Err(error) = result {
            rejected.push(RejectedPluginConfig {
                index,
                message: format!(
                    "Plugin {:?} (`id`={:?}): {error}",
                    plugin_config.plugin_name, plugin_config.id
                ),
            });
        }
    }
    rejected
}

/// Quarantine enabled OptionalFailOpen plugin configs the construction gate
/// refuses, returning the operator-facing rejection messages for those rows.
///
/// Serving-mode (`FullConfigLoadPurpose::Runtime`) full loads call this so a
/// unconstructible optional instrumentation cannot stop `database` mode before
/// its admin listener binds — the process starts with that plugin quarantined,
/// `config_rejected` raised, and the row still readable and deletable through
/// the admin API (issue #4526, the in-band repair contract of issue #2158). CP
/// loads deliberately do NOT call it: the CP admits these rows and each data
/// plane omits the instance when it builds its plugin cache. FailClosed,
/// KeepLastKnownGood, and unknown/retired plugins are never quarantined: they
/// must continue to reject publication rather than silently removing a security
/// control.
///
/// A row that no proxy lists is removed from the snapshot. A row that a proxy
/// association references stays: without it the association would dangle and
/// the rejecting contract would refuse the whole snapshot, and a later repair
/// of a `proxy_group` row, whose change record names only the plugin config,
/// would find no association left to attach to. `PluginCache` construction
/// omits the retained row, as it does on a data plane.
pub(crate) fn quarantine_unconstructible_plugin_configs(config: &mut GatewayConfig) -> Vec<String> {
    let compression_policy = match crate::config::CompressionAdmissionPolicy::from_process_env() {
        Ok(policy) => policy,
        // A broken process compression gate must not quarantine anything:
        // refuse the sweep (cache staging still fails closed downstream)
        // and surface the configuration error instead.
        Err(error) => return vec![error],
    };
    let rejected = collect_plugin_config_errors(
        config,
        true,
        &validation_http_client(compression_policy),
        &mut NamespacePatternBudgets::default(),
    );
    if rejected.is_empty() {
        return Vec::new();
    }
    let associated: HashSet<(&str, &str)> = config
        .proxies
        .iter()
        .flat_map(|proxy| {
            proxy.plugins.iter().map(move |association| {
                (
                    proxy.namespace.as_str(),
                    association.plugin_config_id.as_str(),
                )
            })
        })
        .collect();
    let unreferenced: HashSet<usize> = rejected
        .iter()
        .map(|entry| entry.index)
        .filter(|&index| {
            let row = &config.plugin_configs[index];
            !associated.contains(&(row.namespace.as_str(), row.id.as_str()))
        })
        .collect();
    let mut index = 0;
    config.plugin_configs.retain(|_| {
        let keep = !unreferenced.contains(&index);
        index += 1;
        keep
    });
    rejected.into_iter().map(|entry| entry.message).collect()
}

/// Effective Kubernetes cluster DNS domain (`FERRUM_K8S_CLUSTER_DOMAIN`,
/// defaulting to `"cluster.local"`), matching `EnvConfig::k8s_cluster_domain`.
pub(crate) fn effective_k8s_cluster_domain() -> String {
    crate::config::conf_file::resolve_ferrum_var("FERRUM_K8S_CLUSTER_DOMAIN")
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "cluster.local".to_string())
}

/// Collect the rejecting runtime-config validation contract shared by
/// file and database full loads and CP incremental updates.
///
/// Warning-only validation (for example certificate paths and exact consumer
/// identity collisions) remains mode-specific and is intentionally excluded.
pub(crate) fn collect_rejecting_runtime_config_errors(config: &GatewayConfig) -> Vec<String> {
    let cluster_domain = effective_k8s_cluster_domain();
    collect_rejecting_runtime_config_errors_with_cluster_domain(config, &cluster_domain)
}

/// Variant of [`collect_rejecting_runtime_config_errors`] accepting an explicit
/// Kubernetes cluster DNS domain for listen-path GAMMA/VirtualService
/// coexistence validation.
pub(crate) fn collect_rejecting_runtime_config_errors_with_cluster_domain(
    config: &GatewayConfig,
    cluster_domain: &str,
) -> Vec<String> {
    let mut errors = Vec::new();

    // The typed compression admission policy is process configuration: a
    // typo'd gate/ceiling refuses the load here, exactly as `EnvConfig`
    // refuses it at startup, instead of validating compression rows
    // against silent defaults (issue #6651 item 3).
    let compression_policy = match crate::config::CompressionAdmissionPolicy::from_process_env() {
        Ok(policy) => policy,
        Err(error) => {
            errors.push(error);
            return errors;
        }
    };

    // FIPS gateway-document admission must be part of the same rejecting
    // contract used by database full loads and CP full/delta composition.
    // Otherwise CP could publish a resource through an incremental partition
    // that the same process would refuse at startup. The wrapper is inert when
    // FIPS mode is off, preserving the ordinary validation contract.
    if let Err(error) = crate::fips::policy::check_gateway_config(config) {
        errors.push(format!("FIPS policy: {error}"));
    }

    // Reject malformed identity before any runtime cache encodes
    // `(namespace, id)` into a delimiter-separated key. Admin input validates
    // these fields before persistence, but full loads must also treat database
    // corruption and file/CP snapshots as hostile boundary input.
    if let Err(found) = config.validate_resource_ids() {
        errors.extend(found);
    }
    errors.extend(collect_duplicate_resource_id_errors(config));
    if let Err(found) = config.validate_regex_listen_paths() {
        errors.extend(found);
    }
    if let Err(found) = config.validate_listen_path_encodings() {
        errors.extend(found);
    }
    if let Err(found) = config.validate_unique_listen_paths_with_cluster_domain(cluster_domain) {
        errors.extend(found);
    }
    if let Err(found) = config.validate_stream_proxies() {
        errors.extend(found);
    }
    if let Err(found) = config.validate_upstream_references() {
        errors.extend(found);
    }
    if let Err(found) = config.validate_plugin_references() {
        errors.extend(found);
    }
    let http_client = validation_http_client(compression_policy);
    if let Err(found) =
        crate::plugins::transaction_log_schema::validate_config_graph(config, &http_client, |_| {
            false
        })
    {
        errors.extend(found);
    }
    // The route table compiles regex listen paths beside the plugins' own
    // patterns, so both draw on one budget per namespace.
    let mut pattern_budgets = NamespacePatternBudgets::default();
    for (proxy, pattern) in config.regex_listen_paths() {
        if let Err(error) = pattern_budgets.charge_route(&proxy.namespace, &pattern) {
            errors.push(format!("Proxy {:?}: listen_path: {error}", proxy.id));
        }
    }
    // Serving modes reject malformed fail-closed plugins while staging the
    // PluginCache. CP mode has no runtime PluginCache, so run the SAME
    // construction gate here before a database snapshot or delta can be
    // accepted and broadcast (issue #4526). Without it a `plugin_configs` row
    // no serving mode can construct passes CP admission, is broadcast, and
    // freezes every DP on its last-known-good cache — with no acknowledgement
    // on the server-streaming `ConfigSync.Subscribe` to show it.
    errors.extend(
        collect_rejecting_plugin_config_errors(config, &http_client, &mut pattern_budgets)
            .into_iter()
            .map(|rejected| rejected.message),
    );
    if let Err(found) =
        crate::plugin_cache::validate_plugin_security_composition_candidate(config, &http_client)
    {
        errors.push(found);
    }
    if let Err(found) = crate::plugin_cache::validate_tcp_connection_throttle_attachments(config) {
        errors.extend(found);
    }
    if let Err(found) = config.validate_unique_mtls_dns_identities() {
        errors.extend(found);
    }
    // One credential must never map to two Consumers (issue #6572).
    if let Err(found) = config.validate_unique_consumer_auth_credentials() {
        errors.extend(found);
    }
    if let Err(found) = crate::proxy::validate_mesh_route_dispatch_upstream_references(config) {
        errors.extend(found);
    }

    errors
}

/// Two resources of one kind sharing a `(namespace, id)`.
///
/// Every id-keyed runtime index is ambiguous for such a snapshot, and data
/// planes refuse it outright and keep their last accepted configuration. The CP
/// therefore refuses it before publication (full loads, incremental deltas, and
/// Kubernetes translations), so one bad candidate is reported where it was
/// produced instead of freezing every data plane on its last good snapshot.
pub(crate) fn collect_duplicate_resource_id_errors(config: &GatewayConfig) -> Vec<String> {
    config
        .validate_unique_resource_ids()
        .err()
        .unwrap_or_default()
}

/// Marker error distinguishing a config-VALIDATION rejection — the loaded
/// snapshot was reachable but is semantically invalid per
/// [`collect_rejecting_runtime_config_errors`] — from a connectivity/driver
/// failure.
///
/// Both full and incremental database loads return this (wrapped in
/// `anyhow::Error`) when a reachable backend yields an invalid config snapshot.
/// It is downcast-discoverable through `anyhow` so the database-mode poll loop
/// can keep `db_available = true` (the backend is reachable and admin writes
/// are the in-band repair tool) on a validation rejection, while still
/// returning `Err` so runtime caches and CP broadcast never rebuild from a
/// rejected snapshot. A genuine connectivity error carries no such marker and
/// keeps the fail-closed `db_available = false` behavior.
#[derive(Debug)]
pub(crate) struct ConfigValidationRejection {
    /// Backend label for logging (e.g. `"MongoDB"` / `"Database"`).
    pub backend: &'static str,
    /// The individual rejecting validation messages.
    pub errors: Vec<String>,
}

impl std::fmt::Display for ConfigValidationRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} configuration validation failed: {} rejecting error(s) found",
            self.backend,
            self.errors.len()
        )
    }
}

impl std::error::Error for ConfigValidationRejection {}

impl ConfigValidationRejection {
    /// Build the `anyhow::Error` a loader returns on a validation rejection.
    pub(crate) fn into_anyhow(self) -> anyhow::Error {
        anyhow::Error::new(self)
    }
}

/// Returns `true` when any link in the error chain is a
/// [`ConfigValidationRejection`] — i.e. the load failed because a reachable
/// snapshot was semantically invalid, not because the backend was unreachable.
pub(crate) fn is_config_validation_rejection(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<ConfigValidationRejection>())
}

impl<'a> ValidationPipeline<'a> {
    pub(crate) fn new(config: &'a mut GatewayConfig) -> Self {
        Self {
            config,
            steps: Vec::new(),
        }
    }

    pub(crate) fn normalize_fields(mut self) -> Self {
        self.steps.push(ValidationStep::NormalizeFields);
        self
    }

    pub(crate) fn validate_resource_ids(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::ResourceIds { action });
        self
    }

    pub(crate) fn validate_all_fields_with_ip_policy(
        mut self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &'a BackendEgressPolicy,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps.push(ValidationStep::AllFieldsWithIpPolicy {
            cert_expiry_warning_days,
            backend_allow_ips,
            warn_legacy_allowed_ws_origins: true,
            action,
        });
        self
    }

    /// [`Self::validate_all_fields_with_ip_policy`] for operator admission
    /// paths (Admin API restore) that refuse `*` / non-origin
    /// `allowed_ws_origins` themselves. Collects the same errors but skips the
    /// #5454 grandfathering warning, which would claim a refused candidate is
    /// "still loaded".
    pub(crate) fn validate_all_fields_for_admission_with_ip_policy(
        mut self,
        cert_expiry_warning_days: u64,
        backend_allow_ips: &'a BackendEgressPolicy,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps.push(ValidationStep::AllFieldsWithIpPolicy {
            cert_expiry_warning_days,
            backend_allow_ips,
            warn_legacy_allowed_ws_origins: false,
            action,
        });
        self
    }

    pub(crate) fn validate_unique_resource_ids(mut self, action: ValidationAction<'a>) -> Self {
        self.steps
            .push(ValidationStep::UniqueResourceIds { action });
        self
    }

    pub(crate) fn validate_hosts(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::Hosts { action });
        self
    }

    pub(crate) fn validate_regex_listen_paths(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::RegexListenPaths { action });
        self
    }

    pub(crate) fn validate_listen_path_encodings(mut self, action: ValidationAction<'a>) -> Self {
        self.steps
            .push(ValidationStep::ListenPathEncodings { action });
        self
    }

    pub(crate) fn validate_unique_listen_paths(mut self, action: ValidationAction<'a>) -> Self {
        self.steps
            .push(ValidationStep::UniqueListenPaths { action });
        self
    }

    pub(crate) fn validate_unique_consumer_identities(
        mut self,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps
            .push(ValidationStep::UniqueConsumerIdentities { action });
        self
    }

    pub(crate) fn validate_unique_consumer_credentials(
        mut self,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps
            .push(ValidationStep::UniqueConsumerCredentials { action });
        self
    }

    pub(crate) fn validate_unique_upstream_names(mut self, action: ValidationAction<'a>) -> Self {
        self.steps
            .push(ValidationStep::UniqueUpstreamNames { action });
        self
    }

    pub(crate) fn validate_unique_proxy_names(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::UniqueProxyNames { action });
        self
    }

    pub(crate) fn validate_upstream_references(mut self, action: ValidationAction<'a>) -> Self {
        self.steps
            .push(ValidationStep::UpstreamReferences { action });
        self
    }

    pub(crate) fn validate_mesh_route_dispatch_references(
        mut self,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps
            .push(ValidationStep::MeshRouteDispatchReferences { action });
        self
    }

    pub(crate) fn validate_plugin_references(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::PluginReferences { action });
        self
    }

    pub(crate) fn validate_plugin_configs(
        mut self,
        backend_allow_ips: &'a BackendEgressPolicy,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps.push(ValidationStep::PluginConfigs {
            backend_allow_ips,
            action,
        });
        self
    }

    pub(crate) fn validate_plugin_file_dependencies(
        mut self,
        action: ValidationAction<'a>,
    ) -> Self {
        self.steps
            .push(ValidationStep::PluginFileDependencies { action });
        self
    }

    pub(crate) fn validate_stream_proxies(mut self, action: ValidationAction<'a>) -> Self {
        self.steps.push(ValidationStep::StreamProxies { action });
        self
    }

    /// Execute each validation step in insertion order.
    ///
    /// `Collect` steps append into the returned vector until a fatal action
    /// (`FatalCount`) fires. At that point the pipeline bails
    /// immediately and any previously collected warnings/errors are discarded in
    /// favor of the fatal summary, matching the original call-site behavior.
    pub(crate) fn run(self) -> Result<Vec<String>, anyhow::Error> {
        let ValidationPipeline { config, steps } = self;
        let mut collected_errors = Vec::new();
        let mut country_mmdb_validation_generation = None;

        for step in steps {
            match step {
                ValidationStep::NormalizeFields => config.normalize_fields(),
                ValidationStep::ResourceIds { action } => {
                    if let Err(errors) = config.validate_resource_ids() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::AllFieldsWithIpPolicy {
                    cert_expiry_warning_days,
                    backend_allow_ips,
                    warn_legacy_allowed_ws_origins,
                    action,
                } => {
                    let result = if warn_legacy_allowed_ws_origins {
                        config.validate_all_fields_with_ip_policy(
                            cert_expiry_warning_days,
                            backend_allow_ips,
                        )
                    } else {
                        config.validate_all_fields_for_admission_with_ip_policy(
                            cert_expiry_warning_days,
                            backend_allow_ips,
                        )
                    };
                    if let Err(errors) = result {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueResourceIds { action } => {
                    if let Err(errors) = config.validate_unique_resource_ids() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::Hosts { action } => {
                    if let Err(errors) = config.validate_hosts() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::RegexListenPaths { action } => {
                    if let Err(errors) = config.validate_regex_listen_paths() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::ListenPathEncodings { action } => {
                    if let Err(errors) = config.validate_listen_path_encodings() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueListenPaths { action } => {
                    let cluster_domain = effective_k8s_cluster_domain();
                    if let Err(errors) =
                        config.validate_unique_listen_paths_with_cluster_domain(&cluster_domain)
                    {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueConsumerIdentities { action } => {
                    if let Err(errors) = config.validate_unique_consumer_identities() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueConsumerCredentials { action } => {
                    if let Err(errors) = config.validate_unique_consumer_credentials() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueUpstreamNames { action } => {
                    if let Err(errors) = config.validate_unique_upstream_names() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UniqueProxyNames { action } => {
                    if let Err(errors) = config.validate_unique_proxy_names() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::UpstreamReferences { action } => {
                    if let Err(errors) = config.validate_upstream_references() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::MeshRouteDispatchReferences { action } => {
                    if let Err(errors) =
                        crate::proxy::validate_mesh_route_dispatch_upstream_references(config)
                    {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::PluginReferences { action } => {
                    if let Err(errors) = config.validate_plugin_references() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::PluginConfigs {
                    backend_allow_ips,
                    action,
                } => {
                    let mut errors = Vec::new();
                    let compression_policy =
                        match crate::config::CompressionAdmissionPolicy::from_process_env() {
                            Ok(policy) => policy,
                            Err(error) => {
                                errors.push(error);
                                handle_validation_errors(action, errors, &mut collected_errors)?;
                                continue;
                            }
                        };
                    let graph_http_client =
                        crate::plugins::PluginHttpClient::default_with_backend_allow_ips(
                            backend_allow_ips.clone(),
                        )
                        .with_compression_admission_policy(compression_policy);
                    // Built ONCE for the whole sweep (issue #4116). Every
                    // enabled plugin config in the namespace is screened here,
                    // and constructing the two-client validation stack plus its
                    // resolver per config cost ~20 ms per proxy on both SQLite
                    // and PostgreSQL — a ten-minute full reload at 30k proxies,
                    // longer than the poller needs to accumulate another
                    // saturated change batch, so the fallback thrashed instead
                    // of converging. Same shape as the single-config
                    // `validate_plugin_config_with_policy` entry point.
                    let plugin_http_client =
                        match crate::plugins::plugin_config_validation_http_client(
                            backend_allow_ips,
                        ) {
                            Ok(client) => client,
                            Err(error) => {
                                errors.push(error);
                                handle_validation_errors(action, errors, &mut collected_errors)?;
                                continue;
                            }
                        };
                    if let Err(graph_errors) =
                        crate::plugins::transaction_log_schema::validate_config_graph(
                            config,
                            &graph_http_client,
                            |_| matches!(&action, ValidationAction::Collect),
                        )
                    {
                        errors.extend(graph_errors);
                    }
                    for plugin_config in &config.plugin_configs {
                        // Refused on disabled rows too (issue #6539).
                        if let Some(error) =
                            crate::plugins::kafka_logging::disabled_config_native_key_refusal(
                                &plugin_config.plugin_name,
                                &plugin_config.config,
                            )
                        {
                            errors.push(format!(
                                "Plugin {:?} (`id`={:?}): {}",
                                plugin_config.plugin_name, plugin_config.id, error
                            ));
                            continue;
                        }
                        if !plugin_config.enabled {
                            continue;
                        }
                        // The prospective graph pass above validates schema
                        // definitions and referrers in definition-first order.
                        // Re-validating either one here would consult the live
                        // registry after the isolated bracket was aborted.
                        if crate::plugins::transaction_log_schema::participates_in_config_graph(
                            plugin_config,
                        ) {
                            if let Err(err) = crate::plugins::validate_plugin_config_policy_only(
                                &plugin_config.plugin_name,
                                &plugin_config.config,
                                backend_allow_ips,
                            ) {
                                let message = format!(
                                    "Plugin {:?} (`id`={:?}): {}",
                                    plugin_config.plugin_name, plugin_config.id, err
                                );
                                if !matches!(&action, ValidationAction::Collect)
                                    && crate::plugins::plugin_failure_policy(
                                        &plugin_config.plugin_name,
                                    ) == Some(
                                        crate::plugins::PluginFailurePolicy::OptionalFailOpen,
                                    )
                                {
                                    warn!(
                                        "Optional plugin config validation warning: {}",
                                        sanitize_startup_cause(message, &[])
                                    );
                                } else {
                                    errors.push(message);
                                }
                            }
                            continue;
                        }
                        if let Err(err) =
                            crate::plugins::validate_plugin_config_with_policy_and_client(
                                &plugin_config.plugin_name,
                                &plugin_config.config,
                                backend_allow_ips,
                                plugin_http_client.clone(),
                            )
                        {
                            let message = format!(
                                "Plugin {:?} (`id`={:?}): {}",
                                plugin_config.plugin_name, plugin_config.id, err
                            );
                            if !matches!(&action, ValidationAction::Collect)
                                && crate::plugins::plugin_failure_policy(&plugin_config.plugin_name)
                                    == Some(crate::plugins::PluginFailurePolicy::OptionalFailOpen)
                            {
                                warn!(
                                    "Optional plugin config validation warning: {}",
                                    sanitize_startup_cause(message, &[])
                                );
                            } else {
                                errors.push(message);
                            }
                        }
                    }
                    if !errors.is_empty() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
                ValidationStep::PluginFileDependencies { action } => {
                    let country_mmdb_paths = config.country_mmdb_file_dependency_paths();
                    let generation = if country_mmdb_paths.is_empty() {
                        None
                    } else {
                        Some(
                            CountryMmdbValidationGeneration::begin(country_mmdb_paths)
                                .map_err(anyhow::Error::msg)?,
                        )
                    };
                    let errors = match generation.as_ref() {
                        Some(generation) => {
                            config.validate_plugin_file_dependencies_for_generation(generation)
                        }
                        None => config.validate_plugin_file_dependencies(),
                    };
                    if !errors.is_empty() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                    country_mmdb_validation_generation = generation;
                }
                ValidationStep::StreamProxies { action } => {
                    if let Err(errors) = config.validate_stream_proxies() {
                        handle_validation_errors(action, errors, &mut collected_errors)?;
                    }
                }
            }
        }

        if let Some(generation) = country_mmdb_validation_generation {
            let generation_id = generation.id();
            generation.commit().map_err(anyhow::Error::msg)?;
            config.validated_country_mmdb_generation = Some(generation_id);
        }

        Ok(collected_errors)
    }
}

fn handle_validation_errors(
    action: ValidationAction<'_>,
    errors: Vec<String>,
    collected_errors: &mut Vec<String>,
) -> Result<(), anyhow::Error> {
    if errors.is_empty() {
        return Ok(());
    }

    match action {
        ValidationAction::Collect => {
            collected_errors.extend(errors);
            Ok(())
        }
        ValidationAction::Warn => {
            for message in &errors {
                warn!("{}", sanitize_startup_cause(message, &[]));
            }
            Ok(())
        }
        ValidationAction::FatalCount(template) => {
            debug_assert!(
                template.contains("{}"),
                "FatalCount template must include a '{{}}' placeholder"
            );
            for message in &errors {
                error!("{}", sanitize_startup_cause(message, &[]));
            }
            let summary = template.replacen("{}", &errors.len().to_string(), 1);
            anyhow::bail!(summary);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigValidationRejection, ValidationAction, ValidationPipeline,
        collect_rejecting_runtime_config_errors, handle_validation_errors,
        is_config_validation_rejection,
    };
    use crate::config::types::{
        GatewayConfig, PluginAssociation, PluginConfig, PluginScope, Proxy, default_namespace,
    };
    use crate::time_compat::UtcTimestamp;
    use serde_json::json;

    fn runtime_proxy(id: &str, listen_path: Option<&str>, backend_scheme: &str) -> Proxy {
        serde_json::from_value(json!({
            "id": id,
            "listen_path": listen_path,
            "backend_scheme": backend_scheme,
            "backend_host": "localhost",
            "backend_port": 3000
        }))
        .expect("minimal runtime proxy should deserialize")
    }

    fn rejecting_errors(mut config: GatewayConfig) -> Vec<String> {
        config.normalize_fields();
        config.resolve_upstream_tls();
        collect_rejecting_runtime_config_errors(&config)
    }

    fn assert_single_rejecting_error(config: GatewayConfig, expected: &str) {
        let errors = rejecting_errors(config);
        assert_eq!(errors.len(), 1, "expected one rejecting error: {errors:?}");
        assert!(errors[0].contains(expected), "unexpected error: {errors:?}");
    }

    #[test]
    fn config_validation_rejection_is_downcast_discoverable_through_anyhow() {
        // Issue #2158: the database-mode poll loop must be able to tell a
        // validation rejection apart from a connectivity failure, even when the
        // error is wrapped with additional context on its way out of the loader.
        let err = ConfigValidationRejection {
            backend: "MongoDB",
            errors: vec!["dangling upstream reference".to_string()],
        }
        .into_anyhow();
        assert!(is_config_validation_rejection(&err));

        let wrapped = err.context("while polling authoritative primary");
        assert!(
            is_config_validation_rejection(&wrapped),
            "a context-wrapped rejection must still be discoverable"
        );
        assert!(
            wrapped.to_string().contains("while polling"),
            "context must be preserved"
        );
    }

    #[test]
    fn connectivity_error_is_not_a_config_validation_rejection() {
        let err = anyhow::anyhow!("connection refused (os error 61)");
        assert!(
            !is_config_validation_rejection(&err),
            "a plain connectivity error must NOT classify as a validation rejection"
        );
    }

    #[test]
    fn rejecting_runtime_contract_accepts_valid_config() {
        let config = GatewayConfig {
            proxies: vec![runtime_proxy("valid", Some("/valid"), "http")],
            ..Default::default()
        };

        assert!(rejecting_errors(config).is_empty());
    }

    #[test]
    fn rejecting_runtime_contract_includes_malformed_resource_namespaces() {
        let mut proxy = runtime_proxy("hostile-ns", Some("/hostile"), "http");
        // `|` is the runtime composite-key delimiter; a corrupt DB/file/CP
        // snapshot must fail closed before any cache encodes the identity.
        proxy.namespace = "tenant|prod".to_string();
        let config = GatewayConfig {
            proxies: vec![proxy],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "namespace");
    }

    #[test]
    fn rejecting_runtime_contract_includes_regex_listen_paths() {
        let config = GatewayConfig {
            proxies: vec![runtime_proxy("bad-regex", Some("~(invalid[regex"), "http")],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "invalid regex listen_path");
    }

    #[test]
    fn rejecting_runtime_contract_includes_non_canonical_listen_paths() {
        let config = GatewayConfig {
            proxies: vec![runtime_proxy("encoded-slash", Some("/api%2Fadmin"), "http")],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "canonical policy path");
    }

    #[test]
    fn rejecting_runtime_contract_includes_duplicate_listen_paths() {
        let config = GatewayConfig {
            proxies: vec![
                runtime_proxy("duplicate-a", Some("/duplicate"), "http"),
                runtime_proxy("duplicate-b", Some("/duplicate"), "http"),
            ],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "Duplicate `listen_path` \"/duplicate\"");
    }

    #[test]
    fn rejecting_runtime_contract_includes_stream_proxy_shapes() {
        let config = GatewayConfig {
            proxies: vec![runtime_proxy("missing-port", None, "tcp")],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "must have a listen_port");
    }

    #[test]
    fn rejecting_runtime_contract_includes_dangling_upstream_references() {
        let mut proxy = runtime_proxy("dangling-upstream", Some("/upstream"), "http");
        proxy.upstream_id = Some("missing-upstream".to_string());
        let config = GatewayConfig {
            proxies: vec![proxy],
            ..Default::default()
        };

        assert_single_rejecting_error(
            config,
            "Proxy \"dangling-upstream\" references non-existent upstream_id \"missing-upstream\"",
        );
    }

    #[test]
    fn rejecting_runtime_contract_includes_invalid_plugin_references() {
        let mut proxy = runtime_proxy("dangling-plugin", Some("/plugin"), "http");
        proxy.plugins = vec![PluginAssociation {
            plugin_config_id: "missing-plugin".to_string(),
        }];
        let config = GatewayConfig {
            proxies: vec![proxy],
            ..Default::default()
        };

        assert_single_rejecting_error(
            config,
            "Proxy \"dangling-plugin\" references non-existent plugin_config \"missing-plugin\"",
        );
    }

    #[test]
    fn rejecting_runtime_contract_includes_invalid_ip_restriction_shape() {
        let config = GatewayConfig {
            plugin_configs: vec![PluginConfig {
                labels: Default::default(),
                id: "broadened-ip-policy".to_string(),
                namespace: default_namespace(),
                plugin_name: "ip_restriction".to_string(),
                config: json!({
                    "alow": ["10.0.0.0/8"],
                    "deny": ["192.0.2.0/24"]
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            }],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "unknown configuration key(s): \"config.alow\"");
    }

    #[test]
    fn rejecting_runtime_contract_includes_invalid_geo_restriction_shape() {
        let config = GatewayConfig {
            plugin_configs: vec![PluginConfig {
                labels: Default::default(),
                id: "broadened-geo-policy".to_string(),
                namespace: default_namespace(),
                plugin_name: "geo_restriction".to_string(),
                config: json!({
                    "db_path": "/data/GeoLite2-Country.mmdb",
                    "allow_countries": null,
                    "on_lookup_failure": "deny"
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            }],
            ..Default::default()
        };

        assert_single_rejecting_error(
            config,
            "`allow_countries` must be an array of ISO country codes",
        );
    }

    #[test]
    fn rejecting_runtime_contract_includes_mesh_dispatch_upstream_references() {
        let config = GatewayConfig {
            plugin_configs: vec![PluginConfig {
                labels: Default::default(),
                id: "mesh-dispatch".to_string(),
                namespace: default_namespace(),
                plugin_name: "mesh_route_dispatch".to_string(),
                config: json!({
                    "rules": [{
                        "match": {"methods": ["GET"]},
                        "destination": {"upstream_id": "missing-mesh-upstream"}
                    }]
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            }],
            ..Default::default()
        };

        assert_single_rejecting_error(config, "upstream_id 'missing-mesh-upstream'");
    }

    #[test]
    fn collect_action_accumulates_errors() {
        let mut collected = vec!["existing".to_string()];

        handle_validation_errors(
            ValidationAction::Collect,
            vec!["first".to_string(), "second".to_string()],
            &mut collected,
        )
        .unwrap();

        assert_eq!(collected, vec!["existing", "first", "second"]);
    }

    #[test]
    fn warn_action_does_not_collect_or_fail() {
        let mut collected = vec!["existing".to_string()];

        handle_validation_errors(
            ValidationAction::Warn,
            vec!["warning".to_string()],
            &mut collected,
        )
        .unwrap();

        assert_eq!(collected, vec!["existing"]);
    }

    #[test]
    fn fatal_count_action_formats_error_count() {
        let mut collected = Vec::new();

        let err = handle_validation_errors(
            ValidationAction::FatalCount("Validation failed with {} errors"),
            vec!["a".to_string(), "b".to_string()],
            &mut collected,
        )
        .unwrap_err();

        assert_eq!(err.to_string(), "Validation failed with 2 errors");
        assert!(collected.is_empty());
    }

    #[test]
    fn empty_error_list_is_a_noop_for_all_actions() {
        let mut collected = vec!["existing".to_string()];

        handle_validation_errors(ValidationAction::Collect, Vec::new(), &mut collected).unwrap();
        handle_validation_errors(ValidationAction::Warn, Vec::new(), &mut collected).unwrap();
        handle_validation_errors(
            ValidationAction::FatalCount("unused {}"),
            Vec::new(),
            &mut collected,
        )
        .unwrap();
        assert_eq!(collected, vec!["existing"]);
    }

    #[test]
    fn collect_plugin_config_validation_keeps_optional_fail_open_errors() {
        let mut config = GatewayConfig {
            version: "1".to_string(),
            plugin_configs: vec![PluginConfig {
                labels: Default::default(),
                id: "bad-debugger".to_string(),
                namespace: default_namespace(),
                plugin_name: "transaction_debugger".to_string(),
                config: json!("bad-config"),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            }],
            ..Default::default()
        };

        let errors = ValidationPipeline::new(&mut config)
            .validate_plugin_configs(
                &crate::config::BackendEgressPolicy::unrestricted(),
                ValidationAction::Collect,
            )
            .run()
            .expect("collect validation should return accumulated errors");

        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("transaction_debugger"), "{errors:?}");
        assert!(errors[0].contains("bad-debugger"), "{errors:?}");
    }
}
