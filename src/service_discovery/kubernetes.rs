//! Kubernetes service discovery via EndpointSlice API.
//!
//! Polls the Kubernetes API server for EndpointSlice resources matching a
//! service name and converts lifecycle-eligible endpoints into upstream
//! targets. Eligibility matches the Kubernetes controller path: terminating
//! and explicitly non-serving endpoints are rejected, and omitted
//! `ready`/`serving` conditions follow Kubernetes tri-state defaults.
//!
//! Uses the gateway's shared `PluginHttpClient` (via its underlying
//! `reqwest::Client`) so that Kubernetes API calls inherit the gateway's
//! connection pool settings, DNS cache, trust store, and
//! `FERRUM_TLS_NO_VERIFY` setting.
//!
//! In-cluster, the API server certificate is issued by the cluster CA, which
//! no public root store contains. The gateway runtime therefore attaches the
//! mounted service-account CA (`ca.crt`) through
//! [`KubernetesDiscoverer::with_cluster_ca`]: discovery requests then verify
//! the API server against exactly that CA (as Kubernetes client libraries do
//! for in-cluster configuration), on one dedicated client shared by every
//! Kubernetes discoverer of the runtime that keeps the shared DNS resolver /
//! egress screen and the gateway CRLs. The shared plugin client and its trust
//! store are left unchanged for every other outbound call (issue #7612).

use crate::config::types::{KubernetesAddressType, UpstreamTarget};
use crate::dns::DnsCacheResolver;
use crate::plugins::PluginHttpClient;
use crate::plugins::utils::http_client::{DedicatedClientAlpn, DedicatedPluginClient};
use crate::util::endpointslice::{
    EndpointSliceEndpointEligibility, endpoint_slice_endpoint_eligibility,
};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use super::http_body::{DiscoveryBodyRole, collect_discovery_response_body};

/// Typed EndpointSliceList envelope.
///
/// `items` is required and must be a JSON array. A missing field, `null`, or
/// non-array value fails deserialization and is treated as a malformed
/// envelope — never as an authoritative empty snapshot. A valid empty list
/// (`{"items":[]}`) remains admissible and may withdraw targets.
#[derive(Debug, Deserialize)]
struct EndpointSliceListEnvelope {
    items: Vec<serde_json::Value>,
}

/// Standard in-cluster projected service-account token path.
pub const DEFAULT_SERVICE_ACCOUNT_TOKEN_PATH: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// Bound for each discovery-poll SA-token admission attempt, including waiting
/// for an earlier timed-out reader to leave the kernel. Matches DP/stock-xDS.
pub const K8S_SA_TOKEN_FILE_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Standard in-cluster service-account CA bundle path (the cluster CA that
/// issued the API server certificate).
pub const DEFAULT_SERVICE_ACCOUNT_CA_PATH: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

/// Upper bound on the service-account CA bundle: the credential-file reader's
/// maximum. `kube-root-ca.crt` is a few KiB even with a rotation overlap;
/// anything larger is refused.
const K8S_SA_CA_FILE_MAX_BYTES: usize = 64 * 1024;

/// Connect / whole-request bounds for the dedicated cluster-CA client. Match
/// the shared plugin client's defaults.
const K8S_API_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const K8S_API_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Idle-connection bounds for the dedicated client. Discovery is a low-rate
/// control-plane call shared by every Kubernetes upstream (and multiplexed
/// when the API server negotiates HTTP/2), so a small idle set is enough and
/// keeps an HTTP/1.1 API server from accumulating one socket per poller.
const K8S_API_MAX_IDLE_PER_HOST: usize = 4;
const K8S_API_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Same detached-reader fence as the token: a stalled CA mount read cannot
/// accumulate blocked OS threads across polls.
static K8S_SA_CA_FILE_READ_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn k8s_sa_ca_file_read_limit() -> Arc<Semaphore> {
    Arc::clone(K8S_SA_CA_FILE_READ_LIMIT.get_or_init(|| Arc::new(Semaphore::new(1))))
}

/// A timed-out mount read may keep its detached OS thread blocked. The permit
/// moves into that thread, so repeated discovery polls cannot accumulate more
/// blocked readers while the same credential source remains unavailable.
static K8S_SA_TOKEN_FILE_READ_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(crate) fn k8s_sa_token_file_read_limit() -> Arc<Semaphore> {
    Arc::clone(K8S_SA_TOKEN_FILE_READ_LIMIT.get_or_init(|| Arc::new(Semaphore::new(1))))
}

/// Characters that must be percent-encoded in a URL path segment (RFC 3986 §3.3).
const PATH_SEGMENT_ENCODE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'?')
    .add(b'[')
    .add(b']')
    .add(b'@')
    .add(b'{')
    .add(b'}')
    .add(b'<')
    .add(b'>')
    .add(b'^')
    .add(b'`')
    .add(b'|');

/// Characters that must be percent-encoded in a URL query parameter value.
const QUERY_VALUE_ENCODE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'=')
    .add(b'{')
    .add(b'}')
    .add(b'<')
    .add(b'>')
    .add(b'^')
    .add(b'`')
    .add(b'|');

/// Kubernetes service discoverer.
///
/// Polls EndpointSlice resources for the configured service and converts
/// lifecycle-eligible endpoints into `UpstreamTarget` entries. Uses a shared
/// `reqwest::Client` from the gateway's `PluginHttpClient` for connection
/// reuse and consistent TLS configuration.
pub struct KubernetesDiscoverer {
    client: reqwest::Client,
    namespace: String,
    service_name: String,
    port_name: Option<String>,
    label_selector: Option<String>,
    default_weight: u32,
    address_type: Option<KubernetesAddressType>,
    api_url_override: Option<String>,
    /// Override for the in-cluster SA token path (tests / fixtures).
    sa_token_path_override: Option<String>,
    /// In-cluster API server trust (the service-account CA). `None` keeps
    /// the shared plugin client and its trust store.
    cluster_ca: Option<Arc<KubernetesClusterCa>>,
}

/// Dedicated Kubernetes API client trusting the mounted cluster CA.
///
/// One instance is shared by every Kubernetes discoverer of a runtime, so all
/// pollers reuse one connection pool to the API server, as they did on the
/// shared plugin client. The CA file is re-read on every poll; the client is
/// rebuilt only when its bytes change, so a cluster CA rotation is picked up
/// without a restart.
pub struct KubernetesClusterCa {
    http_client: PluginHttpClient,
    ca_path: String,
    /// The PEM the current client trusts, and that client.
    current: std::sync::Mutex<Option<(String, DedicatedPluginClient)>>,
    /// The gateway's outbound CA bundle (`FERRUM_TLS_CA_BUNDLE_PATH`, any
    /// supported source form), loaded once on first use through the same
    /// material loader and size ceiling as the shared plugin client.
    gateway_ca: tokio::sync::OnceCell<String>,
    /// How many dedicated clients were built (tests).
    builds: std::sync::atomic::AtomicU64,
}

impl KubernetesClusterCa {
    /// Trust the cluster CA bundle at `ca_path` (normally
    /// [`DEFAULT_SERVICE_ACCOUNT_CA_PATH`]) on top of `http_client`'s
    /// resolver, egress screen, CRLs, and `FERRUM_TLS_NO_VERIFY` setting.
    pub fn new(http_client: PluginHttpClient, ca_path: String) -> Arc<Self> {
        Arc::new(Self {
            http_client,
            ca_path,
            current: std::sync::Mutex::new(None),
            gateway_ca: tokio::sync::OnceCell::new(),
            builds: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Number of dedicated API clients built so far.
    #[doc(hidden)]
    pub fn client_builds_for_tests(&self) -> u64 {
        self.builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The operator's outbound CA bundle, when one is configured.
    ///
    /// Loaded once (as the shared plugin client loads it once) on a blocking
    /// worker; concurrent pollers wait on the same load instead of starting
    /// their own, and a failed load is retried on the next poll.
    async fn gateway_ca_bundle(&self) -> Result<Option<&str>, anyhow::Error> {
        use crate::tls::source::{CertSource, MaterialKind, load_material_blocking};

        let Some(source) = self.http_client.tls_ca_bundle_path() else {
            return Ok(None);
        };
        let source = source.to_string();
        let bundle = self
            .gateway_ca
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || {
                    let source = CertSource::parse(source, MaterialKind::CaBundle);
                    let material = load_material_blocking(&source, MaterialKind::CaBundle)
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "failed to load the gateway CA bundle ({})",
                                error.failure_class()
                            )
                        })?;
                    String::from_utf8(material.bytes.expose_secret().to_vec())
                        .map_err(|_| anyhow::anyhow!("gateway CA bundle is not PEM text"))
                })
                .await
                .map_err(|_| anyhow::anyhow!("gateway CA bundle loader unavailable"))?
            })
            .await?;
        Ok(Some(bundle.as_str()))
    }

    /// The client for this poll, or `None` to keep the shared plugin client
    /// (verification disabled gateway-wide, or no CA file mounted).
    async fn client(&self) -> Result<Option<reqwest::Client>, anyhow::Error> {
        if self.http_client.tls_no_verify() {
            return Ok(None);
        }
        let Some(cluster_ca) = read_cluster_ca(&self.ca_path).await? else {
            return Ok(None);
        };
        // The operator's `FERRUM_TLS_CA_BUNDLE_PATH` stays trusted alongside
        // the cluster CA: before the cluster CA was honoured it was the only
        // trust discovery had, and an API endpoint it already verified must
        // not stop verifying.
        //
        // The mounted CA is admitted on its own first, so a valid gateway
        // bundle can never mask an empty or invalid `ca.crt`.
        cluster_ca_certificates(&cluster_ca)?;
        let pem = match self.gateway_ca_bundle().await? {
            Some(gateway_ca) => format!("{cluster_ca}\n{gateway_ca}"),
            None => cluster_ca,
        };

        let mut current = self
            .current
            .lock()
            .map_err(|_| anyhow::anyhow!("Kubernetes API client state unavailable"))?;
        let client = match current.as_ref() {
            Some((trusted, client)) if *trusted == pem => client.clone(),
            _ => {
                let client = build_cluster_ca_client(&self.http_client, &pem)?;
                self.builds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                *current = Some((pem, client.clone()));
                client
            }
        };
        drop(current);
        client
            .current()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("Kubernetes API client unavailable"))
    }
}

impl KubernetesDiscoverer {
    pub fn new(
        client: reqwest::Client,
        namespace: String,
        service_name: String,
        port_name: Option<String>,
        label_selector: Option<String>,
        default_weight: u32,
    ) -> Self {
        Self {
            client,
            namespace,
            service_name,
            port_name,
            label_selector,
            default_weight,
            address_type: None,
            api_url_override: None,
            sa_token_path_override: None,
            cluster_ca: None,
        }
    }

    /// Verify the Kubernetes API server against the cluster CA held by
    /// `trust` (see [`KubernetesClusterCa`]).
    ///
    /// Requests then use a dedicated client that trusts exactly that CA bundle,
    /// the way Kubernetes client libraries treat in-cluster configuration, while
    /// keeping the shared client's DNS resolver (and with it the
    /// `FERRUM_BACKEND_ALLOW_IPS` egress screen), no-proxy and no-redirect
    /// policy, and the gateway CRLs when they are enforced. When the gateway
    /// disables verification (`FERRUM_TLS_NO_VERIFY`) or the CA file is absent
    /// (no service-account mount), the shared client is used as before. An
    /// existing but unreadable or invalid CA file fails the poll closed and
    /// keeps the last-known targets.
    pub fn with_cluster_ca(mut self, trust: Arc<KubernetesClusterCa>) -> Self {
        self.cluster_ca = Some(trust);
        self
    }

    /// Select one family, or automatically prefer IPv4 over IPv6 per snapshot.
    pub fn with_address_type(mut self, address_type: Option<KubernetesAddressType>) -> Self {
        self.address_type = address_type;
        self
    }

    /// Create a new discoverer with a custom API base URL (for testing).
    pub fn with_api_url(mut self, url: String) -> Self {
        self.api_url_override = Some(url);
        self
    }

    /// Override the service-account token path (for testing projected rotation
    /// and fail-closed credential boundaries without touching the host path).
    pub fn with_sa_token_path(mut self, path: String) -> Self {
        self.sa_token_path_override = Some(path);
        self
    }

    fn sa_token_path(&self) -> &str {
        self.sa_token_path_override
            .as_deref()
            .unwrap_or(DEFAULT_SERVICE_ACCOUNT_TOKEN_PATH)
    }

    /// Build the Kubernetes API URL for listing EndpointSlices.
    ///
    /// Uses the standard in-cluster environment variables (`KUBERNETES_SERVICE_HOST`,
    /// `KUBERNETES_SERVICE_PORT`) when available, otherwise falls back to
    /// `https://kubernetes.default.svc`.
    fn api_url(&self) -> String {
        let base = if let Some(ref override_url) = self.api_url_override {
            override_url.clone()
        } else {
            match (
                std::env::var("KUBERNETES_SERVICE_HOST"),
                std::env::var("KUBERNETES_SERVICE_PORT"),
            ) {
                (Ok(host), Ok(port)) => {
                    if host.contains(':') {
                        // IPv6 address needs brackets
                        format!("https://[{}]:{}", host, port)
                    } else {
                        format!("https://{}:{}", host, port)
                    }
                }
                _ => "https://kubernetes.default.svc".to_string(),
            }
        };

        let encoded_ns = utf8_percent_encode(&self.namespace, PATH_SEGMENT_ENCODE).to_string();
        let mut url = format!(
            "{}/apis/discovery.k8s.io/v1/namespaces/{}/endpointslices",
            base, encoded_ns
        );

        // Build label selector: always filter by service name.
        // The service name is embedded as a label selector value — encode only
        // the value portion, not the key or operators.
        let mut selectors = vec![format!("kubernetes.io/service-name={}", self.service_name)];
        if let Some(ref extra) = self.label_selector {
            selectors.push(extra.clone());
        }
        // Encode the entire labelSelector query value (commas, equals, slashes
        // are valid within a Kubernetes label selector and the K8s API expects
        // them unescaped, so we only encode characters unsafe in query values).
        let joined = selectors.join(",");
        let encoded_selector = utf8_percent_encode(&joined, QUERY_VALUE_ENCODE).to_string();
        url.push_str(&format!("?labelSelector={}", encoded_selector));

        url
    }

    /// The client for this poll: the dedicated cluster-CA client when
    /// [`Self::with_cluster_ca`] applies, otherwise the shared plugin client.
    async fn api_client(&self) -> Result<reqwest::Client, anyhow::Error> {
        match self.cluster_ca.as_ref() {
            Some(trust) => Ok(trust.client().await?.unwrap_or_else(|| self.client.clone())),
            None => Ok(self.client.clone()),
        }
    }

    /// Resolve the discovery bearer credential for this poll.
    ///
    /// Re-reads on every call so Kubernetes projected-token symlink rotation is
    /// visible without restart. Open/read run on a detached OS thread through
    /// the shared 64 KiB regular-file credential boundary. `Ok(None)` means the
    /// configured pathname is genuinely absent
    /// ([`crate::secrets::credential_file::CredentialFileError::PathNotFound`]);
    /// every other failure — including a broken projected symlink — fails
    /// closed before the Kubernetes API request.
    async fn read_sa_token(path: &str) -> Result<Option<String>, anyhow::Error> {
        use crate::secrets::credential_file::{
            CredentialFileError, CredentialTrim, DEFAULT_CREDENTIAL_FILE_MAX_BYTES,
            read_credential_file_detached_guarded,
        };

        let read = async {
            let permit = k8s_sa_token_file_read_limit()
                .acquire_owned()
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "failed to read Kubernetes service-account token: reader unavailable"
                    )
                })?;
            match read_credential_file_detached_guarded(
                path,
                DEFAULT_CREDENTIAL_FILE_MAX_BYTES,
                CredentialTrim::Ends,
                "ferrum-k8s-sa-token",
                permit,
            )
            .await
            {
                Ok(token) => Ok(Some(token)),
                Err(CredentialFileError::PathNotFound) => Ok(None),
                Err(error) => Err(map_sa_token_error(error)),
            }
        };

        match tokio::time::timeout(K8S_SA_TOKEN_FILE_READ_TIMEOUT, read).await {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "failed to read Kubernetes service-account token: timed out after {}s",
                K8S_SA_TOKEN_FILE_READ_TIMEOUT.as_secs()
            )),
        }
    }

    /// Extract the matching port from an EndpointSlice item.
    ///
    /// Returns `None` when the named/first port is absent or outside
    /// `1..=u16::MAX` (checked admission; never wraps).
    #[cfg(test)]
    fn extract_port(&self, item: &serde_json::Value) -> Option<u16> {
        match self.classify_port(item) {
            EndpointSlicePortAdmission::Admitted(port) => Some(port),
            EndpointSlicePortAdmission::Missing | EndpointSlicePortAdmission::Invalid => None,
        }
    }

    /// Classify the selected EndpointSlice port for structured skip tallies.
    ///
    /// Distinguishes a missing/unmatched port from an explicitly present value
    /// outside `1..=u16::MAX` so out-of-range integers are not conflated with
    /// absent fields. Never wraps. Aligns with the Kubernetes controller
    /// EndpointSlice port filter (`nonzero && <= u16::MAX`).
    fn classify_port(&self, item: &serde_json::Value) -> EndpointSlicePortAdmission {
        let Some(ports) = item.get("ports").and_then(|v| v.as_array()) else {
            return EndpointSlicePortAdmission::Missing;
        };

        let selected = if let Some(ref port_name) = self.port_name {
            ports
                .iter()
                .find(|port| port.get("name").and_then(|n| n.as_str()).unwrap_or("") == port_name)
        } else {
            ports.first()
        };

        let Some(port_obj) = selected else {
            return EndpointSlicePortAdmission::Missing;
        };

        match port_obj.get("port") {
            None => EndpointSlicePortAdmission::Missing,
            Some(value) => match value.as_u64() {
                None => EndpointSlicePortAdmission::Invalid,
                Some(raw) => match super::admit_registry_port(raw) {
                    Some(port) => EndpointSlicePortAdmission::Admitted(port),
                    None => EndpointSlicePortAdmission::Invalid,
                },
            },
        }
    }
}

/// Result of selecting and admitting one EndpointSlice port field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointSlicePortAdmission {
    Admitted(u16),
    Missing,
    Invalid,
}

fn map_sa_token_error(
    error: crate::secrets::credential_file::CredentialFileError,
) -> anyhow::Error {
    // CredentialFileError display never includes the source path or value.
    anyhow::anyhow!("failed to read Kubernetes service-account token: {error}")
}

/// Read the cluster CA bundle for this poll. `Ok(None)` only when the
/// pathname is genuinely absent; every other failure fails the poll closed.
async fn read_cluster_ca(path: &str) -> Result<Option<String>, anyhow::Error> {
    use crate::secrets::credential_file::{
        CredentialFileError, CredentialTrim, read_credential_file_detached_guarded,
    };

    let read = async {
        let permit = k8s_sa_ca_file_read_limit()
            .acquire_owned()
            .await
            .map_err(|_| {
                anyhow::anyhow!("failed to read Kubernetes service-account CA: reader unavailable")
            })?;
        match read_credential_file_detached_guarded(
            path,
            K8S_SA_CA_FILE_MAX_BYTES,
            CredentialTrim::Ends,
            "ferrum-k8s-sa-ca",
            permit,
        )
        .await
        {
            Ok(pem) => Ok(Some(pem)),
            Err(CredentialFileError::PathNotFound) => Ok(None),
            // CredentialFileError display never includes the path or value.
            Err(error) => Err(anyhow::anyhow!(
                "failed to read Kubernetes service-account CA: {error}"
            )),
        }
    };

    match tokio::time::timeout(K8S_SA_TOKEN_FILE_READ_TIMEOUT, read).await {
        Ok(result) => result,
        Err(_) => Err(anyhow::anyhow!(
            "failed to read Kubernetes service-account CA: timed out after {}s",
            K8S_SA_TOKEN_FILE_READ_TIMEOUT.as_secs()
        )),
    }
}

/// Admit a CA bundle through the gateway's one PEM certificate admission
/// boundary: record and size limits, malformed records, and (when FIPS is
/// enforced) the approved key strength of every certificate, trust anchors
/// included. The display source is fixed, never the mount path.
fn cluster_ca_certificates(
    pem: &str,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, anyhow::Error> {
    crate::tls::parse_pem_certificate_bundle(
        pem.as_bytes(),
        "Kubernetes service-account CA",
        "service-account ca.crt",
    )
    .map_err(|error| anyhow::anyhow!("Kubernetes service-account CA rejected: {error}"))
}

/// Build the dedicated API client that trusts exactly the CA bundle `pem`
/// (the cluster CA, plus the gateway CA bundle when one is configured).
fn build_cluster_ca_client(
    http_client: &PluginHttpClient,
    pem: &str,
) -> Result<DedicatedPluginClient, anyhow::Error> {
    let certificates = cluster_ca_certificates(pem)?
        .iter()
        .map(|certificate| reqwest::Certificate::from_der(certificate.as_ref()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("Kubernetes service-account CA rejected"))?;
    let dns_cache = http_client.dns_cache().cloned();
    http_client
        .dedicated_client(
            true,
            Some(pem.as_bytes()),
            None,
            DedicatedClientAlpn::Negotiated,
            move |crl_tls| {
                // Same no-proxy / no-redirect invariants and DNS resolver
                // (egress screen) as the shared plugin client.
                let mut builder = reqwest::Client::builder()
                    .no_proxy()
                    .connect_timeout(K8S_API_CONNECT_TIMEOUT)
                    .timeout(K8S_API_REQUEST_TIMEOUT)
                    .pool_max_idle_per_host(K8S_API_MAX_IDLE_PER_HOST)
                    .pool_idle_timeout(K8S_API_POOL_IDLE_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none());
                if let Some(dns_cache) = dns_cache.clone() {
                    builder = builder.dns_resolver(Arc::new(DnsCacheResolver::new(dns_cache)));
                }
                builder = match crl_tls {
                    Some(tls) => builder.use_preconfigured_tls(tls),
                    None => builder.tls_certs_only(certificates.clone()),
                };
                builder
                    .build()
                    .map_err(|_| "failed to build Kubernetes API client".to_string())
            },
        )
        .map_err(|error| anyhow::anyhow!("Kubernetes service-account CA: {error}"))
}

/// Describe a failed API request with its full cause chain (for example the
/// certificate verification failure) and without the request URL.
fn describe_api_transport_error(error: reqwest::Error) -> anyhow::Error {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    anyhow::anyhow!("Kubernetes API request failed: {message}")
}

#[async_trait::async_trait]
impl super::ServiceDiscoverer for KubernetesDiscoverer {
    async fn discover(&self) -> Result<super::DiscoverySnapshot, anyhow::Error> {
        let url = self.api_url();

        let client = self.api_client().await?;
        let mut request = client.get(&url);

        // Add bearer token auth (re-read each poll — projected tokens rotate).
        // Only genuine pathname absence (`CredentialFileError::PathNotFound`)
        // may fall back to KUBE_TOKEN; an existing-but-invalid source
        // (oversized, empty, invalid UTF-8, broken projected symlink, stall)
        // fails closed here before the Kubernetes API request, preserving
        // last-admitted targets.
        match Self::read_sa_token(self.sa_token_path()).await? {
            Some(token) => {
                request = request.bearer_auth(token);
            }
            None => {
                if let Ok(kubeconfig_token) = std::env::var("KUBE_TOKEN") {
                    request = request.bearer_auth(kubeconfig_token);
                }
            }
        }

        let response = request.send().await.map_err(describe_api_transport_error)?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            // Bound and discard the error body. Never log or surface body
            // bytes, credentials, or URLs — fixed status diagnostics only.
            let _ = collect_discovery_response_body(response, DiscoveryBodyRole::Error).await;
            anyhow::bail!("Kubernetes API returned status {status}");
        }

        let body_bytes = collect_discovery_response_body(response, DiscoveryBodyRole::Success)
            .await
            .map_err(|e| e.as_anyhow("Kubernetes"))?;
        let envelope: EndpointSliceListEnvelope =
            match serde_json::from_slice(body_bytes.as_slice()) {
                Ok(envelope) => envelope,
                Err(_) => {
                    crate::plugins::prometheus_metrics::global_registry()
                        .record_service_discovery_malformed_envelope();
                    warn!(
                        reason = "malformed_envelope",
                        "Kubernetes discovery: EndpointSliceList envelope rejected"
                    );
                    anyhow::bail!("Kubernetes API returned malformed EndpointSliceList envelope");
                }
            };
        // Release the shared body-budget permit before target construction.
        drop(body_bytes);

        let mut targets = Vec::new();
        let mut slices = 0usize;
        let mut missing_port = 0usize;
        let mut invalid_port = 0usize;
        let mut missing_endpoints = 0usize;
        let mut not_ready = 0usize;
        let mut terminating = 0usize;
        let mut non_serving = 0usize;
        let mut missing_addresses = 0usize;
        let mut non_string_addresses = 0usize;
        let mut invalid_address_type = 0usize;
        let mut invalid_addresses = 0usize;

        for item in &envelope.items {
            slices += 1;
            let family = match item.get("addressType").and_then(|value| value.as_str()) {
                Some("IPv4") => KubernetesAddressType::Ipv4,
                Some("IPv6") => KubernetesAddressType::Ipv6,
                _ => {
                    invalid_address_type += 1;
                    continue;
                }
            };
            if self.address_type.is_some_and(|selected| selected != family) {
                continue;
            }
            // Extract ports with checked admission (no wrap on out-of-range).
            let port = match self.classify_port(item) {
                EndpointSlicePortAdmission::Admitted(port) => Some(port),
                EndpointSlicePortAdmission::Missing => {
                    missing_port += 1;
                    None
                }
                EndpointSlicePortAdmission::Invalid => {
                    invalid_port += 1;
                    None
                }
            };

            // Extract endpoints
            if let Some(endpoints) = item.get("endpoints").and_then(|v| v.as_array()) {
                for endpoint in endpoints {
                    // Eligibility is decided once per snapshot ingest so the
                    // published LB target set never consults conditions on
                    // the request path.
                    match endpoint_slice_endpoint_eligibility(endpoint) {
                        EndpointSliceEndpointEligibility::Eligible => {}
                        EndpointSliceEndpointEligibility::Terminating => {
                            terminating += 1;
                            continue;
                        }
                        EndpointSliceEndpointEligibility::NotReady => {
                            not_ready += 1;
                            continue;
                        }
                        EndpointSliceEndpointEligibility::NotServing => {
                            non_serving += 1;
                            continue;
                        }
                    }

                    if let Some(addresses) = endpoint.get("addresses").and_then(|v| v.as_array()) {
                        if addresses.is_empty() {
                            missing_addresses += 1;
                        }
                        for addr in addresses {
                            match (addr.as_str(), port) {
                                (Some(address), Some(port)) => {
                                    let Ok(ip) = address.parse::<IpAddr>() else {
                                        invalid_addresses += 1;
                                        continue;
                                    };
                                    let matches_family = matches!(
                                        (family, ip),
                                        (KubernetesAddressType::Ipv4, IpAddr::V4(_))
                                            | (KubernetesAddressType::Ipv6, IpAddr::V6(_))
                                    );
                                    // Mapped IPv4 literals do not form a separate
                                    // IPv6 family and must not bypass family selection.
                                    if !matches_family
                                        || ip.is_ipv6() && ip.to_canonical().is_ipv4()
                                    {
                                        invalid_addresses += 1;
                                        continue;
                                    }
                                    targets.push(UpstreamTarget {
                                        host: ip.to_string(),
                                        port,
                                        service_port_policy_key: None,
                                        weight: self.default_weight,
                                        tags: HashMap::new(),
                                        locality: None,
                                        path: None,
                                    });
                                }
                                (None, _) => non_string_addresses += 1,
                                (Some(_), None) => {}
                            }
                        }
                    } else {
                        missing_addresses += 1;
                    }
                }
            } else {
                missing_endpoints += 1;
            }
        }

        // Choose one family for the entire Service snapshot, so dual-stack
        // pods and endpoints without targetRef cannot gain extra traffic share.
        // A single-family IPv6 Service remains usable with the default setting.
        if self.address_type.is_none() && targets.iter().any(|target| !target.host.contains(':')) {
            targets.retain(|target| !target.host.contains(':'));
        }

        debug!(
            "Kubernetes discovery: found {} targets for {}/{}",
            targets.len(),
            self.namespace,
            self.service_name
        );
        if targets.is_empty() && slices > 0 {
            warn!(
                namespace = %self.namespace,
                service = %self.service_name,
                slices,
                missing_port,
                invalid_port,
                missing_endpoints,
                not_ready,
                terminating,
                non_serving,
                missing_addresses,
                non_string_addresses,
                invalid_address_type,
                invalid_addresses,
                "Kubernetes discovery produced zero valid targets from EndpointSlice payload"
            );
        }

        Ok(super::DiscoverySnapshot::from_targets(targets))
    }

    fn provider_name(&self) -> &str {
        "kubernetes"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_discoverer(
        namespace: &str,
        service_name: &str,
        port_name: Option<&str>,
        label_selector: Option<&str>,
    ) -> KubernetesDiscoverer {
        KubernetesDiscoverer {
            client: reqwest::Client::new(),
            namespace: namespace.to_string(),
            service_name: service_name.to_string(),
            port_name: port_name.map(|s| s.to_string()),
            label_selector: label_selector.map(|s| s.to_string()),
            default_weight: 1,
            address_type: None,
            api_url_override: Some("https://k8s-api:6443".to_string()),
            sa_token_path_override: None,
            cluster_ca: None,
        }
    }

    #[test]
    fn api_url_with_override() {
        let d = make_discoverer("default", "my-svc", None, None);
        let url = d.api_url();
        assert!(url.starts_with(
            "https://k8s-api:6443/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
        ));
        // The `=` in the label selector value is percent-encoded by QUERY_VALUE_ENCODE
        assert!(url.contains("labelSelector=kubernetes.io/service-name%3Dmy-svc"));
    }

    #[test]
    fn api_url_encodes_namespace_with_special_chars() {
        let d = make_discoverer("my namespace", "svc", None, None);
        let url = d.api_url();
        assert!(url.contains("/namespaces/my%20namespace/"));
    }

    #[test]
    fn api_url_includes_extra_label_selector() {
        let d = make_discoverer("prod", "api", None, Some("env=production"));
        let url = d.api_url();
        // Both selectors are comma-joined then encoded as a single query value
        // The `=` and `,` in selectors get encoded
        assert!(url.contains("labelSelector="));
        assert!(url.contains("kubernetes.io/service-name%3Dapi"));
        assert!(url.contains("env%3Dproduction"));
    }

    #[test]
    fn api_url_default_fallback_without_env_vars() {
        // Without KUBERNETES_SERVICE_HOST/PORT env vars and without override,
        // should fall back to https://kubernetes.default.svc
        let d = KubernetesDiscoverer {
            client: reqwest::Client::new(),
            namespace: "default".to_string(),
            service_name: "test".to_string(),
            port_name: None,
            label_selector: None,
            default_weight: 1,
            address_type: None,
            api_url_override: None, // No override
            sa_token_path_override: None,
            cluster_ca: None,
        };
        let url = d.api_url();
        // May use env vars if set in the test environment, or fallback
        // Just verify it produces a valid URL structure
        assert!(url.contains("/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"));
    }

    #[test]
    fn extract_port_with_named_port() {
        let d = make_discoverer("default", "svc", Some("http"), None);
        let item = serde_json::json!({
            "ports": [
                {"name": "grpc", "port": 9090},
                {"name": "http", "port": 8080}
            ]
        });
        assert_eq!(d.extract_port(&item), Some(8080));
    }

    #[test]
    fn extract_port_with_named_port_not_found() {
        let d = make_discoverer("default", "svc", Some("metrics"), None);
        let item = serde_json::json!({
            "ports": [
                {"name": "http", "port": 8080}
            ]
        });
        assert_eq!(d.extract_port(&item), None);
    }

    #[test]
    fn extract_port_no_name_uses_first() {
        let d = make_discoverer("default", "svc", None, None);
        let item = serde_json::json!({
            "ports": [
                {"name": "grpc", "port": 9090},
                {"name": "http", "port": 8080}
            ]
        });
        assert_eq!(d.extract_port(&item), Some(9090)); // First port
    }

    #[test]
    fn extract_port_empty_ports_array() {
        let d = make_discoverer("default", "svc", None, None);
        let item = serde_json::json!({"ports": []});
        assert_eq!(d.extract_port(&item), None);
    }

    #[test]
    fn extract_port_no_ports_key() {
        let d = make_discoverer("default", "svc", None, None);
        let item = serde_json::json!({"endpoints": []});
        assert_eq!(d.extract_port(&item), None);
    }

    #[test]
    fn extract_port_name_without_name_field_in_port() {
        let d = make_discoverer("default", "svc", Some("http"), None);
        let item = serde_json::json!({
            "ports": [{"port": 8080}]  // No "name" field
        });
        // Name defaults to "" which != "http", so should return None
        assert_eq!(d.extract_port(&item), None);
    }
}
