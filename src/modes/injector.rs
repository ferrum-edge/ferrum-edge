//! Kubernetes sidecar-injector mode (Layer 8).
//!
//! The serving path is a narrow AdmissionReview webhook. It only produces JSON
//! patches; all mesh runtime work remains in `FERRUM_MODE=mesh`.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::capture::{
    CaptureConfig, CaptureMode, DEFAULT_PROXY_UID, DEFAULT_SIDECAR_INCLUDE_CIDRS,
    FERRUM_INCLUDE_OUTBOUND_PORTS_ANNOTATION, ISTIO_INCLUDE_OUTBOUND_PORTS_ANNOTATION,
    IncludeOutboundPorts, Ip6TablesMode, IptablesPlan, UdpCaptureSettings,
    include_outbound_ports_from_annotations, udp_capture_settings_from_env, validate_cidr_list,
};
use crate::config::EnvConfig;
use crate::config::conf_file::resolve_ferrum_var;
use crate::identity::spiffe::TrustDomain;
use crate::modes::mesh::app_probe::{
    APP_PROBE_PORT_ENV, APP_PROBES_ENV, AppProbeGrpc, AppProbeHeader, AppProbeHttpGet,
    AppProbeScheme, AppProbeSpec, AppProbeTcpSocket, DEFAULT_APP_PROBE_PORT,
    DEFAULT_PROBE_TIMEOUT_SECONDS, app_probe_key, app_probe_path, validate_probe_container_name,
};
use crate::modes::mesh::workload_ports::{
    WORKLOAD_PORTS_ENV, format_workload_ports, parse_workload_ports,
};
use crate::tls::{self, TlsPolicy};
use crate::util::body_limit::is_length_limit_error;
use crate::util::mesh_enrollment::{
    inject_annotation_blocks_injection, inject_annotation_is_unrecognized,
    inject_annotation_opts_in, mesh_label_blocks_injection, mesh_label_is_unrecognized,
    mesh_label_opts_in,
};

const DEFAULT_INJECTOR_LISTEN_ADDR: &str = "0.0.0.0:9443";
const DEFAULT_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB: usize = 4;
const MAX_INJECTOR_ADMISSION_REVIEW_BODY_SIZE_MIB: usize = 64;
const MIB_BYTES: usize = 1024 * 1024;
/// Helm chart default repository (`charts/*/values.yaml` `image.repository`).
const DEFAULT_SIDECAR_IMAGE_REPOSITORY: &str = "ferrumedge/ferrum-edge";
/// Build-pinned sidecar image. The tag spelling matches the `v*` release tag
/// published by `.github/workflows/release.yml` (`TAG_NAME`), never `latest`.
const DEFAULT_SIDECAR_IMAGE: &str = concat!("ferrumedge/ferrum-edge:v", env!("CARGO_PKG_VERSION"));
const DEFAULT_INJECTOR_TRUST_DOMAIN: &str = "cluster.local";
const ISTIO_EXCLUDE_OUTBOUND_PORTS_ANNOTATION: &str =
    "traffic.sidecar.istio.io/excludeOutboundPorts";
const FERRUM_EXCLUDE_OUTBOUND_PORTS_ANNOTATION: &str = "ferrum.io/excludeOutboundPorts";
const ISTIO_EXCLUDE_INBOUND_PORTS_ANNOTATION: &str = "traffic.sidecar.istio.io/excludeInboundPorts";
const FERRUM_EXCLUDE_INBOUND_PORTS_ANNOTATION: &str = "ferrum.io/excludeInboundPorts";
const ISTIO_EXCLUDE_OUTBOUND_IP_RANGES_ANNOTATION: &str =
    "traffic.sidecar.istio.io/excludeOutboundIPRanges";
const ISTIO_INCLUDE_OUTBOUND_IP_RANGES_ANNOTATION: &str =
    "traffic.sidecar.istio.io/includeOutboundIPRanges";
const DEFAULT_SIDECAR_CPU_REQUEST: &str = "25m";
const DEFAULT_SIDECAR_MEMORY_REQUEST: &str = "64Mi";
const DEFAULT_SIDECAR_CPU_LIMIT: &str = "250m";
const DEFAULT_SIDECAR_MEMORY_LIMIT: &str = "256Mi";
const DEFAULT_INIT_CPU_REQUEST: &str = "10m";
const DEFAULT_INIT_MEMORY_REQUEST: &str = "32Mi";
const DEFAULT_INIT_CPU_LIMIT: &str = "100m";
const DEFAULT_INIT_MEMORY_LIMIT: &str = "128Mi";
const SIDECAR_ENV_KEYS: &[&str] = &[
    "FERRUM_DP_CP_GRPC_URLS",
    "FERRUM_CP_DP_GRPC_JWT_ISSUER",
    "FERRUM_DP_GRPC_TLS_CA_CERT_PATH",
    "FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH",
    "FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH",
    "FERRUM_MESH_CONFIG_PROTOCOL",
    // Issue #7635: the opt-in mesh exporter follows the chart setting into
    // injected sidecars.
    "FERRUM_MESH_PROMETHEUS_METRICS_ENABLED",
    // The generated RequestAuthentication plugin has no field for this, and a
    // sidecar's memory limit may be too small for the default.
    "FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES",
    // A sidecar has to read Service host names with the control plane's
    // cluster domain, and nothing else in its configuration carries it.
    "FERRUM_MESH_CLUSTER_DOMAIN",
];
const SIDECAR_CONTAINER_NAME: &str = "ferrum-edge";
const INIT_CONTAINER_NAME: &str = "ferrum-edge-init";
const NATIVE_SIDECAR_PATCH_PATH: &str = "/spec/initContainers/0";
const IPTABLES_INIT_PATCH_PATH: &str = "/spec/initContainers/1";
const SIDECAR_HEALTH_BINARY: &str = "/app/ferrum-edge";
const SIDECAR_HEALTH_ADMIN_PORT: &str = "9000";
/// The injected sidecar's admin listener port (`FERRUM_ADMIN_HTTP_PORT`'s
/// default). Issue #8057: an opted-in Prometheus scrape reaches `/metrics` here.
const SIDECAR_ADMIN_PORT: u16 = 9000;
/// The loopback address the sidecar exec health probes dial by default.
const SIDECAR_PROBE_LOOPBACK_HOST: &str = "127.0.0.1";
/// The named container port a Sidecar PodMonitor scrapes (issue #8057).
pub const SIDECAR_METRICS_PORT_NAME: &str = "ferrum-admin";
/// Pod label the injector stamps on a pod whose sidecar it opened for scraping
/// (issue #8057). Its value names the injector's owner, so a PodMonitor selects
/// only the pods its own release opened.
pub const SIDECAR_METRICS_LABEL: &str = "ferrum.io/sidecar-metrics";
/// The [`SIDECAR_METRICS_LABEL`] value when `FERRUM_INJECTOR_SIDECAR_METRICS_OWNER`
/// is unset.
pub const DEFAULT_SIDECAR_METRICS_OWNER: &str = "ferrum-mesh";
const SIDECAR_STARTUP_PROBE_PERIOD_SECONDS: u64 = 2;
const SIDECAR_STARTUP_PROBE_FAILURE_THRESHOLD: u64 = 150;
const SIDECAR_READINESS_PROBE_PERIOD_SECONDS: u64 = 5;
const SIDECAR_READINESS_PROBE_FAILURE_THRESHOLD: u64 = 3;
const CONTAINER_PROBE_FIELDS: [&str; 3] = ["startupProbe", "readinessProbe", "livenessProbe"];
/// Container lists whose probes are rewritten (issue #4533).
///
/// `spec.ephemeralContainers` is deliberately absent: the Kubernetes API
/// forbids probes on an ephemeral container, so there is nothing there to
/// rewrite, and an ephemeral container is added through a subresource the
/// injector's `CREATE` webhook never sees.
const APP_PROBE_CONTAINER_LIST_POINTERS: [&str; 2] = ["/spec/containers", "/spec/initContainers"];
/// Ferrum-native opt-out from the kubelet application-probe rewrite.
const FERRUM_REWRITE_APP_PROBES_ANNOTATION: &str = "ferrum.io/rewriteAppProbes";
/// Istio-compatible spelling of the same opt-out.
const ISTIO_REWRITE_APP_PROBES_ANNOTATION: &str = "sidecar.istio.io/rewriteAppHTTPProbers";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKeyRef {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerResourceConfig {
    pub cpu_request: String,
    pub memory_request: String,
    pub cpu_limit: String,
    pub memory_limit: String,
}

impl ContainerResourceConfig {
    fn new(
        cpu_request: impl Into<String>,
        memory_request: impl Into<String>,
        cpu_limit: impl Into<String>,
        memory_limit: impl Into<String>,
    ) -> Self {
        Self {
            cpu_request: cpu_request.into(),
            memory_request: memory_request.into(),
            cpu_limit: cpu_limit.into(),
            memory_limit: memory_limit.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectorConfig {
    pub listen_addr: SocketAddr,
    pub namespace: String,
    pub sidecar_image: String,
    pub sidecar_env: Vec<(String, String)>,
    pub jwt_secret_ref: Option<SecretKeyRef>,
    /// Where the injected sidecar's `FERRUM_CP_DP_GRPC_JWT_KEY_ID` comes from
    /// (issue #7860). A trust-bundle (multi-namespace) control plane refuses a
    /// `kid`-less bearer, so without it an injected sidecar never subscribes.
    pub jwt_key_id: Option<JwtKeyIdSource>,
    /// SPIRE Agent Workload API socket mounted into the injected sidecar
    /// (issue #7860). When set, the sidecar runs `FERRUM_MESH_CA_BACKEND=spire_agent`
    /// and fetches its X.509-SVID for the injected `FERRUM_MESH_WORKLOAD_SPIFFE_ID`.
    /// When unset, the sidecar has no identity source unless one is supplied
    /// some other way, and mesh startup refuses to run identity-less.
    pub spire_agent_socket: Option<SpireAgentSocketConfig>,
    pub sidecar_resources: ContainerResourceConfig,
    pub init_resources: ContainerResourceConfig,
    pub require_annotation: bool,
    pub capture_mode: CaptureMode,
    pub proxy_uid: Option<u32>,
    pub exclude_outbound_ports: Vec<u16>,
    /// TCP destination ports excluded from inbound iptables capture. Mirrors
    /// Istio's `excludeInboundPorts`. Each listed port emits a `RETURN` rule
    /// inserted BEFORE the inbound REDIRECT so the proxy never sees that port.
    pub exclude_inbound_ports: Vec<u16>,
    /// CIDRs included for outbound iptables capture. Per Istio semantics,
    /// pod annotation `includeOutboundIPRanges` REPLACES this value when set.
    pub include_outbound_cidrs: Vec<String>,
    /// CIDRs excluded from outbound iptables capture. Per Istio semantics,
    /// pod annotation `excludeOutboundIPRanges` APPENDS to this value.
    pub exclude_outbound_cidrs: Vec<String>,
    pub ip6tables_mode: Ip6TablesMode,
    /// Whether the injected init container emits UDP TPROXY capture rules
    /// (F3 §3.3). Default `false`; when on (iptables capture mode only) the
    /// Sidecar also binds the transparent UDP capture listener on
    /// `udp_outbound_port`.
    pub udp_capture_enabled: bool,
    /// UDP TPROXY capture listener port; distinct from the TCP outbound
    /// REDIRECT port.
    pub udp_outbound_port: u16,
    /// Firewall mark stamped on TPROXY'd UDP datagrams.
    pub tproxy_mark: u32,
    /// Keep UDP port 53 captured (`FERRUM_MESH_CAPTURE_UDP_DNS_ENABLED`);
    /// by default the UDP chains let DNS through (issue #7852).
    pub udp_dns_capture_enabled: bool,
    /// Opt-in Prometheus scrape of injected sidecars (issue #8057). `None`
    /// (the default) keeps the sidecar admin listener on loopback. When set, the
    /// listener binds the pod address, admits only the configured sources plus
    /// loopback (the exec health probe), grants them the metrics tier, declares
    /// the `ferrum-admin` container port, leaves that port out of iptables
    /// inbound capture for the address families of the configured sources, and
    /// labels the pod with [`SIDECAR_METRICS_LABEL`].
    pub sidecar_metrics: Option<SidecarMetricsConfig>,
    pub trust_domain: String,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    /// Dev-only escape hatch. Kubernetes mandates HTTPS for admission webhooks,
    /// so production must serve TLS. When `false` (default) the injector refuses
    /// to start without a cert+key. Setting `FERRUM_INJECTOR_ALLOW_PLAINTEXT=true`
    /// permits plaintext HTTP for local development with a loud startup warning.
    pub allow_plaintext: bool,
    pub tls_handshake_timeout_seconds: u64,
    /// HTTP/1 header read timeout for admission connections, mirroring the
    /// proxy/admin listeners (`FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS`).
    /// `0` disables the timeout.
    pub http_header_read_timeout_seconds: u64,
    pub admission_review_max_body_bytes: usize,
}

impl InjectorConfig {
    pub fn from_env_config(env_config: &EnvConfig) -> Result<Self, String> {
        let listen_addr = resolve_ferrum_var("FERRUM_INJECTOR_LISTEN_ADDR")
            .unwrap_or_else(|| DEFAULT_INJECTOR_LISTEN_ADDR.to_string())
            .parse::<SocketAddr>()
            .map_err(|e| format!("Invalid FERRUM_INJECTOR_LISTEN_ADDR: {e}"))?;
        let sidecar_image = resolve_sidecar_image()?;
        let sidecar_env = sidecar_env_from_runtime();
        let jwt_secret_ref = jwt_secret_ref_from_runtime()?;
        let jwt_key_id = jwt_key_id_from_runtime(jwt_secret_ref.as_ref())?;
        let spire_agent_socket = spire_agent_socket_from_runtime()?;
        let sidecar_resources = container_resources_from_runtime(
            "FERRUM_INJECTOR_SIDECAR",
            default_sidecar_resources(),
        )?;
        let init_resources =
            container_resources_from_runtime("FERRUM_INJECTOR_INIT", default_init_resources())?;
        let require_annotation = injector_bool_env("FERRUM_INJECTOR_REQUIRE_ANNOTATION", true)?;
        let capture_mode = CaptureMode::parse(
            &resolve_ferrum_var("FERRUM_MESH_CAPTURE_MODE")
                .unwrap_or_else(|| "explicit".to_string()),
        )?;
        validate_capture_image(capture_mode, &sidecar_image)?;
        let proxy_uid = parse_injector_proxy_uid(resolve_ferrum_var("FERRUM_MESH_PROXY_UID"))?;
        let exclude_outbound_ports =
            parse_port_list(resolve_ferrum_var("FERRUM_MESH_EXCLUDE_OUTBOUND_PORTS").as_deref())?;
        let exclude_inbound_ports = parse_port_list(
            resolve_ferrum_var("FERRUM_MESH_CAPTURE_EXCLUDE_INBOUND_PORTS").as_deref(),
        )?;
        let include_outbound_cidrs =
            parse_cidr_list_env(resolve_ferrum_var("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS").as_deref());
        if !include_outbound_cidrs.is_empty() {
            validate_cidr_list(&include_outbound_cidrs)
                .map_err(|e| format!("Invalid FERRUM_MESH_CAPTURE_INCLUDE_CIDRS: {e}"))?;
        }
        let exclude_outbound_cidrs =
            parse_cidr_list_env(resolve_ferrum_var("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS").as_deref());
        if !exclude_outbound_cidrs.is_empty() {
            validate_cidr_list(&exclude_outbound_cidrs)
                .map_err(|e| format!("Invalid FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS: {e}"))?;
        }
        let ip6tables_mode = Ip6TablesMode::parse(
            &resolve_ferrum_var("FERRUM_MESH_IP6TABLES_ENABLED")
                .unwrap_or_else(|| "auto".to_string()),
        )?;
        if capture_mode == CaptureMode::Iptables && ip6tables_mode == Ip6TablesMode::Disabled {
            warn!(
                "FERRUM_MESH_IP6TABLES_ENABLED=false: injected pods capture IPv4 only. A pod with \
                 an IPv6 address receives and sends IPv6 traffic outside the mesh, without mTLS \
                 or authorization. Use auto unless no injected pod has IPv6"
            );
        }
        let UdpCaptureSettings {
            udp_capture_enabled,
            udp_outbound_port,
            tproxy_mark,
            // The injector always renders the POD-netns init-container script; the
            // host-network capture path is an Ambient mesh-proxy placement and has
            // no injector representation.
            udp_host_netns_enabled: _,
        } = udp_capture_settings_from_env()?;
        let udp_dns_capture_enabled = crate::capture::udp_dns_capture_enabled_from_env()?;
        let sidecar_metrics = parse_sidecar_metrics_config(
            resolve_ferrum_var("FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS").as_deref(),
            resolve_ferrum_var("FERRUM_INJECTOR_SIDECAR_METRICS_OWNER").as_deref(),
        )?;
        let trust_domain = resolve_ferrum_var("FERRUM_INJECTOR_TRUST_DOMAIN")
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_INJECTOR_TRUST_DOMAIN.to_string());
        validate_injector_trust_domain(&trust_domain)?;
        let admission_review_max_body_bytes =
            parse_injector_admission_review_max_body_bytes_from_mib(
                resolve_ferrum_var("FERRUM_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB").as_deref(),
            )?;
        let tls_cert_path = resolve_ferrum_var("FERRUM_INJECTOR_TLS_CERT_PATH");
        let tls_key_path = resolve_ferrum_var("FERRUM_INJECTOR_TLS_KEY_PATH");
        let allow_plaintext = injector_bool_env("FERRUM_INJECTOR_ALLOW_PLAINTEXT", false)?;
        validate_injector_tls_serving(
            tls_cert_path.as_deref(),
            tls_key_path.as_deref(),
            allow_plaintext,
        )?;

        Ok(Self {
            listen_addr,
            namespace: env_config.namespace.clone(),
            sidecar_image,
            sidecar_env,
            jwt_secret_ref,
            jwt_key_id,
            spire_agent_socket,
            sidecar_resources,
            init_resources,
            require_annotation,
            capture_mode,
            proxy_uid,
            exclude_outbound_ports,
            exclude_inbound_ports,
            include_outbound_cidrs,
            exclude_outbound_cidrs,
            ip6tables_mode,
            udp_capture_enabled,
            udp_outbound_port,
            tproxy_mark,
            udp_dns_capture_enabled,
            sidecar_metrics,
            trust_domain,
            tls_cert_path,
            tls_key_path,
            allow_plaintext,
            tls_handshake_timeout_seconds: env_config.frontend_tls_handshake_timeout_seconds,
            http_header_read_timeout_seconds: env_config.http_header_read_timeout_seconds,
            admission_review_max_body_bytes,
        })
    }
}

/// An injector boolean setting: unset or blank keeps `default`; anything else
/// must be one of the repo-wide boolean spellings (`true`/`false`/`1`/`0`,
/// case-insensitive, trimmed), so a typo fails startup instead of silently
/// falling back to the default (issue #7237).
fn injector_bool_env(key: &str, default: bool) -> Result<bool, String> {
    use crate::config::env_config::EnvValue;
    match resolve_ferrum_var(key) {
        None => Ok(default),
        Some(raw) if raw.trim().is_empty() => Ok(default),
        Some(raw) => bool::parse_env(raw.trim(), key),
    }
}

/// Resolve the sidecar/init image: an explicit pin, or the build-pinned default.
///
/// `latest` and untagged references (Docker's implicit `latest`) are refused
/// fail-closed. A digest-only reference is a pin, not a moving tag, and is
/// accepted here; iptables capture still requires a `-ebpf-tools` tag.
fn resolve_sidecar_image() -> Result<String, String> {
    match resolve_ferrum_var("FERRUM_INJECTOR_SIDECAR_IMAGE") {
        Some(raw) => {
            let image = raw.trim();
            if image.is_empty() {
                return Err(
                    "FERRUM_INJECTOR_SIDECAR_IMAGE is empty; pin an immutable tag \
                     (for example ferrumedge/ferrum-edge:vX.Y.Z) or a digest. \
                     Untagged references pull 'latest' and are refused"
                        .to_string(),
                );
            }
            validate_pinned_sidecar_image(image)?;
            Ok(image.to_string())
        }
        None => {
            warn!(
                sidecar_image = %DEFAULT_SIDECAR_IMAGE,
                "FERRUM_INJECTOR_SIDECAR_IMAGE is unset; using the build-pinned default. \
                 Production deployments should set FERRUM_INJECTOR_SIDECAR_IMAGE explicitly"
            );
            Ok(DEFAULT_SIDECAR_IMAGE.to_string())
        }
    }
}

/// Refuse a moving `latest` channel or an untagged name (implicit `latest`).
///
/// Digest-only references (`repository@sha256:...`) are treated as pinned.
fn validate_pinned_sidecar_image(image: &str) -> Result<(), String> {
    let reference = image.split('@').next().unwrap_or_default();
    let digest = image.split_once('@').map(|(_, digest)| digest.trim());
    let has_digest = digest.is_some_and(|digest| !digest.is_empty());
    let tag = reference
        .rsplit('/')
        .next()
        .and_then(|component| component.rsplit_once(':'))
        .map(|(_, tag)| tag)
        .filter(|tag| !tag.is_empty());
    match tag {
        Some(tag) if tag.eq_ignore_ascii_case("latest") => Err(format!(
            "FERRUM_INJECTOR_SIDECAR_IMAGE tag 'latest' is forbidden; pin an immutable \
             tag (for example {DEFAULT_SIDECAR_IMAGE_REPOSITORY}:vX.Y.Z) or a digest. \
             Production deployments must not rely on a moving latest channel"
        )),
        Some(_) => Ok(()),
        None if has_digest => Ok(()),
        None => Err(
            "FERRUM_INJECTOR_SIDECAR_IMAGE is missing a tag; untagged references pull \
             'latest' and are refused. Pin an immutable tag (for example \
             ferrumedge/ferrum-edge:vX.Y.Z) or a digest"
                .to_string(),
        ),
    }
}

/// The published tools tag is the deployment contract for shell-driven capture.
/// A tag may also pin a digest; never rewrite that digest or infer capabilities
/// from the injector process's own (different) container filesystem.
fn validate_capture_image(capture_mode: CaptureMode, image: &str) -> Result<(), String> {
    if capture_mode != CaptureMode::Iptables {
        return Ok(());
    }
    let reference = image.split('@').next().unwrap_or_default();
    let tag = reference
        .rsplit('/')
        .next()
        .and_then(|component| component.rsplit_once(':'))
        .map(|(_, tag)| tag);
    if !tag.is_some_and(|tag| tag.ends_with("-ebpf-tools")) {
        return Err(
            "FERRUM_MESH_CAPTURE_MODE=iptables requires FERRUM_INJECTOR_SIDECAR_IMAGE \
             with a -ebpf-tools tag providing /bin/sh, ip, iptables and ip6tables; \
             plain and -ebpf images are distroless. Use repository:tag-ebpf-tools \
             or repository:tag-ebpf-tools@sha256:digest"
                .to_string(),
        );
    }
    Ok(())
}

fn parse_injector_admission_review_max_body_bytes_from_mib(
    value: Option<&str>,
) -> Result<usize, String> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB * MIB_BYTES);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        "Invalid FERRUM_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB: must be an unsigned integer"
            .to_string()
    })?;
    if parsed == 0 {
        return Err(
            "Invalid FERRUM_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB: must be greater than zero"
                .to_string(),
        );
    }
    if parsed > MAX_INJECTOR_ADMISSION_REVIEW_BODY_SIZE_MIB {
        return Err(format!(
            "Invalid FERRUM_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB: must be at most {MAX_INJECTOR_ADMISSION_REVIEW_BODY_SIZE_MIB} MiB"
        ));
    }
    // `parsed` is capped at 64 MiB above, so this cannot overflow on the
    // supported 32-bit and 64-bit targets.
    Ok(parsed * MIB_BYTES)
}

/// Parse a comma-separated CIDR list. Trims whitespace and skips empty tokens.
/// Returns an empty `Vec` for `None`/empty input. Validation is the caller's
/// responsibility (use [`validate_cidr_list`]).
fn parse_cidr_list_env(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// The opt-in sidecar scrape settings (issue #8057).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarMetricsConfig {
    /// Prometheus source CIDRs (`FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS`).
    pub allowed_cidrs: Vec<String>,
    /// The [`SIDECAR_METRICS_LABEL`] value stamped on opened pods
    /// (`FERRUM_INJECTOR_SIDECAR_METRICS_OWNER`).
    pub owner: String,
}

/// Parse `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS` and
/// `FERRUM_INJECTOR_SIDECAR_METRICS_OWNER` (issue #8057). An empty CIDR list
/// turns the scrape off; an owner without a list is refused.
pub fn parse_sidecar_metrics_config(
    cidrs_raw: Option<&str>,
    owner_raw: Option<&str>,
) -> Result<Option<SidecarMetricsConfig>, String> {
    let allowed_cidrs = parse_sidecar_metrics_allowed_cidrs(cidrs_raw)?;
    let owner = owner_raw.map(str::trim).filter(|owner| !owner.is_empty());
    if allowed_cidrs.is_empty() {
        if owner.is_some() {
            return Err("`FERRUM_INJECTOR_SIDECAR_METRICS_OWNER` is set but \
                 `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS` is empty; the owner label is \
                 stamped only on sidecars opened for scraping"
                .to_string());
        }
        return Ok(None);
    }
    let owner = owner.unwrap_or(DEFAULT_SIDECAR_METRICS_OWNER);
    if !is_kubernetes_label_value(owner) {
        return Err(
            "Invalid `FERRUM_INJECTOR_SIDECAR_METRICS_OWNER`: it must be a Kubernetes label \
             value (1-63 letters, digits, `-`, `_` or `.`, starting and ending with a letter \
             or digit)"
                .to_string(),
        );
    }
    Ok(Some(SidecarMetricsConfig {
        allowed_cidrs,
        owner: owner.to_string(),
    }))
}

fn is_kubernetes_label_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Parse `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS` (issue #8057).
///
/// Every entry must be a CIDR with a prefix length that the sidecar's own
/// strict admin and metrics allowlist parser also accepts, so a list the
/// injector admits can never stop an injected sidecar from starting (an
/// IPv4-mapped IPv6 prefix shorter than `/96` passes the capture CIDR check but
/// not that parser). The list must not admit a whole address family
/// (`0.0.0.0/0`, `::/0`, or a union that spans one): that would expose every
/// sidecar's plaintext admin listener to the whole pod network, so it is
/// refused rather than accepted as "no restriction".
pub fn parse_sidecar_metrics_allowed_cidrs(raw: Option<&str>) -> Result<Vec<String>, String> {
    let cidrs = parse_cidr_list_env(raw);
    if cidrs.is_empty() {
        return Ok(cidrs);
    }
    validate_cidr_list(&cidrs)
        .map_err(|e| format!("Invalid FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS: {e}"))?;
    let joined = cidrs.join(",");
    if crate::util::cidr::CidrSet::parse_strict(&joined).is_err() {
        return Err(
            "Invalid `FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS`: an entry is not accepted \
             by the sidecar admin allowlist parser (for example an IPv4-mapped IPv6 prefix \
             shorter than /96); list plain IPv4 or IPv6 networks such as 10.42.0.0/16 or \
             fd00:42::/64"
                .to_string(),
        );
    }
    if crate::proxy::client_ip::TrustedProxies::cidr_list_permits_all(&joined) {
        return Err(
            "Invalid FERRUM_INJECTOR_SIDECAR_METRICS_ALLOWED_CIDRS: the list admits an entire \
             address family, which would expose every sidecar admin listener to the whole pod \
             network; list the Prometheus source ranges instead"
                .to_string(),
        );
    }
    Ok(cidrs)
}

/// The admin listener settings an opted-in sidecar scrape needs (issue #8057),
/// or `None` when the sidecar admin listener stays on loopback.
struct SidecarMetricsScrape {
    bind_address: &'static str,
    /// The loopback address the exec health probes dial: one the bind always
    /// serves.
    probe_host: &'static str,
    admin_allowed_cidrs: String,
    metrics_allowed_cidrs: String,
    /// Whether a listed source is IPv4, so the scrape needs
    /// [`SIDECAR_ADMIN_PORT`] left out of `iptables` inbound capture.
    ipv4_sources: bool,
    /// Whether a listed source is IPv6, so the scrape needs
    /// [`SIDECAR_ADMIN_PORT`] left out of `ip6tables` inbound capture.
    ipv6_sources: bool,
}

fn sidecar_metrics_scrape(config: &InjectorConfig) -> Option<SidecarMetricsScrape> {
    let metrics = config.sidecar_metrics.as_ref()?;
    // The family is read the way the sidecar's allowlist parser reads it: an
    // IPv4-mapped IPv6 network (`::ffff:10.42.0.0/112`) is an IPv4 range.
    let mut ipv4_sources = false;
    let mut ipv6_sources = false;
    for network in metrics.allowed_cidrs.iter().filter_map(|cidr| {
        cidr.split_once('/')
            .and_then(|(addr, _)| addr.trim().parse::<std::net::IpAddr>().ok())
    }) {
        match network.to_canonical() {
            std::net::IpAddr::V4(_) => ipv4_sources = true,
            std::net::IpAddr::V6(_) => ipv6_sources = true,
        }
    }
    // An IPv6 source needs the IPv6 wildcard. A Sidecar binds it with
    // `IPV6_V6ONLY` off (`bind_mesh_admin_listener`), so it owns the IPv4 half
    // of the port too, whatever the pod's `net.ipv6.bindv6only`. An IPv4-only
    // list keeps the IPv4 wildcard so a pod without IPv6 never fails to bind;
    // the IPv6 half of the port then belongs to no sidecar socket and must stay
    // captured. Loopback stays admitted for the exec health probe.
    let (bind_address, probe_host, loopback) = if ipv6_sources {
        ("::", "::1", "127.0.0.1/32,::1/128")
    } else {
        ("0.0.0.0", SIDECAR_PROBE_LOOPBACK_HOST, "127.0.0.1/32")
    };
    let metrics_allowed_cidrs = metrics.allowed_cidrs.join(",");
    Some(SidecarMetricsScrape {
        bind_address,
        probe_host,
        admin_allowed_cidrs: format!("{loopback},{metrics_allowed_cidrs}"),
        metrics_allowed_cidrs,
        ipv4_sources,
        ipv6_sources,
    })
}

fn validate_injector_trust_domain(value: &str) -> Result<(), String> {
    TrustDomain::new(value.to_string())
        .map(|_| ())
        .map_err(|e| format!("Invalid FERRUM_INJECTOR_TRUST_DOMAIN: {e}"))
}

/// Validate the injector's TLS serving inputs, fail-closed for production.
///
/// Kubernetes calls admission webhooks over HTTPS, so a production injector must
/// serve TLS. Both the cert and key are required together. When neither is set,
/// plaintext serving is refused unless `allow_plaintext` (the
/// `FERRUM_INJECTOR_ALLOW_PLAINTEXT` dev-only escape hatch) is explicitly set.
fn validate_injector_tls_serving(
    tls_cert_path: Option<&str>,
    tls_key_path: Option<&str>,
    allow_plaintext: bool,
) -> Result<(), String> {
    match (tls_cert_path, tls_key_path) {
        (Some(_), Some(_)) => Ok(()),
        (None, None) => {
            if allow_plaintext {
                Ok(())
            } else {
                Err(
                    "injector requires TLS: set FERRUM_INJECTOR_TLS_CERT_PATH and \
                     FERRUM_INJECTOR_TLS_KEY_PATH (Kubernetes admission webhooks must use \
                     HTTPS). For local development only, set FERRUM_INJECTOR_ALLOW_PLAINTEXT=true \
                     to serve plaintext HTTP."
                        .to_string(),
                )
            }
        }
        (Some(_), None) => {
            Err("FERRUM_INJECTOR_TLS_CERT_PATH requires FERRUM_INJECTOR_TLS_KEY_PATH".to_string())
        }
        (None, Some(_)) => {
            Err("FERRUM_INJECTOR_TLS_KEY_PATH requires FERRUM_INJECTOR_TLS_CERT_PATH".to_string())
        }
    }
}

fn parse_port_list(raw: Option<&str>) -> Result<Vec<u16>, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };

    let mut ports = Vec::new();
    for token in raw
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let port = token
            .parse::<u16>()
            .map_err(|e| format!("port {token:?}: {e}"))?;
        if port == 0 {
            return Err("port '0': port must be 1-65535".to_string());
        }
        ports.push(port);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

fn parse_injector_proxy_uid(value: Option<String>) -> Result<Option<u32>, String> {
    let Some(value) = value.map(|value| value.trim().to_string()) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }

    crate::capture::parse_proxy_uid(&value).map(Some)
}

fn jwt_secret_ref_from_runtime() -> Result<Option<SecretKeyRef>, String> {
    let name = resolve_ferrum_var("FERRUM_INJECTOR_JWT_SECRET_REF_NAME")
        .filter(|value| !value.trim().is_empty());
    let key = resolve_ferrum_var("FERRUM_INJECTOR_JWT_SECRET_REF_KEY")
        .filter(|value| !value.trim().is_empty());

    match (name, key) {
        (Some(name), Some(key)) => Ok(Some(SecretKeyRef { name, key })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(
            "FERRUM_INJECTOR_JWT_SECRET_REF_NAME requires FERRUM_INJECTOR_JWT_SECRET_REF_KEY"
                .to_string(),
        ),
        (None, Some(_)) => Err(
            "FERRUM_INJECTOR_JWT_SECRET_REF_KEY requires FERRUM_INJECTOR_JWT_SECRET_REF_NAME"
                .to_string(),
        ),
    }
}

/// Source of the injected sidecar's `FERRUM_CP_DP_GRPC_JWT_KEY_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtKeyIdSource {
    /// One fleet-wide key id (`FERRUM_INJECTOR_JWT_KEY_ID`), injected as a plain value.
    Static(String),
    /// A key in a Kubernetes Secret (`FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY`, in the
    /// Secret named by `FERRUM_INJECTOR_JWT_SECRET_REF_NAME`), injected through
    /// `valueFrom.secretKeyRef`. The Secret is resolved in the pod's own
    /// namespace, so each tenant namespace can carry its own key id next to
    /// its own signing secret.
    SecretKey(SecretKeyRef),
}

/// Pod volume that carries the SPIRE Agent Workload API socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpireAgentSocketSource {
    /// A `hostPath` directory on the node (`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH`).
    HostPath(String),
    /// A CSI driver such as the SPIFFE CSI driver `csi.spiffe.io`
    /// (`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER`). Usable in namespaces
    /// whose Pod Security level forbids `hostPath` volumes.
    CsiDriver(String),
}

/// SPIRE Agent socket wiring for injected sidecars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpireAgentSocketConfig {
    pub source: SpireAgentSocketSource,
    /// Directory the volume is mounted at inside the sidecar.
    pub mount_path: String,
    /// Socket file name inside `mount_path`.
    pub file_name: String,
}

impl SpireAgentSocketConfig {
    /// The `FERRUM_MESH_SPIRE_AGENT_SOCKET` value the sidecar receives.
    pub fn socket_path(&self) -> String {
        let dir = self.mount_path.trim_end_matches('/');
        if dir.is_empty() {
            format!("/{}", self.file_name)
        } else {
            format!("{dir}/{}", self.file_name)
        }
    }
}

/// Reserved pod volume name for the SPIRE Agent socket the injector mounts.
pub const SPIRE_AGENT_SOCKET_VOLUME_NAME: &str = "ferrum-spire-agent-socket";
const DEFAULT_SPIRE_AGENT_SOCKET_MOUNT_PATH: &str = "/run/spire/sockets";
const DEFAULT_SPIRE_AGENT_SOCKET_FILE_NAME: &str = "agent.sock";
/// Same bound the CP trust bundle applies to a `kid`.
const MAX_INJECTOR_JWT_KEY_ID_LEN: usize = 128;

fn non_blank_injector_var(key: &str) -> Option<String> {
    resolve_ferrum_var(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn jwt_key_id_from_runtime(
    jwt_secret_ref: Option<&SecretKeyRef>,
) -> Result<Option<JwtKeyIdSource>, String> {
    let static_kid = non_blank_injector_var("FERRUM_INJECTOR_JWT_KEY_ID");
    let ref_key = non_blank_injector_var("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY");
    match (static_kid, ref_key) {
        (Some(_), Some(_)) => Err(
            "`FERRUM_INJECTOR_JWT_KEY_ID` and `FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY` are mutually \
             exclusive; set one key id source"
                .to_string(),
        ),
        (Some(kid), None) => {
            validate_injector_jwt_key_id(&kid)?;
            Ok(Some(JwtKeyIdSource::Static(kid)))
        }
        (None, Some(key)) => {
            let Some(secret_ref) = jwt_secret_ref else {
                return Err("`FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY` requires \
                     `FERRUM_INJECTOR_JWT_SECRET_REF_NAME` and \
                     `FERRUM_INJECTOR_JWT_SECRET_REF_KEY`: the key id is read from the same Secret \
                     as the signing secret"
                    .to_string());
            };
            validate_kubernetes_secret_data_key("FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY", &key)?;
            if key == secret_ref.key {
                return Err(
                    "`FERRUM_INJECTOR_JWT_KEY_ID_REF_KEY` names the same Secret key as \
                     `FERRUM_INJECTOR_JWT_SECRET_REF_KEY`; the key id must not be the signing secret"
                        .to_string(),
                );
            }
            Ok(Some(JwtKeyIdSource::SecretKey(SecretKeyRef {
                name: secret_ref.name.clone(),
                key,
            })))
        }
        (None, None) => Ok(None),
    }
}

/// A Kubernetes Secret data key: `[-._a-zA-Z0-9]+`, at most 253 characters.
/// The apiserver rejects a Pod whose `secretKeyRef.key` violates this, so a bad
/// value must fail injector startup rather than every admitted Pod.
fn validate_kubernetes_secret_data_key(env_key: &str, key: &str) -> Result<(), String> {
    // apimachinery `IsConfigMapKey`: also never `.`, and never `..` or a
    // `..` prefix (reserved for the projected-volume atomic writer).
    let valid = !key.is_empty()
        && key.len() <= 253
        && key != "."
        && !key.starts_with("..")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "`{env_key}` must be a Kubernetes Secret key (letters, digits, `-`, `.`, `_`; at \
             most 253 characters; not `.` and not starting with `..`)"
        ))
    }
}

/// Linux `sockaddr_un.sun_path` holds 108 bytes including the terminating NUL.
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

fn validate_injector_jwt_key_id(kid: &str) -> Result<(), String> {
    if kid.len() > MAX_INJECTOR_JWT_KEY_ID_LEN {
        return Err(format!(
            "`FERRUM_INJECTOR_JWT_KEY_ID` exceeds {MAX_INJECTOR_JWT_KEY_ID_LEN} bytes"
        ));
    }
    if kid.chars().any(char::is_control) {
        return Err("`FERRUM_INJECTOR_JWT_KEY_ID` must not contain control characters".to_string());
    }
    Ok(())
}

fn spire_agent_socket_from_runtime() -> Result<Option<SpireAgentSocketConfig>, String> {
    let host_path = non_blank_injector_var("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH");
    let csi_driver = non_blank_injector_var("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER");
    let mount_path = non_blank_injector_var("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH");
    let file_name = non_blank_injector_var("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME");

    let source = match (host_path, csi_driver) {
        (Some(_), Some(_)) => {
            return Err("`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH` and \
                 `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER` are mutually exclusive; set one \
                 SPIRE Agent socket volume source"
                .to_string());
        }
        (Some(path), None) => {
            validate_injector_absolute_path("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH", &path)?;
            SpireAgentSocketSource::HostPath(path)
        }
        (None, Some(driver)) => {
            validate_injector_csi_driver_name(&driver)?;
            SpireAgentSocketSource::CsiDriver(driver)
        }
        (None, None) => {
            if mount_path.is_some() || file_name.is_some() {
                return Err("`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH` / \
                     `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME` require \
                     `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_HOST_PATH` or \
                     `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER`"
                    .to_string());
            }
            return Ok(None);
        }
    };

    let mount_path =
        mount_path.unwrap_or_else(|| DEFAULT_SPIRE_AGENT_SOCKET_MOUNT_PATH.to_string());
    validate_injector_absolute_path("FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH", &mount_path)?;
    let file_name = file_name.unwrap_or_else(|| DEFAULT_SPIRE_AGENT_SOCKET_FILE_NAME.to_string());
    if file_name.contains('/')
        || file_name == "."
        || file_name == ".."
        || file_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(
            "`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME` must be a single file name \
             (no `/`, `.`/`..`, whitespace or control characters)"
                .to_string(),
        );
    }
    let config = SpireAgentSocketConfig {
        source,
        mount_path,
        file_name,
    };
    if config.socket_path().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(format!(
            "`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_MOUNT_PATH` plus \
             `FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_FILE_NAME` exceed the {MAX_UNIX_SOCKET_PATH_BYTES}-byte \
             Unix socket path limit"
        ));
    }
    Ok(Some(config))
}

fn validate_injector_absolute_path(key: &str, path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("`{key}` must be an absolute path"));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(format!("`{key}` must not contain `..` segments"));
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "`{key}` must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_injector_csi_driver_name(driver: &str) -> Result<(), String> {
    // Kubernetes CSI driver names are DNS-1123 subdomains (at most 63
    // characters for a CSIDriver object name).
    let valid = driver.len() <= 63
        && driver.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if valid {
        Ok(())
    } else {
        Err(
            "`FERRUM_INJECTOR_SPIRE_AGENT_SOCKET_CSI_DRIVER` must be a CSI driver name \
             (lowercase DNS subdomain, at most 63 characters)"
                .to_string(),
        )
    }
}

fn default_sidecar_resources() -> ContainerResourceConfig {
    ContainerResourceConfig::new(
        DEFAULT_SIDECAR_CPU_REQUEST,
        DEFAULT_SIDECAR_MEMORY_REQUEST,
        DEFAULT_SIDECAR_CPU_LIMIT,
        DEFAULT_SIDECAR_MEMORY_LIMIT,
    )
}

fn default_init_resources() -> ContainerResourceConfig {
    ContainerResourceConfig::new(
        DEFAULT_INIT_CPU_REQUEST,
        DEFAULT_INIT_MEMORY_REQUEST,
        DEFAULT_INIT_CPU_LIMIT,
        DEFAULT_INIT_MEMORY_LIMIT,
    )
}

fn container_resources_from_runtime(
    key_prefix: &str,
    defaults: ContainerResourceConfig,
) -> Result<ContainerResourceConfig, String> {
    let cpu_request_key = format!("{key_prefix}_CPU_REQUEST");
    let memory_request_key = format!("{key_prefix}_MEMORY_REQUEST");
    let cpu_limit_key = format!("{key_prefix}_CPU_LIMIT");
    let memory_limit_key = format!("{key_prefix}_MEMORY_LIMIT");

    Ok(ContainerResourceConfig {
        cpu_request: resolve_resource_quantity(&cpu_request_key, &defaults.cpu_request)?,
        memory_request: resolve_resource_quantity(&memory_request_key, &defaults.memory_request)?,
        cpu_limit: resolve_resource_quantity(&cpu_limit_key, &defaults.cpu_limit)?,
        memory_limit: resolve_resource_quantity(&memory_limit_key, &defaults.memory_limit)?,
    })
}

fn resolve_resource_quantity(key: &str, default: &str) -> Result<String, String> {
    let value = resolve_ferrum_var(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_string());
    if is_valid_kubernetes_quantity(&value) {
        Ok(value)
    } else {
        Err(format!(
            "Invalid {key}: {value:?} is not a valid Kubernetes resource quantity"
        ))
    }
}

fn is_valid_kubernetes_quantity(value: &str) -> bool {
    if value.is_empty() || value.starts_with('-') || value.starts_with('+') {
        return false;
    }

    let numeric = if let Some(prefix) = value.strip_suffix("Ki") {
        prefix
    } else if let Some(prefix) = value.strip_suffix("Mi") {
        prefix
    } else if let Some(prefix) = value.strip_suffix("Gi") {
        prefix
    } else if let Some(prefix) = value.strip_suffix("Ti") {
        prefix
    } else if let Some(prefix) = value.strip_suffix("Pi") {
        prefix
    } else if let Some(prefix) = value.strip_suffix("Ei") {
        prefix
    } else if let Some(last) = value.chars().last() {
        if matches!(
            last,
            'n' | 'u' | 'm' | 'k' | 'K' | 'M' | 'G' | 'T' | 'P' | 'E'
        ) {
            &value[..value.len() - last.len_utf8()]
        } else {
            value
        }
    } else {
        value
    };

    !numeric.is_empty() && numeric.parse::<f64>().is_ok_and(f64::is_finite)
}

fn sidecar_env_from_runtime() -> Vec<(String, String)> {
    SIDECAR_ENV_KEYS
        .iter()
        .filter_map(|key| {
            resolve_ferrum_var(key)
                .filter(|value| !value.trim().is_empty())
                .map(|value| ((*key).to_string(), value))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonPatchOperation {
    pub op: &'static str,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct AdmissionReview {
    #[serde(rename = "apiVersion")]
    api_version: Option<String>,
    kind: Option<String>,
    request: Option<AdmissionRequest>,
}

#[derive(Debug, Deserialize)]
struct AdmissionRequest {
    uid: String,
    namespace: Option<String>,
    /// `GroupVersionKind` of the admitted object. Kubernetes always populates
    /// this for object-carrying admission requests. Optional here so a
    /// malformed/absent value is handled explicitly rather than failing
    /// deserialization of the whole review.
    #[serde(default)]
    kind: Option<GroupVersionKind>,
    /// `GroupVersionResource` of the admitted object. Used as a secondary
    /// confirmation that the request targets the core `pods` resource.
    #[serde(default)]
    resource: Option<GroupVersionResource>,
    /// When `true`, Kubernetes is performing a dry-run admission. A patch-only
    /// webhook has no side effects, so we return the identical patch; we honor
    /// the flag by never implying a side effect and by recording it for
    /// observability.
    #[serde(rename = "dryRun", default)]
    dry_run: Option<bool>,
    object: Value,
}

/// Kubernetes `meta/v1` GroupVersionKind. The core API group is the empty
/// string, so `group` defaults to empty when the field is absent.
#[derive(Debug, Default, Deserialize)]
struct GroupVersionKind {
    #[serde(default)]
    group: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    kind: String,
}

/// Kubernetes `meta/v1` GroupVersionResource. The core API group is the empty
/// string, so `group` defaults to empty when the field is absent.
#[derive(Debug, Default, Deserialize)]
struct GroupVersionResource {
    #[serde(default)]
    group: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    resource: String,
}

/// Outcome of validating that an `AdmissionRequest` targets a core-group Pod.
///
/// Any core-group (`apiGroup ""`) Pod version is accepted — the check is
/// intentionally version-agnostic for forward compatibility, not gated to `v1`.
enum PodKindCheck {
    /// The request targets a Pod and injection logic may proceed.
    Pod,
    /// The request targets something else (mis-scoped webhook). Carries a
    /// human-readable descriptor of the observed group/version/kind for logs.
    NotPod(String),
}

/// Validate that the admitted object is a core (`apiGroup ""`) Pod.
///
/// Kubernetes populates `request.kind` (a `GroupVersionKind`) for every
/// object-carrying admission request, and `request.resource` (a
/// `GroupVersionResource`) as well. A correctly-scoped `MutatingWebhookConfiguration`
/// only routes `pods` `CREATE`, but a mis-scoped configuration could send other
/// kinds. We accept the request only when the core group's `Pod` kind (or the
/// core `pods` resource) is present, and refuse to inject into anything else.
fn classify_pod_kind(request: &AdmissionRequest) -> PodKindCheck {
    // `kind` is authoritative when present. Core group is the empty string.
    if let Some(gvk) = &request.kind {
        if gvk.group.is_empty() && gvk.kind == "Pod" {
            return PodKindCheck::Pod;
        }
        // `kind` present but not a core Pod: this is a mis-scoped webhook.
        return PodKindCheck::NotPod(format!(
            "kind={{group:{:?},version:{:?},kind:{:?}}}",
            gvk.group, gvk.version, gvk.kind
        ));
    }

    // No `kind` block. Fall back to the `resource` block: core `pods`.
    if let Some(gvr) = &request.resource {
        if gvr.group.is_empty() && gvr.resource == "pods" {
            return PodKindCheck::Pod;
        }
        return PodKindCheck::NotPod(format!(
            "resource={{group:{:?},version:{:?},resource:{:?}}}",
            gvr.group, gvr.version, gvr.resource
        ));
    }

    // Neither `kind` nor `resource` present. A real Kubernetes apiserver always
    // sends at least one, so an admission request carrying neither is malformed
    // and we fail closed on injection (allow, but never inject).
    PodKindCheck::NotPod("no kind or resource metadata".to_string())
}

/// Parse runtime settings and load serving material without binding a listener.
/// Shared by `run` and the CLI's pre-deploy validation gate.
pub(crate) fn load_startup_config(
    env_config: &EnvConfig,
) -> Result<(InjectorConfig, Option<TlsAcceptor>), anyhow::Error> {
    let config = InjectorConfig::from_env_config(env_config)
        .map_err(|e| anyhow::anyhow!("invalid injector configuration: {e}"))?;
    let tls_acceptor = build_tls_acceptor(env_config, &config)?;
    Ok((config, tls_acceptor))
}

pub async fn run(
    env_config: EnvConfig,
    shutdown_tx: crate::overload::ShutdownSender,
) -> Result<(), anyhow::Error> {
    let (config, tls_acceptor) = load_startup_config(&env_config)?;
    let max_connections = env_config.max_connections;
    let shutdown_drain_seconds = env_config.shutdown_drain_seconds;
    let config = Arc::new(config);
    let connection_limiter = if max_connections > 0 {
        Some(Arc::new(Semaphore::new(max_connections)))
    } else {
        None
    };
    let listener = TcpListener::bind(config.listen_addr).await?;
    if tls_acceptor.is_none() {
        warn!(
            listen_addr = %crate::startup::sanitize_startup_scalar(config.listen_addr),
            "Ferrum injector serving PLAINTEXT HTTP (FERRUM_INJECTOR_ALLOW_PLAINTEXT=true). \
             Kubernetes requires HTTPS for admission webhooks; this is for local development only"
        );
    }
    info!(
        listen_addr = %crate::startup::sanitize_startup_scalar(config.listen_addr),
        namespace = %crate::startup::sanitize_startup_scalar(config.namespace.as_str()),
        tls = tls_acceptor.is_some(),
        "Ferrum injector admission webhook listening"
    );
    let mut shutdown_rx = shutdown_tx.subscribe();
    let mut accept_backoff = crate::util::accept_backoff::AcceptBackoff::new();
    let mut accept_err_log = crate::util::accept_backoff::LogRateLimiter::new();
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, remote_addr)) => {
                        accept_backoff.on_success();
                        let config = Arc::clone(&config);
                        let tls_acceptor = tls_acceptor.clone();
                        let connection_permit = match &connection_limiter {
                            Some(limiter) => {
                                let limiter = Arc::clone(limiter);
                                let Ok(connection_permit) = limiter.try_acquire_owned() else {
                                    warn!(
                                        remote_addr = %remote_addr,
                                        max_connections,
                                        "Injector connection rejected: max concurrent connections reached"
                                    );
                                    continue;
                                };
                                Some(connection_permit)
                            }
                            None => None,
                        };
                        connections.spawn(async move {
                            let _connection_permit = connection_permit;
                            if let Some(acceptor) = tls_acceptor {
                                match tls::accept_with_optional_timeout(
                                    &acceptor,
                                    stream,
                                    config.tls_handshake_timeout_seconds,
                                    &remote_addr,
                                    false,
                                )
                                .await
                                {
                                    Ok(tls_stream) => {
                                        serve_injector_connection(tls_stream, config, remote_addr)
                                            .await;
                                    }
                                    Err(e) => debug!(
                                        remote_addr = %remote_addr,
                                        error = %e,
                                        "Injector TLS handshake failed"
                                    ),
                                }
                            } else {
                                serve_injector_connection(stream, config, remote_addr).await;
                            }
                        });
                    }
                    Err(e) => {
                        // Bound the log rate independently of the backoff: an
                        // abort/reset flood is not backed off, so emit the
                        // first error then one summary per second with the
                        // suppressed count.
                        if let Some(suppressed) =
                            accept_err_log.on_event(crate::socket_opts::monotonic_now_ms())
                        {
                            error!(suppressed, "Failed to accept injector connection: {}", e);
                        }
                        // Back off on a sustained fd-exhaustion run so accept()
                        // cannot busy-spin a core.
                        if let Some(delay) = accept_backoff.on_error(e.kind()) {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Injector admission webhook shutting down");
                let drain = async {
                    while connections.join_next().await.is_some() {}
                };
                if tokio::time::timeout(
                    std::time::Duration::from_secs(shutdown_drain_seconds),
                    drain,
                )
                .await
                .is_err()
                {
                    warn!(
                        shutdown_drain_seconds,
                        remaining_connections = connections.len(),
                        "Injector shutdown drain timed out; aborting remaining connections"
                    );
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                }
                return Ok(());
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    warn!(%error, "Injector connection task failed");
                }
            }
        }
    }
}

fn build_tls_acceptor(
    env_config: &EnvConfig,
    config: &InjectorConfig,
) -> Result<Option<TlsAcceptor>, anyhow::Error> {
    let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path) else {
        return Ok(None);
    };

    let tls_policy = TlsPolicy::from_env_config(env_config)?;
    let server_config = tls::load_tls_config_with_client_auth(
        cert_path,
        key_path,
        None,
        false,
        &tls_policy,
        env_config.tls_cert_expiry_warning_days,
        env_config.tls_crl_expiry_warning_days,
        &[],
    )
    .map_err(|e| anyhow::anyhow!("Invalid injector TLS configuration: {}", e))?;
    // The shared TLS loader advertises `h2` before `http/1.1`, but every
    // injector connection is served by Hyper's HTTP/1-only builder. Drop `h2`
    // so an HTTP/2-capable Kubernetes API server can never negotiate it and
    // then send an HTTP/2 preface to the HTTP/1 parser.
    //
    // `acme-tls/1` is deliberately RETAINED. The shared loader installs
    // `AcmeTlsAlpnResolver` for every listener it builds, so this acceptor can
    // serve an RFC 8737 validation certificate from a pending order already in
    // the process-global ACME store — the resolver only does so for a
    // ClientHello that offers `acme-tls/1` ALONE with matching SNI, which no
    // Kubernetes API server sends. Dropping the protocol here would silently
    // break that externally orchestrated TLS-ALPN-01 path while leaving the
    // resolver in place, so the advertisement and serving path stay in
    // agreement. An `acme-tls/1` connection carries no HTTP, so handing the
    // post-handshake socket to the HTTP/1 builder is inert: the validator
    // closes it, or the header read timeout does.
    let mut server_config = Arc::unwrap_or_clone(server_config);
    server_config.alpn_protocols = vec![
        b"http/1.1".to_vec(),
        crate::tls::acme::TLS_ALPN01_PROTOCOL.to_vec(),
    ];
    Ok(Some(TlsAcceptor::from(Arc::new(server_config))))
}

async fn serve_injector_connection<S>(
    stream: S,
    config: Arc<InjectorConfig>,
    remote_addr: SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let header_read_timeout_seconds = config.http_header_read_timeout_seconds;
    let svc = service_fn(move |req| {
        let config = Arc::clone(&config);
        async move { handle_injector_request(req, config, remote_addr).await }
    });
    // Match the proxy/admin listeners: bound the time a client may take to
    // send request headers so trickling connections cannot exhaust the
    // injector's connection budget. 0 is the documented opt-out.
    let mut builder = http1::Builder::new();
    if header_read_timeout_seconds > 0 {
        builder.timer(hyper_util::rt::TokioTimer::new());
        builder.header_read_timeout(std::time::Duration::from_secs(header_read_timeout_seconds));
    } else {
        // Pin the operator-facing `0 = disabled` contract explicitly. Hyper
        // has its own default timeout, which happens to be inactive without a
        // timer today; setting `None` prevents a future timer refactor from
        // silently enabling that default for injector connections.
        builder.header_read_timeout(None);
    }
    if let Err(e) = builder.serve_connection(io, svc).await {
        debug!(remote_addr = %remote_addr, error = %e, "Injector connection error");
    }
}

async fn handle_injector_request(
    req: Request<Incoming>,
    config: Arc<InjectorConfig>,
    remote_addr: SocketAddr,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() != Method::POST || req.uri().path() != "/mutate" {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    }

    let max_body_bytes = config.admission_review_max_body_bytes;
    let body = match Limited::new(req.into_body(), max_body_bytes)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            if is_length_limit_error(e.as_ref()) {
                let max_body_limit = admission_review_body_limit_display(max_body_bytes);
                warn!(
                    remote_addr = %remote_addr,
                    max_body_bytes,
                    max_body_limit = %max_body_limit,
                    "Injector AdmissionReview body exceeded configured limit"
                );
                return Ok(response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("AdmissionReview body too large (max {max_body_limit})"),
                ));
            }
            warn!(
                remote_addr = %remote_addr,
                error = %e,
                "Injector failed to read AdmissionReview body"
            );
            return Ok(response(
                StatusCode::BAD_REQUEST,
                "failed to read AdmissionReview body",
            ));
        }
    };

    match admission_response(&body, &config) {
        Ok(value) => Ok(json_response(StatusCode::OK, value)),
        Err(e) => Ok(response(StatusCode::BAD_REQUEST, e)),
    }
}

fn admission_review_body_limit_display(max_body_bytes: usize) -> String {
    if max_body_bytes.is_multiple_of(MIB_BYTES) {
        format!("{} MiB", max_body_bytes / MIB_BYTES)
    } else {
        // Production env parsing is MiB-aligned, but tests and direct
        // InjectorConfig construction can still supply byte-granular caps.
        format!("{max_body_bytes} bytes")
    }
}

pub fn admission_response(body: &[u8], config: &InjectorConfig) -> Result<Value, String> {
    let review: AdmissionReview = crate::util::deserialization::from_json_slice(body)
        .map_err(|e| format!("invalid AdmissionReview JSON: {e}"))?;
    let api_version = review
        .api_version
        .unwrap_or_else(|| "admission.k8s.io/v1".to_string());
    let kind = review.kind.unwrap_or_else(|| "AdmissionReview".to_string());
    let Some(request) = review.request else {
        return Err("AdmissionReview.request is required".to_string());
    };
    // `dryRun` carries no side-effect semantics for a patch-only webhook: the
    // computed JSON patch is byte-for-byte identical whether or not the
    // apiserver is performing a dry run, and the webhook never mutates external
    // state. We still surface it for observability.
    let dry_run = request.dry_run.unwrap_or(false);
    let mut response = json!({
        "apiVersion": api_version,
        "kind": kind,
        "response": {
            "uid": request.uid,
            "allowed": true
        }
    });

    // Boundary validation: a mutating webhook scoped to `pods` must never inject
    // into a non-Pod object. A mis-scoped `MutatingWebhookConfiguration` could
    // route other kinds here; admit them (allowed=true) but emit no patch.
    if let PodKindCheck::NotPod(observed) = classify_pod_kind(&request) {
        warn!(
            uid = %request.uid,
            observed = %observed,
            dry_run,
            "Injector AdmissionReview targets a non-Pod object; admitting without injection (check MutatingWebhookConfiguration rules)"
        );
        return Ok(response);
    }

    debug!(
        uid = %request.uid,
        dry_run,
        "Injector processing Pod AdmissionReview"
    );

    let patches = match build_sidecar_patch_for_namespace(
        &request.object,
        config,
        request.namespace.as_deref(),
    ) {
        Ok(patches) => patches,
        Err(message) => {
            if let Some(resp) = response.get_mut("response").and_then(Value::as_object_mut) {
                resp.insert("allowed".to_string(), Value::Bool(false));
                resp.insert(
                    "status".to_string(),
                    json!({
                        "code": 400,
                        "message": message,
                    }),
                );
            }
            return Ok(response);
        }
    };

    if !patches.is_empty() {
        let patch_json =
            serde_json::to_vec(&patches).map_err(|e| format!("failed to serialize patch: {e}"))?;
        let patch = base64::engine::general_purpose::STANDARD.encode(patch_json);
        if let Some(resp) = response.get_mut("response").and_then(Value::as_object_mut) {
            resp.insert(
                "patchType".to_string(),
                Value::String("JSONPatch".to_string()),
            );
            resp.insert("patch".to_string(), Value::String(patch));
        }
    }

    Ok(response)
}

fn build_sidecar_patch_for_namespace(
    pod: &Value,
    config: &InjectorConfig,
    admission_namespace: Option<&str>,
) -> Result<Vec<JsonPatchOperation>, String> {
    crate::capture::validate_proxy_uid(config.proxy_uid.unwrap_or(DEFAULT_PROXY_UID))?;
    match injection_decision(pod, config) {
        InjectionDecision::Inject => {}
        // A node-scoped skip is the one skip an operator must be able to see:
        // it is silent from the workload's point of view (the pod is admitted
        // unchanged) but it is also the difference between a meshed pod and a
        // blackholed node. Log it with enough identity to act on. The ordinary
        // opt-out / not-selected skips stay quiet -- they are the steady-state
        // outcome for most pods the webhook ever sees.
        InjectionDecision::SkipHostNetwork => {
            warn!(
                pod = %pod_display_name(pod),
                namespace = %pod_namespace(pod, admission_namespace, config),
                capture_mode = ?config.capture_mode,
                "Injector skipping pod with spec.hostNetwork=true: the pod shares the node's network namespace, so capture rules and sidecar listeners would apply node-wide; admitting the pod unmodified"
            );
            return Ok(Vec::new());
        }
        InjectionDecision::SkipNotSelected => return Ok(Vec::new()),
    }

    validate_capture_image(config.capture_mode, &config.sidecar_image)?;

    if injected_shape_matches(pod, config, admission_namespace)? {
        // An already-injected pod whose scrape label another mutation removed or
        // changed gets the label back on its own, so the PodMonitor still finds it.
        let mut patch = Vec::new();
        add_sidecar_metrics_label(pod, config, &mut patch)?;
        return Ok(patch);
    }

    reject_reserved_name_conflicts(pod, config)?;
    require_application_containers(pod)?;

    let mut patch = Vec::new();
    let pod_namespace = pod_namespace(pod, admission_namespace, config);
    ensure_metadata_annotations(pod, &mut patch);
    patch.push(JsonPatchOperation {
        op: "add",
        path: "/metadata/annotations/ferrum.io~1injected".to_string(),
        value: Some(Value::String("true".to_string())),
    });
    add_sidecar_metrics_label(pod, config, &mut patch)?;
    // Kubelet application-probe rewrite (issue #4533). These `replace` ops MUST
    // precede the sidecar / init-container inserts below: a JSON patch applies
    // in order, and their `/spec/initContainers/<index>` paths are addressed
    // against the pod as the apiserver sent it.
    let app_probe_rewrite = app_probe_rewrite_for_pod(pod)?;
    patch.extend(app_probe_rewrite.patches.iter().cloned());
    // Native sidecar (Kubernetes 1.29+): insert Ferrum first in
    // initContainers with restartPolicy Always so later init containers
    // (including iptables capture) and application containers wait for
    // the startup probe. There is no ordinary-container fallback.
    ensure_init_containers(pod, &mut patch)?;
    patch.push(JsonPatchOperation {
        op: "add",
        path: NATIVE_SIDECAR_PATCH_PATH.to_string(),
        value: Some(sidecar_container(
            config,
            pod,
            &pod_namespace,
            &app_probe_rewrite.probes,
        )),
    });
    if let Some(spire) = &config.spire_agent_socket {
        add_spire_agent_socket_volume(pod, spire, &mut patch)?;
    }

    if config.capture_mode == CaptureMode::Ebpf {
        patch.push(JsonPatchOperation {
            op: "add",
            path: "/metadata/annotations/ferrum.io~1capture-mode".to_string(),
            value: Some(Value::String("ebpf".to_string())),
        });
    }

    if config.capture_mode == CaptureMode::Iptables {
        patch.push(JsonPatchOperation {
            op: "add",
            path: IPTABLES_INIT_PATCH_PATH.to_string(),
            value: Some(init_container(config, pod)?),
        });
    }

    Ok(patch)
}

fn injected_shape_matches(
    pod: &Value,
    config: &InjectorConfig,
    admission_namespace: Option<&str>,
) -> Result<bool, String> {
    let Some(sidecar) = named_container(pod, "/spec/initContainers", SIDECAR_CONTAINER_NAME) else {
        return Ok(false);
    };
    let namespace = pod_namespace(pod, admission_namespace, config);
    // Recompute the probe rewrite from the pod as submitted. For an already
    // injected pod every application probe is already in the rewritten shape,
    // so the originals come back out of this sidecar's own
    // `FERRUM_MESH_APP_PROBES` and the recomputed container is byte-identical.
    let app_probes = app_probe_rewrite_for_pod(pod)?.probes;
    if sidecar != &sidecar_container(config, pod, namespace.as_str(), &app_probes) {
        return Ok(false);
    }
    // The SPIRE Agent socket volume is part of the injected shape (issue #7860):
    // a reinvocation after another mutation replaced or removed it must not be
    // admitted as already injected, or the sidecar would start with a mount that
    // carries no Workload API socket.
    if let Some(spire) = &config.spire_agent_socket {
        let expected = spire_agent_socket_volume(spire);
        let present = pod
            .pointer("/spec/volumes")
            .and_then(Value::as_array)
            .and_then(|volumes| {
                volumes.iter().find(|volume| {
                    volume.get("name").and_then(Value::as_str)
                        == Some(SPIRE_AGENT_SOCKET_VOLUME_NAME)
                })
            });
        if present != Some(&expected) {
            return Ok(false);
        }
    }

    if config.capture_mode != CaptureMode::Iptables {
        return Ok(true);
    }
    let Some(init) = named_container(pod, "/spec/initContainers", INIT_CONTAINER_NAME) else {
        return Ok(false);
    };
    Ok(init == &init_container(config, pod)?)
}

/// Why the injector did or did not patch a pod.
///
/// The admission path needs more than a bool: a `hostNetwork` skip is a
/// node-safety refusal that has to be logged, while an opt-out or a
/// missing opt-in is the ordinary steady-state outcome and must stay silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InjectionDecision {
    /// Inject the native sidecar (and, in `CaptureMode::Iptables`, the
    /// iptables init container).
    Inject,
    /// `spec.hostNetwork: true` -- the pod shares the node's network namespace.
    SkipHostNetwork,
    /// Explicitly opted out, or never opted in under `require_annotation`.
    SkipNotSelected,
}

fn injection_decision(pod: &Value, config: &InjectorConfig) -> InjectionDecision {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    let labels = pod.pointer("/metadata/labels").and_then(Value::as_object);

    if inject_metadata_value_blocks_injection(
        annotations.and_then(|m| m.get("sidecar.istio.io/inject")),
    ) {
        log_unrecognized_inject_annotation(annotations, "sidecar.istio.io/inject");
        return InjectionDecision::SkipNotSelected;
    }
    if inject_metadata_value_blocks_injection(annotations.and_then(|m| m.get("ferrum.io/inject"))) {
        log_unrecognized_inject_annotation(annotations, "ferrum.io/inject");
        return InjectionDecision::SkipNotSelected;
    }
    if mesh_metadata_value_blocks_injection(labels.and_then(|m| m.get("ferrum.io/mesh"))) {
        log_unrecognized_mesh_label(labels);
        return InjectionDecision::SkipNotSelected;
    }

    // A `hostNetwork: true` pod shares the NODE's network namespace, so every
    // pod-scoped mesh surface becomes node-scoped:
    //
    // * The `CaptureMode::Iptables` init container runs `IptablesPlan` with
    //   `NET_ADMIN`+`NET_RAW` and appends `nat/PREROUTING` + `nat/OUTPUT` jumps
    //   into what is really the node's own nat table, redirecting all node TCP
    //   at `127.0.0.1:15001`/`:15006`. That hijacks kubelet, CNI, DNS, every
    //   other host-network workload, and the node's egress -- and the init
    //   container installs no cleanup trap, so the outage outlives the pod.
    // * Even with capture off (`Ebpf`/`Explicit`), the sidecar's own listeners
    //   (15001/15006, and 15008 for HBONE) would bind on the NODE, colliding
    //   with host ports and exposing a mesh inbound listener node-wide, while
    //   having nothing captured to proxy.
    //
    // So skip the whole injection, not merely the capture half -- this matches
    // Istio's `injectRequired()` host-networking skip. Evaluated BEFORE the
    // opt-in gate so no opt-in spelling #4213 now accepts -- nor
    // `require_annotation=false` -- can re-enable it. (Opt-OUT is honored first
    // above only because it reaches the same skip outcome.)
    if pod_uses_host_network(pod) {
        return InjectionDecision::SkipHostNetwork;
    }

    if !config.require_annotation {
        return InjectionDecision::Inject;
    }

    let opted_in =
        inject_metadata_value_opts_in(annotations.and_then(|m| m.get("ferrum.io/inject")))
            || inject_metadata_value_opts_in(
                annotations.and_then(|m| m.get("sidecar.istio.io/inject")),
            )
            || mesh_metadata_value_opts_in(labels.and_then(|m| m.get("ferrum.io/mesh")));

    if opted_in {
        InjectionDecision::Inject
    } else {
        InjectionDecision::SkipNotSelected
    }
}

/// Whether the pod requests the node's network namespace.
///
/// The apiserver serializes `spec.hostNetwork` as a JSON boolean, but this
/// guard protects a node-wide outage, so non-canonical spellings from a
/// hand-rolled or proxied AdmissionReview must not slip past into the iptables
/// path. Any value the injector cannot interpret is treated as host-network so
/// injection is skipped (fail closed).
fn pod_uses_host_network(pod: &Value) -> bool {
    match pod.pointer("/spec/hostNetwork") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => host_network_from_string(value),
        Some(Value::Number(number)) => host_network_from_number(number),
        Some(_) => true,
    }
}

fn host_network_from_string(value: &str) -> bool {
    if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes") || value == "1" {
        return true;
    }
    // Only an explicit false/0 clears the guard; every other spelling fails
    // closed as host-network.
    !(value.eq_ignore_ascii_case("false") || value == "0")
}

fn host_network_from_number(number: &serde_json::Number) -> bool {
    if let Some(value) = number.as_i64() {
        value != 0
    } else if let Some(value) = number.as_u64() {
        value != 0
    } else if let Some(value) = number.as_f64() {
        value != 0.0
    } else {
        true
    }
}

fn metadata_string_value(value: Option<&Value>) -> Option<Result<&str, ()>> {
    match value {
        None => None,
        Some(Value::String(raw)) => Some(Ok(raw.as_str())),
        Some(_) => Some(Err(())),
    }
}

fn inject_metadata_value_blocks_injection(value: Option<&Value>) -> bool {
    match metadata_string_value(value) {
        None => false,
        Some(Ok(raw)) => inject_annotation_blocks_injection(Some(raw)),
        Some(Err(())) => true,
    }
}

fn mesh_metadata_value_blocks_injection(value: Option<&Value>) -> bool {
    match metadata_string_value(value) {
        None => false,
        Some(Ok(raw)) => mesh_label_blocks_injection(Some(raw)),
        Some(Err(())) => true,
    }
}

fn inject_metadata_value_opts_in(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(raw)) => inject_annotation_opts_in(Some(raw.as_str())),
        _ => false,
    }
}

fn mesh_metadata_value_opts_in(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(raw)) => mesh_label_opts_in(Some(raw.as_str())),
        _ => false,
    }
}

/// Best-effort pod identity for skip logs. Controller-created pods reach a
/// CREATE admission with only `generateName` set, so fall back to it before
/// giving up.
fn pod_display_name(pod: &Value) -> &str {
    pod.pointer("/metadata/name")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            pod.pointer("/metadata/generateName")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or("<unnamed>")
}

fn reject_reserved_name_conflicts(pod: &Value, config: &InjectorConfig) -> Result<(), String> {
    if named_container(pod, "/spec/containers", SIDECAR_CONTAINER_NAME).is_some() {
        return Err(
            "pod spec already defines reserved container name ferrum-edge in spec.containers; \
Ferrum now injects a Kubernetes native sidecar under spec.initContainers \
(restartPolicy: Always, Kubernetes 1.29+). Recreate the pod so the webhook \
can inject the new shape"
                .to_string(),
        );
    }

    if named_container(pod, "/spec/initContainers", SIDECAR_CONTAINER_NAME).is_some() {
        return Err(
            "pod spec already defines reserved init container name ferrum-edge; refusing injection"
                .to_string(),
        );
    }

    if config.spire_agent_socket.is_some()
        && pod
            .pointer("/spec/volumes")
            .and_then(Value::as_array)
            .is_some_and(|volumes| {
                volumes.iter().any(|volume| {
                    volume.get("name").and_then(Value::as_str)
                        == Some(SPIRE_AGENT_SOCKET_VOLUME_NAME)
                })
            })
    {
        return Err(
            "pod spec already defines reserved volume name ferrum-spire-agent-socket; \
refusing injection"
                .to_string(),
        );
    }

    if config.capture_mode == CaptureMode::Iptables
        && named_container(pod, "/spec/initContainers", INIT_CONTAINER_NAME).is_some()
    {
        return Err(
            "pod spec already defines reserved init container name ferrum-edge-init; \
refusing injection"
                .to_string(),
        );
    }

    Ok(())
}

fn log_unrecognized_inject_annotation(
    annotations: Option<&serde_json::Map<String, Value>>,
    key: &str,
) {
    let Some(value) = annotations.and_then(|m| m.get(key)) else {
        return;
    };
    match value {
        Value::String(raw) if inject_annotation_is_unrecognized(Some(raw.as_str())) => {
            warn!(
                annotation = key,
                value = raw.as_str(),
                "Unrecognized inject annotation bool; refusing injection (fail closed)"
            );
        }
        value if !matches!(value, Value::String(_)) => {
            warn!(
                annotation = key,
                "Non-string inject annotation; refusing injection (fail closed)"
            );
        }
        _ => {}
    }
}

fn log_unrecognized_mesh_label(labels: Option<&serde_json::Map<String, Value>>) {
    let Some(value) = labels.and_then(|m| m.get("ferrum.io/mesh")) else {
        return;
    };
    match value {
        Value::String(raw) if mesh_label_is_unrecognized(Some(raw.as_str())) => {
            warn!(
                label = "ferrum.io/mesh",
                value = raw.as_str(),
                "Unrecognized mesh label; refusing injection (fail closed)"
            );
        }
        value if !matches!(value, Value::String(_)) => {
            warn!(
                label = "ferrum.io/mesh",
                "Non-string mesh label; refusing injection (fail closed)"
            );
        }
        _ => {}
    }
}

/// Label a pod whose sidecar is opened for scraping (issue #8057) with the
/// injector's owner, so a PodMonitor selects only the pods its own release
/// opened and two releases sharing one Prometheus never scrape a pod twice. A
/// no-op when the scrape is off or the label already carries the owner.
fn add_sidecar_metrics_label(
    pod: &Value,
    config: &InjectorConfig,
    patch: &mut Vec<JsonPatchOperation>,
) -> Result<(), String> {
    let Some(metrics) = &config.sidecar_metrics else {
        return Ok(());
    };
    match pod.pointer("/metadata/labels") {
        None | Some(Value::Null) => patch.push(JsonPatchOperation {
            op: "add",
            path: "/metadata/labels".to_string(),
            value: Some(Value::Object(serde_json::Map::from_iter([(
                SIDECAR_METRICS_LABEL.to_string(),
                Value::String(metrics.owner.clone()),
            )]))),
        }),
        Some(Value::Object(labels)) => {
            if labels.get(SIDECAR_METRICS_LABEL).and_then(Value::as_str)
                == Some(metrics.owner.as_str())
            {
                return Ok(());
            }
            patch.push(JsonPatchOperation {
                op: "add",
                path: "/metadata/labels/ferrum.io~1sidecar-metrics".to_string(),
                value: Some(Value::String(metrics.owner.clone())),
            });
        }
        Some(_) => {
            return Err(
                "pod metadata.labels is not an object; refusing injection rather than emitting \
a patch Kubernetes would reject"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn ensure_metadata_annotations(pod: &Value, patch: &mut Vec<JsonPatchOperation>) {
    if pod.pointer("/metadata/annotations").is_none() {
        patch.push(JsonPatchOperation {
            op: "add",
            path: "/metadata/annotations".to_string(),
            value: Some(json!({})),
        });
    }
}

fn require_application_containers(pod: &Value) -> Result<(), String> {
    match pod.pointer("/spec/containers") {
        Some(Value::Array(containers)) if !containers.is_empty() => Ok(()),
        Some(Value::Array(_)) | None => Err(
            "pod spec has no application containers; refusing to inject a native sidecar \
that Kubernetes would reject (a Pod must have at least one non-sidecar container)"
                .to_string(),
        ),
        Some(_) => Err(
            "pod spec.containers is not an array; refusing injection rather than emitting \
a patch Kubernetes would reject"
                .to_string(),
        ),
    }
}

fn ensure_init_containers(pod: &Value, patch: &mut Vec<JsonPatchOperation>) -> Result<(), String> {
    match pod.pointer("/spec/initContainers") {
        None => {
            patch.push(JsonPatchOperation {
                op: "add",
                path: "/spec/initContainers".to_string(),
                value: Some(json!([])),
            });
            Ok(())
        }
        Some(Value::Array(_)) => Ok(()),
        Some(_) => Err(
            "pod spec.initContainers is not an array; refusing injection rather than \
emitting a patch Kubernetes would reject"
                .to_string(),
        ),
    }
}

fn named_container<'a>(pod: &'a Value, pointer: &str, name: &str) -> Option<&'a Value> {
    pod.pointer(pointer)
        .and_then(Value::as_array)
        .and_then(|containers| {
            containers
                .iter()
                .find(|container| container.get("name").and_then(Value::as_str) == Some(name))
        })
}

fn pod_namespace(
    pod: &Value,
    admission_namespace: Option<&str>,
    config: &InjectorConfig,
) -> String {
    admission_namespace
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            pod.pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or(&config.namespace)
        .to_string()
}

fn pod_service_account(pod: &Value) -> &str {
    pod.pointer("/spec/serviceAccountName")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("default")
}

fn workload_spiffe_id(config: &InjectorConfig, pod: &Value, namespace: &str) -> String {
    format!(
        "spiffe://{}/ns/{namespace}/sa/{}",
        config.trust_domain,
        pod_service_account(pod)
    )
}

/// Whether the injected **Sidecar** should capture+relay UDP egress.
///
/// **Enabled (#1808).** The Sidecar mesh-mTLS datagram relay
/// (`MeshMtlsConnectionPool::open_datagram_tunnel`) makes Sidecar the FIRST
/// topology with a working end-to-end UDP path: the mesh runtime binds the UDP
/// capture listener for Sidecar (`MeshRuntimeConfig::udp_capture_listener` is
/// Sidecar-only), the egress datapath relays each captured datagram over a
/// `udp`-marked mesh-mTLS CONNECT (`:15006`), and the destination unframes it
/// into a local `UdpSocket`. The injector only ever produces **Sidecar** pods
/// (`FERRUM_MESH_TOPOLOGY=sidecar`), so this central switch ENABLES the three
/// pod-side surfaces TOGETHER — the init container's UDP TPROXY rules, the
/// sidecar's runtime-enable env (`FERRUM_MESH_CAPTURE_UDP_ENABLED`/`_PORT`/
/// `_TPROXY_MARK`), and the transparent-bind capability (`NET_ADMIN`) — so an
/// injected Sidecar with `udp_capture_enabled` both binds the listener and
/// diverts UDP into it, matching the runtime listener gate. All three remain
/// behind the operator's `udp_capture_enabled` flag (default-off). (The
/// node-agent / ambient host-netns path installs no UDP TPROXY rules — see
/// `capture::udp_tproxy_commands_for_family`'s `host_netns` short-circuit — and
/// Ambient uses the per-pod-netns producer (#2013), so this gate does NOT touch
/// that path.)
const fn sidecar_udp_capture_supported() -> bool {
    true
}

/// Whether an injected Sidecar should ACTUALLY receive the pod-side UDP capture
/// surfaces (init TPROXY rules + runtime-enable env + `NET_ADMIN`). Beyond the
/// operator's `udp_capture_enabled` flag and the central
/// [`sidecar_udp_capture_supported`] switch, this REQUIRES `CaptureMode::Iptables`
/// (codex r1): the UDP TPROXY producer is the iptables init container, which
/// `build_sidecar_patch_for_namespace` only adds in `CaptureMode::Iptables`; the
/// eBPF path is TCP-only with no UDP producer, and `Explicit` mode installs no
/// init container at all. In those modes, enabling the flag would bind a
/// transparent UDP listener with NOTHING feeding it (UDP never captured/relayed
/// despite the opt-in), so gate the three surfaces on the iptables producer.
fn sidecar_udp_capture_active(config: &InjectorConfig) -> bool {
    config.udp_capture_enabled
        && sidecar_udp_capture_supported()
        && config.capture_mode == CaptureMode::Iptables
}

/// Whether this pod's rendered capture plan contains `ip6tables` REDIRECT
/// rules, so the sidecar must plan an IPv6-capable TCP capture listener
/// (issue #4271). Every iptables-captured pod does unless the operator set
/// `FERRUM_MESH_IP6TABLES_ENABLED=false`; a pod that turns out to have no IPv6
/// drops the IPv6 half of the listener plan at bind time.
///
/// Gated on `CaptureMode::Iptables` for the same reason
/// [`sidecar_udp_capture_active`] is: the netfilter rules come from the iptables
/// init container, which `build_sidecar_patch_for_namespace` only adds in that
/// mode, so no other mode can produce the IPv6 REDIRECTs this flag describes.
///
/// A `capture_config` error resolves to `false` here rather than being
/// propagated: the same call inside [`init_container`] fails the whole
/// admission, so the sidecar env is never rendered from a config this rejects.
fn sidecar_capture_ipv6_active(config: &InjectorConfig, pod: &Value) -> bool {
    config.capture_mode == CaptureMode::Iptables
        && capture_config(config, pod)
            .and_then(|capture| IptablesPlan::for_config(&capture))
            .map(|plan| !plan.v6_commands.is_empty())
            .unwrap_or(false)
}

fn sidecar_env(
    config: &InjectorConfig,
    pod: &Value,
    namespace: &str,
    app_probes: &BTreeMap<String, AppProbeSpec>,
) -> Vec<Value> {
    let mut env = vec![
        json!({"name": "FERRUM_MODE", "value": "mesh"}),
        json!({"name": "FERRUM_NAMESPACE", "value": namespace}),
        json!({"name": "FERRUM_MESH_TOPOLOGY", "value": "sidecar"}),
        json!({"name": "FERRUM_MESH_CAPTURE_MODE", "value": format!("{:?}", config.capture_mode).to_ascii_lowercase()}),
        json!({"name": "FERRUM_MESH_WORKLOAD_SPIFFE_ID", "value": workload_spiffe_id(config, pod, namespace)}),
        json!({"name": WORKLOAD_PORTS_ENV, "value": workload_ports_env_value(pod, app_probes)}),
    ];
    // Identity source (issue #7860). The SPIFFE ID above is only the identity
    // the sidecar must hold; without an identity source mesh startup refuses to
    // run. With a configured SPIRE Agent socket the sidecar fetches its SVID
    // over the Workload API from the volume `sidecar_container` mounts.
    if let Some(spire) = &config.spire_agent_socket {
        env.push(json!({"name": "FERRUM_MESH_CA_BACKEND", "value": "spire_agent"}));
        env.push(json!({
            "name": "FERRUM_MESH_SPIRE_AGENT_SOCKET",
            "value": escape_kubernetes_env_value(&spire.socket_path())
        }));
    }
    // Sidecar UDP capture is ENABLED (#1808): the init container installs the UDP
    // TPROXY rules (see `capture_config`) and the mesh runtime binds the UDP
    // listener for Sidecar, so push the runtime-enable env (and the TPROXY mark,
    // kept consistent with the init container's reinjection mark). Routed through
    // the same `sidecar_udp_capture_supported()` switch the rule emission uses so
    // the three pod-side surfaces stay consistent; all gated behind the operator's
    // `udp_capture_enabled` flag (default-off).
    if sidecar_udp_capture_active(config) {
        env.push(json!({"name": "FERRUM_MESH_CAPTURE_UDP_ENABLED", "value": "true"}));
        env.push(json!({
            "name": "FERRUM_MESH_CAPTURE_UDP_PORT",
            "value": config.udp_outbound_port.to_string()
        }));
        env.push(json!({
            "name": "FERRUM_MESH_TPROXY_MARK",
            "value": config.tproxy_mark.to_string()
        }));
    }
    // Tell the sidecar which address families its capture listeners must serve
    // (issue #4271). Without this signal the runtime could bind an IPv4-only
    // listener and every captured IPv6 connection would be refused with
    // `ECONNREFUSED` while the pod reports ready. Derived from the SAME rendered
    // plan the init container runs, so producer and consumer cannot disagree.
    // The operator's opt-out travels as the rule producer's own setting, because
    // the sidecar derives IPv6 capture from its iptables capture mode otherwise.
    if sidecar_capture_ipv6_active(config, pod) {
        env.push(json!({"name": "FERRUM_MESH_CAPTURE_IPV6_ENABLED", "value": "true"}));
    } else if config.capture_mode == CaptureMode::Iptables {
        env.push(json!({
            "name": "FERRUM_MESH_IP6TABLES_ENABLED",
            "value": Ip6TablesMode::Disabled.as_env_value()
        }));
    }
    // Rewritten kubelet application probes (issue #4533). Emitted ONLY when
    // the pod actually has rewritten probes, so an unprobed workload does not
    // open the probe listener at all. `BTreeMap` ordering makes the serialized
    // value stable, which is what lets reinvocation recompute a byte-identical
    // sidecar container.
    // Opt-in Prometheus scrape of the sidecar (issue #8057). These keys are not
    // in `SIDECAR_ENV_KEYS`, so only this setting can open the listener.
    if let Some(scrape) = sidecar_metrics_scrape(config) {
        env.push(json!({"name": "FERRUM_ADMIN_BIND_ADDRESS", "value": scrape.bind_address}));
        env.push(json!({
            "name": "FERRUM_ADMIN_ALLOWED_CIDRS",
            "value": scrape.admin_allowed_cidrs
        }));
        env.push(json!({
            "name": "FERRUM_METRICS_ALLOWED_CIDRS",
            "value": scrape.metrics_allowed_cidrs
        }));
    }
    if !app_probes.is_empty() {
        env.push(json!({
            "name": APP_PROBE_PORT_ENV,
            "value": DEFAULT_APP_PROBE_PORT.to_string()
        }));
        // Serialization of a `BTreeMap<String, AppProbeSpec>` cannot fail: the
        // value is a plain object of owned strings and integers with no
        // non-string map keys and no floats.
        let encoded = serde_json::to_string(app_probes).unwrap_or_else(|_| "{}".to_string());
        env.push(json!({"name": APP_PROBES_ENV, "value": encoded}));
    }
    env.extend(
        config
            .sidecar_env
            .iter()
            .map(|(name, value)| json!({"name": name, "value": value})),
    );
    if let Some(secret_ref) = &config.jwt_secret_ref {
        env.push(json!({
            "name": "FERRUM_CP_DP_GRPC_JWT_SECRET",
            "valueFrom": {
                "secretKeyRef": {
                    "name": secret_ref.name,
                    "key": secret_ref.key
                }
            }
        }));
    }
    // Key id for a trust-bundle control plane (issue #7860): the CP selects the
    // verifying credential by `kid` and refuses a token without one.
    match &config.jwt_key_id {
        Some(JwtKeyIdSource::Static(kid)) => {
            env.push(json!({
                "name": "FERRUM_CP_DP_GRPC_JWT_KEY_ID",
                "value": escape_kubernetes_env_value(kid)
            }));
        }
        Some(JwtKeyIdSource::SecretKey(secret_ref)) => {
            env.push(json!({
                "name": "FERRUM_CP_DP_GRPC_JWT_KEY_ID",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": secret_ref.name,
                        "key": secret_ref.key
                    }
                }
            }));
        }
        None => {}
    }
    env
}

fn sidecar_container(
    config: &InjectorConfig,
    pod: &Value,
    namespace: &str,
    app_probes: &BTreeMap<String, AppProbeSpec>,
) -> Value {
    let probe_host = sidecar_metrics_scrape(config)
        .map_or(SIDECAR_PROBE_LOOPBACK_HOST, |scrape| scrape.probe_host);
    // The sidecar normally drops ALL capabilities (it runs as PROXY_UID). UDP
    // TPROXY capture is the exception (the capture listener binds an
    // `IP_TRANSPARENT` UDP socket, which on Linux needs `NET_ADMIN`). Sidecar UDP
    // capture is ENABLED (#1808): when `udp_capture_enabled` is on the runtime
    // binds the transparent UDP listener and the init container installs the UDP
    // rules, so authorize the transparent bind by adding `NET_ADMIN`. Gated on the
    // same `sidecar_udp_capture_supported()` switch as the listener + rules so the
    // capability appears together with them; otherwise keep the drop-ALL,
    // zero-capability posture.
    let capabilities = if sidecar_udp_capture_active(config) {
        json!({"drop": ["ALL"], "add": ["NET_ADMIN"]})
    } else {
        json!({"drop": ["ALL"]})
    };
    let mut container = json!({
        "name": "ferrum-edge",
        "image": config.sidecar_image,
        "imagePullPolicy": "IfNotPresent",
        "args": ["run"],
        "securityContext": {
            "runAsUser": config.proxy_uid.unwrap_or(DEFAULT_PROXY_UID),
            "runAsNonRoot": true,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": capabilities,
            "seccompProfile": {"type": "RuntimeDefault"}
        },
        "resources": {
            "requests": {
                "cpu": config.sidecar_resources.cpu_request.as_str(),
                "memory": config.sidecar_resources.memory_request.as_str()
            },
            "limits": {
                "cpu": config.sidecar_resources.cpu_limit.as_str(),
                "memory": config.sidecar_resources.memory_limit.as_str()
            }
        },
        "ports": [
            {"containerPort": 15001, "name": "outbound"},
            {"containerPort": 15006, "name": "inbound"}
        ],
        "restartPolicy": "Always",
        "startupProbe": sidecar_exec_health_probe(
            probe_host,
            SIDECAR_STARTUP_PROBE_PERIOD_SECONDS,
            SIDECAR_STARTUP_PROBE_FAILURE_THRESHOLD,
        ),
        "readinessProbe": sidecar_exec_health_probe(
            probe_host,
            SIDECAR_READINESS_PROBE_PERIOD_SECONDS,
            SIDECAR_READINESS_PROBE_FAILURE_THRESHOLD,
        ),
        "env": sidecar_env(config, pod, namespace, app_probes)
    });
    if sidecar_metrics_scrape(config).is_some()
        && let Some(ports) = container.get_mut("ports").and_then(Value::as_array_mut)
    {
        ports.push(json!({
            "containerPort": SIDECAR_ADMIN_PORT,
            "name": SIDECAR_METRICS_PORT_NAME
        }));
    }
    if let Some(spire) = &config.spire_agent_socket
        && let Some(object) = container.as_object_mut()
    {
        object.insert(
            "volumeMounts".to_string(),
            json!([{
                "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
                "mountPath": spire.mount_path,
                "readOnly": true
            }]),
        );
    }
    container
}

/// Escape a literal for a container `env[].value`. Kubernetes expands
/// `$(VAR)` references in that field and reduces `$$` to `$`, so a literal `$`
/// is written as `$$` to reach the process unchanged.
fn escape_kubernetes_env_value(value: &str) -> String {
    value.replace('$', "$$")
}

/// The pod volume that carries the SPIRE Agent socket (issue #7860).
fn spire_agent_socket_volume(spire: &SpireAgentSocketConfig) -> Value {
    match &spire.source {
        SpireAgentSocketSource::HostPath(path) => json!({
            "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
            "hostPath": {"path": path, "type": "Directory"}
        }),
        SpireAgentSocketSource::CsiDriver(driver) => json!({
            "name": SPIRE_AGENT_SOCKET_VOLUME_NAME,
            "csi": {"driver": driver, "readOnly": true}
        }),
    }
}

fn add_spire_agent_socket_volume(
    pod: &Value,
    spire: &SpireAgentSocketConfig,
    patch: &mut Vec<JsonPatchOperation>,
) -> Result<(), String> {
    let volume = spire_agent_socket_volume(spire);
    match pod.pointer("/spec/volumes") {
        None => {
            patch.push(JsonPatchOperation {
                op: "add",
                path: "/spec/volumes".to_string(),
                value: Some(json!([volume])),
            });
            Ok(())
        }
        Some(Value::Array(_)) => {
            patch.push(JsonPatchOperation {
                op: "add",
                path: "/spec/volumes/-".to_string(),
                value: Some(volume),
            });
            Ok(())
        }
        Some(_) => Err(
            "pod spec.volumes is not an array; refusing injection rather than emitting a \
patch Kubernetes would reject"
                .to_string(),
        ),
    }
}

/// Exec probe against loopback admin `/health` (not `/live`). Mesh sets
/// `startup_ready` only after the first admissible slice is applied and
/// capture listeners are bound, so this probe stays unready until traffic
/// can actually be served. Exec targets loopback inside the container and
/// therefore is not captured by inbound iptables redirect: 127.0.0.1, or ::1
/// when an opted-in scrape binds the admin listener to `::` (issue #8057).
fn sidecar_exec_health_probe(host: &str, period_seconds: u64, failure_threshold: u64) -> Value {
    json!({
        "exec": {
            "command": [
                SIDECAR_HEALTH_BINARY,
                "health",
                "-p",
                SIDECAR_HEALTH_ADMIN_PORT,
                "--host",
                host
            ]
        },
        "periodSeconds": period_seconds,
        "timeoutSeconds": 1,
        "failureThreshold": failure_threshold
    })
}

/// Longest setup script passed as one argument, and the size of the pieces of a
/// longer one. Linux refuses to start a program with an argument of 32 pages,
/// 128 KiB with the smallest page size, whatever the total limit is.
const MAX_INIT_SCRIPT_ARG_BYTES: usize = 96 * 1024;

/// Joins its arguments with line breaks and runs the result, for a script that is
/// too long for one argument.
const INIT_SCRIPT_LAUNCHER: &str =
    "IFS=\"\n\"; ferrum_setup=\"$*\"; unset IFS; eval \"$ferrum_setup\"";

/// The arguments of `/bin/sh -c` that run `script`. A pod that lists hundreds of
/// ports has a script that needs more than one.
fn init_script_args(script: String) -> Vec<String> {
    if script.len() <= MAX_INIT_SCRIPT_ARG_BYTES {
        return vec![script];
    }
    // The second argument is `$0`, the name in the shell's own messages.
    let mut args = vec![
        INIT_SCRIPT_LAUNCHER.to_string(),
        "ferrum-edge-init".to_string(),
    ];
    let mut piece = String::new();
    for line in script.split('\n') {
        if !piece.is_empty() && piece.len() + 1 + line.len() > MAX_INIT_SCRIPT_ARG_BYTES {
            args.push(std::mem::take(&mut piece));
        } else if !piece.is_empty() {
            piece.push('\n');
        }
        piece.push_str(line);
    }
    args.push(piece);
    args
}

fn init_container(config: &InjectorConfig, pod: &Value) -> Result<Value, String> {
    let plan = IptablesPlan::for_config(&capture_config(config, pod)?)?;
    let script = plan.script();
    Ok(json!({
        "name": "ferrum-edge-init",
        "image": config.sidecar_image,
        "imagePullPolicy": "IfNotPresent",
        "securityContext": {
            "runAsUser": 0,
            "runAsNonRoot": false,
            "allowPrivilegeEscalation": false,
            // NET_ADMIN already covers everything UDP TPROXY capture needs
            // (the TPROXY + MARK targets, the owner-match, the fwmark `ip rule`,
            // and `ip route add local` into the dedicated table — including the
            // OUTPUT-MARK->lo-reroute->PREROUTING-TPROXY locally-generated egress
            // loop), so no extra capability is required when `udp_capture_enabled`
            // is on. NET_RAW remains for the TCP path.
            "capabilities": {
                "drop": ["ALL"],
                "add": ["NET_ADMIN", "NET_RAW"]
            },
            "seccompProfile": {"type": "RuntimeDefault"}
        },
        "resources": {
            "requests": {
                "cpu": config.init_resources.cpu_request.as_str(),
                "memory": config.init_resources.memory_request.as_str()
            },
            "limits": {
                "cpu": config.init_resources.cpu_limit.as_str(),
                "memory": config.init_resources.memory_limit.as_str()
            }
        },
        "env": [
            {"name": "FERRUM_MESH_CAPTURE_MODE", "value": "iptables"},
            {"name": "FERRUM_MESH_PROXY_UID", "value": config.proxy_uid.unwrap_or(DEFAULT_PROXY_UID).to_string()},
            {"name": "FERRUM_MESH_IP6TABLES_ENABLED", "value": config.ip6tables_mode.as_env_value()}
        ],
        "command": ["/bin/sh", "-c"],
        "args": init_script_args(script)
    }))
}

fn capture_config(config: &InjectorConfig, pod: &Value) -> Result<CaptureConfig, String> {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);

    let mut capture = CaptureConfig::explicit(15006, 15001);
    capture.mode = config.capture_mode;
    capture.proxy_uid = Some(config.proxy_uid.unwrap_or(DEFAULT_PROXY_UID));
    let include_outbound_ports = include_outbound_ports_for_pod(pod)?;
    capture.include_all_outbound_ports = include_outbound_ports.all_ports;
    capture.include_outbound_ports = include_outbound_ports.ports;
    capture.exclude_ports = exclude_outbound_ports_for_pod(config, pod)?;
    capture.exclude_inbound_ports = exclude_inbound_ports_for_pod(config, pod)?;
    // The sidecar's OWN probe port terminates in the sidecar, so a TCP RETURN
    // for it lets nothing bypass the mesh (issue #4533) — but only when the
    // sidecar will actually bind that listener, i.e. when the rewrite produced
    // (or, on reinvocation, recovered) at least one probe registration. A probe
    // that merely LOOKS rewritten with no recorded original is not served, so
    // its port stays captured: an application could otherwise bind 15020 and
    // sit outside mesh mTLS / `mesh_authz`. The exclusion is TCP-only; the
    // probe server speaks no UDP. It covers both address families because the
    // probe listener owns both (`bind_app_probe_listener`).
    if rewrite_app_probes_enabled(pod) && !app_probe_rewrite_for_pod(pod)?.probes.is_empty() {
        capture
            .exclude_inbound_tcp_ports_v4
            .push(DEFAULT_APP_PROBE_PORT);
        capture
            .exclude_inbound_tcp_ports_v6
            .push(DEFAULT_APP_PROBE_PORT);
    }
    // An opted-in sidecar scrape (issue #8057) terminates on the sidecar's own
    // admin listener, which admits only the configured sources; inbound capture
    // would otherwise redirect the scrape into the mesh mTLS listener. Only the
    // address families the scrape uses are excluded: with an IPv4-only list the
    // sidecar binds `0.0.0.0` and owns no IPv6 socket on the port, so IPv6 stays
    // captured like any other port.
    if let Some(scrape) = sidecar_metrics_scrape(config) {
        if scrape.ipv4_sources {
            capture
                .exclude_inbound_tcp_ports_v4
                .push(SIDECAR_ADMIN_PORT);
        }
        if scrape.ipv6_sources {
            capture
                .exclude_inbound_tcp_ports_v6
                .push(SIDECAR_ADMIN_PORT);
        }
    }
    capture.ip6tables_mode = config.ip6tables_mode;
    // UDP TPROXY capture (F3 §3.3 Stage 2), flag-gated default-off. When off the
    // emitted plan contains no mangle/TPROXY rules at all. Sidecar UDP egress is
    // ENABLED (#1808) and the injector only produces Sidecar pods, so the rules
    // are installed whenever the operator sets `udp_capture_enabled`: the mesh
    // runtime binds the Sidecar UDP listener and the egress datapath relays the
    // datagram over a mesh-mTLS CONNECT. Routed through the same
    // `sidecar_udp_capture_supported()` switch as the runtime-enable env and the
    // transparent-bind capability so the three pod-side surfaces stay consistent.
    capture.udp_capture_enabled = sidecar_udp_capture_active(config);
    capture.udp_outbound_port = config.udp_outbound_port;
    capture.tproxy_mark = config.tproxy_mark;
    capture.udp_dns_capture_enabled = config.udp_dns_capture_enabled;

    // CIDR resolution layered on top of injector-level defaults. These lists
    // scope OUTBOUND capture only; inbound capture covers both address families
    // whatever they contain.
    //   - `includeOutboundIPRanges` REPLACES the env-derived include list when
    //     present (Istio semantics: include-overrides-include).
    //   - `excludeOutboundIPRanges` APPENDS to the env-derived exclude list.
    //
    // An annotation that parses to zero CIDRs (e.g. `""`, `" , , "`, `","`) is
    // treated as absent and falls through to the env-derived include list.
    // Without this guard the catch-all `-d <cidr> -j REDIRECT` rules would not
    // be emitted at all and ALL outbound traffic would silently bypass the
    // proxy.
    let include_annotation = annotations
        .and_then(|m| m.get(ISTIO_INCLUDE_OUTBOUND_IP_RANGES_ANNOTATION))
        .and_then(Value::as_str);
    let include_annotation_cidrs = include_annotation.map(|raw| parse_cidr_list_env(Some(raw)));
    let (resolved_include, include_cidrs_explicit) = match include_annotation_cidrs {
        Some(cidrs) if !cidrs.is_empty() => {
            validate_cidr_list(&cidrs).map_err(|e| {
                format!("invalid {ISTIO_INCLUDE_OUTBOUND_IP_RANGES_ANNOTATION}: {e}")
            })?;
            (cidrs, true)
        }
        _ if !config.include_outbound_cidrs.is_empty() => {
            (config.include_outbound_cidrs.clone(), true)
        }
        _ => (
            Vec::from(DEFAULT_SIDECAR_INCLUDE_CIDRS.map(str::to_string)),
            false,
        ),
    };
    capture.include_cidrs = resolved_include;
    capture.include_cidrs_explicit = include_cidrs_explicit;

    let mut resolved_exclude = config.exclude_outbound_cidrs.clone();
    if let Some(raw) = annotations
        .and_then(|m| m.get(ISTIO_EXCLUDE_OUTBOUND_IP_RANGES_ANNOTATION))
        .and_then(Value::as_str)
    {
        let annotation_cidrs = parse_cidr_list_env(Some(raw));
        if !annotation_cidrs.is_empty() {
            validate_cidr_list(&annotation_cidrs).map_err(|e| {
                format!("invalid {ISTIO_EXCLUDE_OUTBOUND_IP_RANGES_ANNOTATION}: {e}")
            })?;
            resolved_exclude.extend(annotation_cidrs);
        }
    }
    // Deduplicate while preserving order so iptables rule emission stays stable.
    let mut seen = std::collections::HashSet::new();
    resolved_exclude.retain(|cidr| seen.insert(cidr.clone()));
    capture.exclude_cidrs = resolved_exclude;

    Ok(capture)
}

// includeOutboundPorts is annotation-only: unlike excludeOutboundPorts, there
// is no injector-level/env default that seeds this list. The parser lives in
// `crate::capture` so the node-agent eBPF backend (`src/modes/node_agent.rs`)
// reads the same annotations through the same code path.
fn include_outbound_ports_for_pod(pod: &Value) -> Result<IncludeOutboundPorts, String> {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    let lookup = |key: &'static str| -> (&'static str, Option<&str>) {
        let value = annotations
            .and_then(|annotations| annotations.get(key))
            .and_then(Value::as_str);
        (key, value)
    };
    include_outbound_ports_from_annotations([
        lookup(ISTIO_INCLUDE_OUTBOUND_PORTS_ANNOTATION),
        lookup(FERRUM_INCLUDE_OUTBOUND_PORTS_ANNOTATION),
    ])
}

fn exclude_outbound_ports_for_pod(
    config: &InjectorConfig,
    pod: &Value,
) -> Result<Vec<u16>, String> {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    let mut ports = config.exclude_outbound_ports.clone();
    for key in [
        ISTIO_EXCLUDE_OUTBOUND_PORTS_ANNOTATION,
        FERRUM_EXCLUDE_OUTBOUND_PORTS_ANNOTATION,
    ] {
        let annotation_ports = parse_port_list(
            annotations
                .and_then(|annotations| annotations.get(key))
                .and_then(Value::as_str),
        )
        .map_err(|e| format!("invalid {key}: {e}"))?;
        ports.extend(annotation_ports);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

fn exclude_inbound_ports_for_pod(config: &InjectorConfig, pod: &Value) -> Result<Vec<u16>, String> {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    let mut ports = config.exclude_inbound_ports.clone();
    for key in [
        ISTIO_EXCLUDE_INBOUND_PORTS_ANNOTATION,
        FERRUM_EXCLUDE_INBOUND_PORTS_ANNOTATION,
    ] {
        let annotation_ports = parse_port_list(
            annotations
                .and_then(|annotations| annotations.get(key))
                .and_then(Value::as_str),
        )
        .map_err(|e| format!("invalid {key}: {e}"))?;
        ports.extend(annotation_ports);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Whether kubelet application probes are rewritten for this pod.
///
/// Default ON. `ferrum.io/rewriteAppProbes: "false"` (or Istio's
/// `sidecar.istio.io/rewriteAppHTTPProbers: "false"`) opts out, which leaves
/// the probes pointing at the application ports AND leaves those ports
/// captured — under `STRICT` PeerAuthentication such a probe fails, which is
/// the documented cost of the opt-out.
fn rewrite_app_probes_enabled(pod: &Value) -> bool {
    let annotations = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    for key in [
        FERRUM_REWRITE_APP_PROBES_ANNOTATION,
        ISTIO_REWRITE_APP_PROBES_ANNOTATION,
    ] {
        let raw = annotations
            .and_then(|annotations| annotations.get(key))
            .and_then(Value::as_str);
        if let Some(raw) = raw
            && raw.trim().eq_ignore_ascii_case("false")
        {
            return false;
        }
    }
    true
}

/// The result of walking a pod's application probes (issue #4533).
#[derive(Debug, Default)]
struct AppProbeRewrite {
    /// One `replace` per rewritten probe, addressed against the INCOMING pod.
    /// Emitted before the sidecar / init-container inserts so the
    /// `spec.initContainers` indices these paths carry are still the ones the
    /// apiserver sees.
    patches: Vec<JsonPatchOperation>,
    /// Original handlers keyed `<container>/<probeField>`, handed to the
    /// sidecar as `FERRUM_MESH_APP_PROBES`.
    probes: BTreeMap<String, AppProbeSpec>,
}

/// Rewrite every application `httpGet` / `tcpSocket` / `grpc` probe to target
/// the sidecar's probe port, recording the original handler.
///
/// `exec` probes are untouched: they run inside the container and are never
/// captured. The injected `ferrum-edge` / `ferrum-edge-init` containers are
/// skipped — the sidecar keeps its own loopback `exec` health probes.
///
/// **Reinvocation.** A probe already carrying the rewritten shape has its
/// original recovered from the already-injected sidecar's own
/// `FERRUM_MESH_APP_PROBES`, so a second admission of an injected pod
/// recomputes a byte-identical sidecar container and emits no patch.
fn app_probe_rewrite_for_pod(pod: &Value) -> Result<AppProbeRewrite, String> {
    let mut rewrite = AppProbeRewrite::default();
    if !rewrite_app_probes_enabled(pod) {
        return Ok(rewrite);
    }
    let already_recorded = recorded_app_probes(pod);
    for pointer in APP_PROBE_CONTAINER_LIST_POINTERS {
        let Some(containers) = pod.pointer(pointer).and_then(Value::as_array) else {
            continue;
        };
        for (index, container) in containers.iter().enumerate() {
            let container_name = container_display_name(container);
            if container_name == SIDECAR_CONTAINER_NAME || container_name == INIT_CONTAINER_NAME {
                continue;
            }
            for probe_field in CONTAINER_PROBE_FIELDS {
                let Some(probe) = container.get(probe_field) else {
                    continue;
                };
                if !probe.is_object() {
                    continue;
                }
                let key = app_probe_key(container_name, probe_field);
                if probe_is_already_rewritten(probe, container_name, probe_field) {
                    if let Some(spec) = already_recorded.get(&key) {
                        rewrite.probes.insert(key, spec.clone());
                    } else {
                        warn!(
                            container = container_name,
                            probe = probe_field,
                            "Pod already carries a Ferrum-rewritten kubelet probe but the \
                             injected sidecar records no original handler for it; leaving the \
                             probe unchanged"
                        );
                    }
                    continue;
                }
                let Some(spec) =
                    app_probe_spec_for_probe(container, container_name, probe_field, probe)?
                else {
                    continue;
                };
                validate_probe_container_name(container_name)?;
                rewrite.probes.insert(key, spec);
                rewrite.patches.push(JsonPatchOperation {
                    op: "replace",
                    path: format!("{pointer}/{index}/{probe_field}"),
                    value: Some(rewritten_probe_value(probe, container_name, probe_field)),
                });
            }
        }
    }
    Ok(rewrite)
}

/// Originals recorded on an already-injected pod's sidecar. Best effort: an
/// unparseable value yields an empty map, which leaves those probes untouched
/// rather than silently pointing them somewhere else.
fn recorded_app_probes(pod: &Value) -> BTreeMap<String, AppProbeSpec> {
    recorded_sidecar_env(pod, APP_PROBES_ENV)
        .and_then(|raw| crate::modes::mesh::app_probe::parse_app_probes(raw).ok())
        .unwrap_or_default()
}

/// The literal value of `name` on an already-injected pod's sidecar.
fn recorded_sidecar_env<'a>(pod: &'a Value, name: &str) -> Option<&'a str> {
    named_container(pod, "/spec/initContainers", SIDECAR_CONTAINER_NAME)?
        .get("env")
        .and_then(Value::as_array)?
        .iter()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))?
        .get("value")
        .and_then(Value::as_str)
}

/// The ports the application serves, for [`WORKLOAD_PORTS_ENV`].
///
/// They are the container ports the control plane reads for the pod's workload
/// record (application containers and native sidecars), plus the original port
/// of every probe this webhook rewrote, which the application serves whether or
/// not it declares it.
///
/// A value already recorded on this pod is kept, so a webhook reinvocation
/// computes the same sidecar container even if another webhook added a
/// container in between.
fn workload_ports_env_value(pod: &Value, app_probes: &BTreeMap<String, AppProbeSpec>) -> String {
    if let Ok(Some(recorded)) = parse_workload_ports(recorded_sidecar_env(pod, WORKLOAD_PORTS_ENV))
    {
        return format_workload_ports(&recorded);
    }
    let containers = |pointer: &str| {
        pod.pointer(pointer)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let native_sidecars = containers("/spec/initContainers").filter(|container| {
        container.get("restartPolicy").and_then(Value::as_str) == Some("Always")
            && !matches!(
                container_display_name(container),
                SIDECAR_CONTAINER_NAME | INIT_CONTAINER_NAME
            )
    });
    let mut ports: BTreeSet<u16> = containers("/spec/containers")
        .chain(native_sidecars)
        .filter_map(|container| container.get("ports").and_then(Value::as_array))
        .flatten()
        .filter_map(|port| port.get("containerPort").and_then(json_value_port_number))
        .collect();
    for probe in app_probes.values() {
        ports.extend(probe.http_get.as_ref().map(|handler| handler.port));
        ports.extend(probe.tcp_socket.as_ref().map(|handler| handler.port));
        ports.extend(probe.grpc.as_ref().map(|handler| handler.port));
    }
    ports.remove(&0);
    format_workload_ports(&ports)
}

/// Whether this probe already carries the shape this webhook emits.
fn probe_is_already_rewritten(probe: &Value, container_name: &str, probe_field: &str) -> bool {
    let Some(http_get) = probe.get("httpGet") else {
        return false;
    };
    let path_matches = http_get.get("path").and_then(Value::as_str)
        == Some(app_probe_path(container_name, probe_field).as_str());
    let port_matches = http_get
        .get("port")
        .and_then(json_value_port_number)
        .is_some_and(|port| port == DEFAULT_APP_PROBE_PORT);
    path_matches && port_matches
}

/// The probe Kubernetes sees after the rewrite: the original timing fields
/// (`initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`,
/// `failureThreshold`, `successThreshold`, and anything else the pod set)
/// preserved verbatim, with the handler replaced.
fn rewritten_probe_value(probe: &Value, container_name: &str, probe_field: &str) -> Value {
    let mut rewritten = probe.clone();
    if let Some(map) = rewritten.as_object_mut() {
        map.remove("httpGet");
        map.remove("tcpSocket");
        map.remove("grpc");
        map.insert(
            "httpGet".to_string(),
            json!({
                "path": app_probe_path(container_name, probe_field),
                "port": DEFAULT_APP_PROBE_PORT,
                "scheme": "HTTP"
            }),
        );
    }
    rewritten
}

/// Project one probe handler into the recorded original, resolving named ports
/// against that container's `ports`. `Ok(None)` means "not a rewritable
/// handler" (`exec`, or a probe with no handler at all).
fn app_probe_spec_for_probe(
    container: &Value,
    container_name: &str,
    probe_field: &str,
    probe: &Value,
) -> Result<Option<AppProbeSpec>, String> {
    let timeout_seconds = probe
        .get("timeoutSeconds")
        .and_then(json_value_positive_u64)
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECONDS);

    if let Some(http_get) = probe.get("httpGet") {
        let port = resolve_probe_handler_port(
            container,
            container_name,
            probe_field,
            "httpGet",
            http_get,
        )?;
        let scheme = match http_get.get("scheme").and_then(Value::as_str) {
            Some(raw) if raw.eq_ignore_ascii_case("HTTPS") => AppProbeScheme::Https,
            _ => AppProbeScheme::Http,
        };
        let path = http_get
            .get("path")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .unwrap_or("/")
            .to_string();
        let host = http_get
            .get("host")
            .and_then(Value::as_str)
            .filter(|host| !host.trim().is_empty())
            .map(str::to_string);
        let mut http_headers = Vec::new();
        if let Some(headers) = http_get.get("httpHeaders").and_then(Value::as_array) {
            for header in headers {
                let Some(name) = header.get("name").and_then(Value::as_str) else {
                    continue;
                };
                http_headers.push(AppProbeHeader {
                    name: name.to_string(),
                    value: header
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        }
        return Ok(Some(AppProbeSpec::from_http_get(
            AppProbeHttpGet {
                path,
                port,
                scheme,
                host,
                http_headers,
            },
            timeout_seconds,
        )));
    }

    if let Some(tcp_socket) = probe.get("tcpSocket") {
        let port = resolve_probe_handler_port(
            container,
            container_name,
            probe_field,
            "tcpSocket",
            tcp_socket,
        )?;
        return Ok(Some(AppProbeSpec::from_tcp_socket(
            AppProbeTcpSocket { port },
            timeout_seconds,
        )));
    }

    // `GRPCAction.port` is a REQUIRED int32 and kubelet opens an ordinary TCP
    // connection to `podIP:<port>` to speak grpc.health.v1 (issue #4533). It is
    // rewritten like any other captured probe; the sidecar performs the health
    // RPC over loopback instead.
    if let Some(grpc) = probe.get("grpc") {
        let port =
            resolve_probe_handler_port(container, container_name, probe_field, "grpc", grpc)?;
        let service = grpc
            .get("service")
            .and_then(Value::as_str)
            .map(str::to_string);
        return Ok(Some(AppProbeSpec::from_grpc(
            AppProbeGrpc { port, service },
            timeout_seconds,
        )));
    }

    Ok(None)
}

fn json_value_positive_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64().filter(|seconds| *seconds > 0),
        Value::String(raw) => raw.trim().parse::<u64>().ok().filter(|s| *s > 0),
        _ => None,
    }
}

fn container_display_name(container: &Value) -> &str {
    container
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("<unnamed>")
}

fn resolve_probe_handler_port(
    container: &Value,
    container_name: &str,
    probe_field: &str,
    handler: &str,
    handler_value: &Value,
) -> Result<u16, String> {
    let Some(port) = handler_value.get("port") else {
        return Err(format!(
            "container {container_name:?} {probe_field}.{handler} is missing port; \
refusing injection"
        ));
    };
    match port {
        Value::Number(number) => json_u16_port(number).ok_or_else(|| {
            format!(
                "container {container_name:?} {probe_field}.{handler} port is not \
an integer in 1-65535; refusing injection"
            )
        }),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "container {container_name:?} {probe_field}.{handler} port is \
empty; refusing injection"
                ));
            }
            if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                parse_numeric_probe_port(trimmed).ok_or_else(|| {
                    format!(
                        "container {container_name:?} {probe_field}.{handler} port \
{trimmed:?} is not an integer in 1-65535; refusing injection"
                    )
                })
            } else {
                resolve_named_container_port(container, container_name, probe_field, trimmed)
            }
        }
        _ => Err(format!(
            "container {container_name:?} {probe_field}.{handler} port must be a \
number or name; refusing injection"
        )),
    }
}

fn json_u16_port(number: &serde_json::Number) -> Option<u16> {
    number
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
}

fn parse_numeric_probe_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|port| *port != 0)
}

fn resolve_named_container_port(
    container: &Value,
    container_name: &str,
    probe_field: &str,
    port_name: &str,
) -> Result<u16, String> {
    let unresolved = || {
        format!(
            "container {container_name:?} {probe_field} names port {port_name:?} \
which is not declared in the container ports; refusing injection so the \
kubelet probe is not captured by inbound mesh redirect"
        )
    };
    let Some(declared_ports) = container.get("ports").and_then(Value::as_array) else {
        return Err(unresolved());
    };
    let mut resolved = None;
    for declared in declared_ports {
        if declared.get("name").and_then(Value::as_str) != Some(port_name) {
            continue;
        }
        let Some(container_port) = declared
            .get("containerPort")
            .and_then(json_value_port_number)
        else {
            return Err(format!(
                "container {container_name:?} port {port_name:?} has a \
containerPort that is not an integer in 1-65535; refusing injection"
            ));
        };
        match resolved {
            Some(existing) if existing != container_port => {
                return Err(format!(
                    "container {container_name:?} declares port name {port_name:?} \
on more than one containerPort; refusing injection"
                ));
            }
            Some(_) => {}
            None => resolved = Some(container_port),
        }
    }
    resolved.ok_or_else(unresolved)
}

fn json_value_port_number(value: &Value) -> Option<u16> {
    match value {
        Value::Number(number) => json_u16_port(number),
        Value::String(raw) => parse_numeric_probe_port(raw.trim()),
        _ => None,
    }
}

fn json_response(status: StatusCode, value: Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

fn response(status: StatusCode, body: impl Into<String>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.into())));
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EnvConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::task::JoinHandle;
    use tokio::time::{Duration, timeout};

    #[test]
    fn sidecar_env_keys_skip_rejected_dp_tls_no_verify() {
        // `EnvConfig` rejects `FERRUM_DP_GRPC_TLS_NO_VERIFY=true` in every
        // mode, so forwarding it into sidecars could only be a no-op or break
        // every injected pod (#7252).
        assert!(!SIDECAR_ENV_KEYS.contains(&"FERRUM_DP_GRPC_TLS_NO_VERIFY"));
        assert!(SIDECAR_ENV_KEYS.contains(&"FERRUM_DP_GRPC_TLS_CA_CERT_PATH"));
    }

    fn test_resources(
        cpu_request: &str,
        memory_request: &str,
        cpu_limit: &str,
        memory_limit: &str,
    ) -> ContainerResourceConfig {
        ContainerResourceConfig::new(cpu_request, memory_request, cpu_limit, memory_limit)
    }

    fn test_config(require_annotation: bool, capture_mode: CaptureMode) -> InjectorConfig {
        InjectorConfig {
            listen_addr: "127.0.0.1:9443".parse().expect("test addr"),
            namespace: "default".to_string(),
            sidecar_image: "ferrum-edge:test-ebpf-tools".to_string(),
            sidecar_env: vec![(
                "FERRUM_DP_CP_GRPC_URLS".to_string(),
                "http://cp:50051".to_string(),
            )],
            jwt_secret_ref: Some(SecretKeyRef {
                name: "ferrum-edge-secrets".to_string(),
                key: "cp-dp-grpc-jwt-secret".to_string(),
            }),
            jwt_key_id: None,
            spire_agent_socket: None,
            sidecar_resources: default_sidecar_resources(),
            init_resources: default_init_resources(),
            require_annotation,
            capture_mode,
            proxy_uid: Some(1337),
            exclude_outbound_ports: Vec::new(),
            exclude_inbound_ports: Vec::new(),
            include_outbound_cidrs: Vec::new(),
            exclude_outbound_cidrs: Vec::new(),
            ip6tables_mode: Ip6TablesMode::Auto,
            udp_capture_enabled: false,
            udp_outbound_port: crate::capture::DEFAULT_UDP_OUTBOUND_PORT,
            tproxy_mark: crate::capture::DEFAULT_TPROXY_MARK,
            udp_dns_capture_enabled: false,
            sidecar_metrics: None,
            trust_domain: "cluster.local".to_string(),
            tls_cert_path: None,
            tls_key_path: None,
            // Tests drive plaintext loopback servers; production fail-closed
            // behavior is covered separately via `from_env_config`.
            allow_plaintext: true,
            tls_handshake_timeout_seconds: 10,
            http_header_read_timeout_seconds: 10,
            admission_review_max_body_bytes: DEFAULT_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB
                * MIB_BYTES,
        }
    }

    // `from_env_config` reads process-global env vars via `resolve_ferrum_var`.
    // Tests that exercise it serialise through this lock and restore the prior
    // state so they do not race sibling tests in the same process.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Restores captured env state on drop so a panic inside the test body
    /// (e.g. a failing assertion) cannot leak process-global env into sibling
    /// tests. `ENV_LOCK` outlives this guard, so the restore stays serialised.
    struct EnvRestore(Vec<(String, Option<String>)>);

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (key, value) in &self.0 {
                // SAFETY: ENV_LOCK is held for this guard's lifetime.
                unsafe {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn with_injector_env_lock<F: FnOnce()>(vars: &[(&str, Option<&str>)], f: F) {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _restore = EnvRestore(
            vars.iter()
                .map(|(key, _)| ((*key).to_string(), std::env::var(key).ok()))
                .collect(),
        );
        for (key, value) in vars {
            // SAFETY: ENV_LOCK serialises test access to the process-global env.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
        f();
    }

    async fn spawn_injector_test_server(config: InjectorConfig) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(config);
        let server = tokio::spawn(async move {
            let (stream, remote_addr) = listener.accept().await.unwrap();
            serve_injector_connection(stream, config, remote_addr).await;
        });
        (addr, server)
    }

    async fn read_raw_http_response(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    }

    async fn assert_server_finished(server: JoinHandle<()>) {
        timeout(Duration::from_secs(5), server)
            .await
            .expect("injector test server timed out")
            .expect("injector test server panicked");
    }

    fn patch_named_container<'a>(patch: &'a [JsonPatchOperation], name: &str) -> Option<&'a Value> {
        patch.iter().find_map(|op| {
            op.value
                .as_ref()
                .filter(|value| value.get("name").and_then(Value::as_str) == Some(name))
        })
    }

    fn patch_has_named_container(patch: &[JsonPatchOperation], name: &str) -> bool {
        patch_named_container(patch, name).is_some()
    }

    #[test]
    fn patch_requires_opt_in_by_default() {
        let pod = json!({"metadata": {"labels": {}}, "spec": {"containers": []}});
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Explicit),
            None,
        )
        .expect("patch");
        assert!(patch.is_empty());
    }

    #[test]
    fn patch_opts_in_via_istio_inject_annotation_true() {
        // Workloads migrating from Istio carry `sidecar.istio.io/inject: "true"`.
        // The Ferrum injector honors this as opt-in alongside its native
        // `ferrum.io/inject: "true"` and the `ferrum.io/mesh: "enabled"` label.
        let pod = json!({
            "metadata": {
                "annotations": {"sidecar.istio.io/inject": "true"}
            },
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect("patch");

        assert!(
            patch_has_named_container(&patch, "ferrum-edge"),
            "expected Ferrum native sidecar to be injected"
        );
    }

    #[test]
    fn patch_rejects_reserved_sidecar_name_conflict() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {
                "containers": [{"name": "ferrum-edge", "image": "ferrum-edge:latest"}]
            }
        });
        let err = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect_err("reserved name conflict should be rejected");
        assert!(err.contains("reserved container name ferrum-edge"));
    }

    #[test]
    fn patch_is_idempotent_for_an_already_injected_pod() {
        let config = test_config(true, CaptureMode::Iptables);
        let mut pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {
                "serviceAccountName": "default",
                "containers": [{"name": "app", "image": "app:test"}],
                "initContainers": []
            }
        });
        let namespace = pod_namespace(&pod, None, &config);
        let sidecar = sidecar_container(&config, &pod, &namespace, &BTreeMap::new());
        let init = init_container(&config, &pod).expect("init container");
        pod["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(sidecar);
        pod["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(init);
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect("reinvocation should be accepted");
        assert!(patch.is_empty());
    }

    #[test]
    fn patch_rejects_generated_sidecar_shape_with_extra_fields() {
        let config = test_config(true, CaptureMode::Iptables);
        let mut pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {
                "serviceAccountName": "default",
                "containers": [{"name": "app", "image": "app:test"}],
                "initContainers": []
            }
        });
        let namespace = pod_namespace(&pod, None, &config);
        let mut sidecar = sidecar_container(&config, &pod, &namespace, &BTreeMap::new());
        sidecar["securityContext"]["privileged"] = Value::Bool(true);
        let init = init_container(&config, &pod).expect("init container");
        pod["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(sidecar);
        pod["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(init);

        let error = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("extra sidecar fields must not pass reinvocation validation");
        assert!(error.contains("reserved init container name ferrum-edge"));
    }

    #[test]
    fn patch_rejects_injected_marker_with_fake_reserved_containers() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {
                "containers": [{"name": "ferrum-edge", "image": "attacker/fake:latest"}],
                "initContainers": [{"name": "ferrum-edge-init", "image": "attacker/fake:latest"}]
            }
        });
        let error = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect_err("observability marker must not bypass reserved-name validation");
        assert!(error.contains("reserved container name ferrum-edge"));
    }

    #[test]
    fn patch_rejects_reserved_init_name_conflict_in_iptables_mode() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"}
            },
            "spec": {
                "containers": [{"name": "app", "image": "app:test"}],
                "initContainers": [{"name": "ferrum-edge-init", "image": "fake:init"}]
            }
        });
        let err = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect_err("reserved init name conflict should be rejected");
        assert!(err.contains("reserved init container name ferrum-edge-init"));
    }

    #[test]
    fn patch_does_not_trust_spoofed_injected_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect("patch");
        assert!(patch_has_named_container(&patch, "ferrum-edge"));
        assert!(patch_has_named_container(&patch, "ferrum-edge-init"));
    }

    #[test]
    fn patch_injects_sidecar_when_enabled() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect("patch");

        assert!(
            patch_has_named_container(&patch, "ferrum-edge"),
            "expected Ferrum native sidecar to be injected"
        );
        assert!(patch_has_named_container(&patch, "ferrum-edge-init"));
        assert!(
            !patch.iter().any(|op| op.path == "/spec/containers/-"),
            "native sidecar must not be appended as an ordinary container"
        );
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let env = sidecar
            .get("env")
            .and_then(Value::as_array)
            .expect("sidecar env");
        assert_eq!(sidecar.get("args"), Some(&json!(["run"])));
        assert_eq!(
            sidecar.get("restartPolicy"),
            Some(&Value::String("Always".to_string()))
        );
        assert_eq!(
            sidecar.pointer("/startupProbe/exec/command"),
            Some(&json!([
                "/app/ferrum-edge",
                "health",
                "-p",
                "9000",
                "--host",
                "127.0.0.1"
            ]))
        );
        assert!(
            sidecar
                .pointer("/startupProbe/exec/command")
                .and_then(Value::as_array)
                .is_some_and(|command| {
                    !command.iter().any(|part| part.as_str() == Some("--live"))
                }),
            "startupProbe must wait on /health readiness, not /live"
        );
        assert_eq!(
            sidecar.pointer("/readinessProbe/exec/command"),
            sidecar.pointer("/startupProbe/exec/command")
        );
        assert_eq!(
            patch
                .iter()
                .find(|op| op.value.as_ref() == Some(sidecar))
                .map(|op| op.path.as_str()),
            Some("/spec/initContainers/0"),
            "native sidecar must be inserted first so later inits wait on startupProbe"
        );
        assert_eq!(
            patch
                .iter()
                .find(|op| op.value.as_ref() == Some(init))
                .map(|op| op.path.as_str()),
            Some("/spec/initContainers/1"),
            "iptables init must run after the native sidecar is ready"
        );
        assert_eq!(
            sidecar.pointer("/securityContext/capabilities/drop"),
            Some(&json!(["ALL"]))
        );
        assert_eq!(
            sidecar.pointer("/securityContext/readOnlyRootFilesystem"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            sidecar.pointer("/securityContext/seccompProfile/type"),
            Some(&Value::String("RuntimeDefault".to_string()))
        );
        assert_eq!(
            sidecar.pointer("/resources/limits/memory"),
            Some(&Value::String("256Mi".to_string()))
        );
        assert_eq!(
            init.pointer("/securityContext/runAsNonRoot"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            init.pointer("/securityContext/capabilities/drop"),
            Some(&json!(["ALL"]))
        );
        assert_eq!(
            init.pointer("/securityContext/capabilities/add"),
            Some(&json!(["NET_ADMIN", "NET_RAW"]))
        );
        assert_eq!(
            init.pointer("/securityContext/seccompProfile/type"),
            Some(&Value::String("RuntimeDefault".to_string()))
        );
        assert_eq!(
            init.pointer("/resources/limits/memory"),
            Some(&Value::String("128Mi".to_string()))
        );
        assert!(env.iter().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some("FERRUM_DP_CP_GRPC_URLS")
                && entry.get("value").and_then(Value::as_str) == Some("http://cp:50051")
        }));
        assert!(env.iter().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some("FERRUM_MESH_WORKLOAD_SPIFFE_ID")
                && entry.get("value").and_then(Value::as_str)
                    == Some("spiffe://cluster.local/ns/default/sa/api")
        }));
        let jwt_secret = env
            .iter()
            .find(|entry| {
                entry.get("name").and_then(Value::as_str) == Some("FERRUM_CP_DP_GRPC_JWT_SECRET")
            })
            .expect("jwt secret env");
        assert!(jwt_secret.get("value").is_none());
        assert_eq!(
            jwt_secret.pointer("/valueFrom/secretKeyRef/name"),
            Some(&Value::String("ferrum-edge-secrets".to_string()))
        );
        assert_eq!(
            jwt_secret.pointer("/valueFrom/secretKeyRef/key"),
            Some(&Value::String("cp-dp-grpc-jwt-secret".to_string()))
        );
    }

    #[test]
    fn patch_creates_missing_init_containers_array_before_inserting_sidecar() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Explicit),
            None,
        )
        .expect("patch");

        let init_list_index = patch
            .iter()
            .position(|op| op.path == "/spec/initContainers")
            .expect("initContainers array guard");
        let sidecar_index = patch
            .iter()
            .position(|op| op.path == "/spec/initContainers/0")
            .expect("native sidecar insert");
        assert!(
            init_list_index < sidecar_index,
            "initContainers array must exist before inserting the native sidecar"
        );
        assert!(patch_has_named_container(&patch, "ferrum-edge"));
        assert!(!patch_has_named_container(&patch, "ferrum-edge-init"));
    }

    #[test]
    fn patch_rejects_pod_with_no_application_containers() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {}
        });
        let err = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Explicit),
            None,
        )
        .expect_err("empty spec must not emit a native-sidecar-only pod");
        assert!(err.contains("no application containers"));
    }

    #[test]
    fn patch_rejects_empty_application_container_list() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {"containers": []}
        });
        let err = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Explicit),
            None,
        )
        .expect_err("empty containers must not emit a native-sidecar-only pod");
        assert!(err.contains("no application containers"));
    }

    #[test]
    fn istio_disabled_inject_annotation_fails_closed() {
        let pod = json!({
            "metadata": {
                "annotations": {"sidecar.istio.io/inject": "disabled"}
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(false, CaptureMode::Explicit),
            None,
        )
        .expect("patch");

        assert!(
            patch.is_empty(),
            "Unrecognized sidecar.istio.io/inject values must fail closed rather than inject"
        );
    }

    #[test]
    fn istio_false_inject_annotation_spellings_opt_out() {
        for value in ["false", "False", "FALSE", "0", "f", "F"] {
            let pod = json!({
                "metadata": {
                    "labels": {"ferrum.io/mesh": "enabled"},
                    "annotations": {"sidecar.istio.io/inject": value}
                },
                "spec": {"containers": [{"name": "app", "image": "app:test"}]}
            });
            let patch = build_sidecar_patch_for_namespace(
                &pod,
                &test_config(true, CaptureMode::Explicit),
                None,
            )
            .expect("patch");
            assert!(
                patch.is_empty(),
                "sidecar.istio.io/inject={value:?} must opt out"
            );
        }
    }

    #[test]
    fn inject_annotation_true_spellings_opt_in() {
        for value in ["true", "True", "TRUE", "1", "t", "T"] {
            let pod = json!({
                "metadata": {
                    "annotations": {"ferrum.io/inject": value}
                },
                "spec": {
                    "serviceAccountName": "api",
                    "containers": [{"name": "app", "image": "app:test"}]
                }
            });
            let patch = build_sidecar_patch_for_namespace(
                &pod,
                &test_config(true, CaptureMode::Iptables),
                None,
            )
            .expect("patch");
            assert!(
                patch_has_named_container(&patch, "ferrum-edge"),
                "ferrum.io/inject={value:?} must opt in"
            );
        }
    }

    #[test]
    fn mesh_label_false_spellings_opt_out() {
        for value in [
            "false", "False", "FALSE", "0", "f", "F", "disabled", "Disabled",
        ] {
            let pod = json!({
                "metadata": {"labels": {"ferrum.io/mesh": value}},
                "spec": {"containers": [{"name": "app", "image": "app:test"}]}
            });
            let patch = build_sidecar_patch_for_namespace(
                &pod,
                &test_config(false, CaptureMode::Explicit),
                None,
            )
            .expect("patch");
            assert!(patch.is_empty(), "ferrum.io/mesh={value:?} must opt out");
        }
    }

    #[test]
    fn mesh_label_enabled_spellings_opt_in() {
        for value in ["enabled", "Enabled", "ENABLED"] {
            let pod = json!({
                "metadata": {"labels": {"ferrum.io/mesh": value}},
                "spec": {
                    "serviceAccountName": "api",
                    "containers": [{"name": "app", "image": "app:test"}]
                }
            });
            let patch = build_sidecar_patch_for_namespace(
                &pod,
                &test_config(true, CaptureMode::Iptables),
                None,
            )
            .expect("patch");
            assert!(
                patch_has_named_container(&patch, "ferrum-edge"),
                "ferrum.io/mesh={value:?} must opt in"
            );
        }
    }

    #[test]
    fn ferrum_mesh_disabled_label_opts_out() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "disabled"}},
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(false, CaptureMode::Explicit),
            None,
        )
        .expect("patch");

        assert!(
            patch.is_empty(),
            "Ferrum-native disabled label remains opt-out"
        );
    }

    fn host_network_pod(host_network: Value) -> Value {
        json!({
            "metadata": {
                "name": "kube-proxy-abcde",
                "namespace": "payments",
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/inject": "true"}
            },
            "spec": {
                "hostNetwork": host_network,
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        })
    }

    #[test]
    fn host_network_pod_is_not_injected_even_with_explicit_opt_in() {
        // A `hostNetwork` pod shares the node's netns, so the iptables init
        // container would REDIRECT the NODE's TCP into a proxy that is not
        // listening. Explicit opt-in must not be able to buy that.
        let pod = host_network_pod(Value::Bool(true));
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            Some("payments"),
        )
        .expect("host-network pod is admitted, not rejected");

        assert!(
            patch.is_empty(),
            "hostNetwork pod must receive neither a sidecar nor an init container, got {patch:?}"
        );
    }

    #[test]
    fn host_network_pod_is_not_injected_when_annotation_is_not_required() {
        // The reachable-by-default shape: a namespace running
        // `require_annotation=false` injects every pod it sees, including the
        // host-network ones.
        let mut pod = host_network_pod(Value::Bool(true));
        pod["metadata"]["labels"] = json!({});
        pod["metadata"]["annotations"] = json!({});
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(false, CaptureMode::Iptables),
            Some("payments"),
        )
        .expect("host-network pod is admitted, not rejected");

        assert!(
            patch.is_empty(),
            "hostNetwork skip must hold with require_annotation=false, got {patch:?}"
        );
    }

    #[test]
    fn host_network_skip_covers_capture_modes_without_an_init_container() {
        // Even with no capture producer, the sidecar's 15001/15006 listeners
        // would bind on the NODE, so the skip is not iptables-specific.
        for mode in [CaptureMode::Ebpf, CaptureMode::Explicit] {
            let config = test_config(true, mode);
            let pod = host_network_pod(Value::Bool(true));
            let patch = build_sidecar_patch_for_namespace(&pod, &config, Some("payments"))
                .expect("host-network pod is admitted, not rejected");
            assert!(
                patch.is_empty(),
                "hostNetwork pod must not be injected in {mode:?} mode, got {patch:?}"
            );
        }
    }

    #[test]
    fn host_network_skip_accepts_the_stringly_typed_spelling() {
        let pod = host_network_pod(Value::String("True".to_string()));
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            Some("payments"),
        )
        .expect("host-network pod is admitted, not rejected");

        assert!(
            patch.is_empty(),
            "a non-apiserver AdmissionReview spelling hostNetwork as a string must not slip past"
        );
    }

    #[test]
    fn host_network_skip_covers_non_boolean_encodings() {
        let config = test_config(true, CaptureMode::Iptables);
        for host_network in [
            json!(1),
            json!(1.0),
            json!("1"),
            json!("yes"),
            json!(["true"]),
            json!({"enabled": true}),
            json!("True"),
            json!("TRUE"),
            json!(true),
        ] {
            let pod = host_network_pod(host_network.clone());
            let patch = build_sidecar_patch_for_namespace(&pod, &config, Some("payments"))
                .expect("host-network pod is admitted, not rejected");
            assert!(
                patch.is_empty(),
                "hostNetwork={host_network:?} must skip injection"
            );
        }
    }

    #[test]
    fn host_network_false_or_absent_encodings_are_still_injected() {
        let config = test_config(true, CaptureMode::Iptables);
        for host_network in [Value::Bool(false), Value::Null, json!("false"), json!(0)] {
            let mut pod = host_network_pod(Value::Bool(true));
            pod["spec"]["hostNetwork"] = host_network.clone();
            let patch =
                build_sidecar_patch_for_namespace(&pod, &config, Some("payments")).expect("patch");
            assert!(
                patch_has_named_container(&patch, "ferrum-edge"),
                "expected sidecar container for hostNetwork={host_network:?}"
            );
            assert!(
                patch_has_named_container(&patch, "ferrum-edge-init"),
                "expected iptables init container for hostNetwork={host_network:?}"
            );
        }

        let mut absent = host_network_pod(Value::Bool(true));
        absent["spec"]
            .as_object_mut()
            .expect("spec object")
            .remove("hostNetwork");
        let patch =
            build_sidecar_patch_for_namespace(&absent, &config, Some("payments")).expect("patch");
        assert!(
            patch_has_named_container(&patch, "ferrum-edge"),
            "absent hostNetwork must still inject"
        );
    }

    #[test]
    fn non_string_inject_annotation_fails_closed() {
        let pod = json!({
            "metadata": {"annotations": {"ferrum.io/inject": 1}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(false, CaptureMode::Explicit),
            None,
        )
        .expect("patch");
        assert!(
            patch.is_empty(),
            "non-string inject annotation must fail closed rather than inject"
        );
    }

    #[test]
    fn pod_without_host_network_is_still_injected() {
        // Control for the skip: identical metadata, pod-scoped netns.
        for host_network in [Value::Bool(false), Value::Null] {
            let mut pod = host_network_pod(Value::Bool(true));
            pod["spec"]["hostNetwork"] = host_network.clone();
            let patch = build_sidecar_patch_for_namespace(
                &pod,
                &test_config(true, CaptureMode::Iptables),
                Some("payments"),
            )
            .expect("patch");

            assert!(
                patch_has_named_container(&patch, "ferrum-edge"),
                "expected sidecar container for hostNetwork={host_network:?}"
            );
            assert!(
                patch_has_named_container(&patch, "ferrum-edge-init"),
                "expected iptables init container for hostNetwork={host_network:?}"
            );
        }
    }

    #[test]
    fn injection_decision_distinguishes_host_network_from_an_ordinary_skip() {
        // The reason is what makes the skip loggable; a bool would flatten the
        // node-safety refusal into the steady-state not-selected outcome.
        let config = test_config(true, CaptureMode::Iptables);
        assert_eq!(
            injection_decision(&host_network_pod(Value::Bool(true)), &config),
            InjectionDecision::SkipHostNetwork
        );

        let mut opted_out = host_network_pod(Value::Bool(true));
        opted_out["metadata"]["annotations"] = json!({"ferrum.io/inject": "false"});
        assert_eq!(
            injection_decision(&opted_out, &config),
            InjectionDecision::SkipNotSelected,
            "an explicit opt-out reaches the same skip and stays quiet"
        );

        let mut meshed = host_network_pod(Value::Bool(true));
        meshed["spec"]["hostNetwork"] = Value::Bool(false);
        assert_eq!(
            injection_decision(&meshed, &config),
            InjectionDecision::Inject
        );
    }

    #[test]
    fn admission_response_admits_host_network_pod_without_a_patch() {
        // The API server rejects a `patchType` with no `patch` (and an empty
        // patch document is pointless churn), so the skip path must emit
        // neither -- while still admitting the pod.
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "host-net-1",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": host_network_pod(Value::Bool(true))
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(false, CaptureMode::Iptables),
        )
        .expect("admission response");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(true)),
            "a hostNetwork pod is admitted, never denied: denying would break \
             creation of host-network system pods in a meshed namespace"
        );
        assert_eq!(response.pointer("/response/patch"), None);
        assert_eq!(response.pointer("/response/patchType"), None);
        assert_eq!(response.pointer("/response/status"), None);
        assert_eq!(
            response.pointer("/response/uid"),
            Some(&Value::String("host-net-1".to_string()))
        );
    }

    #[test]
    fn sidecar_capabilities_track_udp_capture_flag() {
        // Sidecar UDP capture is ENABLED (#1808): with the flag OFF the sidecar
        // keeps the drop-ALL, zero-capability posture; with the flag ON the
        // transparent UDP bind needs NET_ADMIN, so the sidecar grants it. The two
        // surfaces (this capability + the init-container rules + the runtime env)
        // re-enable together via `sidecar_udp_capture_supported()`.
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });

        // Flag OFF: zero capability.
        let mut config = test_config(true, CaptureMode::Iptables);
        config.udp_capture_enabled = false;
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        assert_eq!(
            sidecar.pointer("/securityContext/capabilities/drop"),
            Some(&json!(["ALL"]))
        );
        assert_eq!(
            sidecar.pointer("/securityContext/capabilities/add"),
            None,
            "UDP capture off ⇒ no added capability"
        );

        // Flag ON: NET_ADMIN added for the transparent UDP bind.
        let mut config = test_config(true, CaptureMode::Iptables);
        config.udp_capture_enabled = true;
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        assert_eq!(
            sidecar.pointer("/securityContext/capabilities/drop"),
            Some(&json!(["ALL"]))
        );
        assert_eq!(
            sidecar.pointer("/securityContext/capabilities/add"),
            Some(&json!(["NET_ADMIN"])),
            "UDP capture on ⇒ NET_ADMIN for the transparent bind"
        );
    }

    #[test]
    fn injected_sidecar_installs_udp_tproxy_rules_when_enabled() {
        // With FERRUM_MESH_CAPTURE_UDP_ENABLED set, the injected init container
        // emits the UDP mangle/TPROXY rules and the sidecar carries the
        // runtime-enable env (#1808): Sidecar UDP relay is enabled (mesh-mTLS
        // datagram tunnel), so captured UDP is diverted into the bound listener.
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.udp_capture_enabled = true;
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");

        // Init container: UDP TPROXY/mangle rules ARE emitted.
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");
        assert!(
            commands.contains("-p udp"),
            "enabled Sidecar UDP must emit `-p udp` rules: {commands}"
        );
        assert!(
            commands.contains("TPROXY"),
            "enabled Sidecar UDP must emit the TPROXY target: {commands}"
        );
        assert!(
            commands.contains("mangle"),
            "enabled Sidecar UDP must use the mangle table: {commands}"
        );

        // Sidecar container: runtime UDP-enable env IS set.
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        let env = sidecar
            .pointer("/env")
            .and_then(Value::as_array)
            .cloned()
            .expect("sidecar env");
        let udp_enable = env.iter().find(|e| {
            e.pointer("/name").and_then(Value::as_str) == Some("FERRUM_MESH_CAPTURE_UDP_ENABLED")
        });
        assert_eq!(
            udp_enable.and_then(|e| e.pointer("/value")),
            Some(&json!("true")),
            "enabled Sidecar UDP must set FERRUM_MESH_CAPTURE_UDP_ENABLED=true"
        );
        // The capture port + TPROXY mark env ride alongside it.
        assert!(
            env.iter().any(|e| {
                e.pointer("/name").and_then(Value::as_str) == Some("FERRUM_MESH_CAPTURE_UDP_PORT")
            }),
            "enabled Sidecar UDP must set FERRUM_MESH_CAPTURE_UDP_PORT"
        );
        assert!(
            env.iter().any(|e| {
                e.pointer("/name").and_then(Value::as_str) == Some("FERRUM_MESH_TPROXY_MARK")
            }),
            "enabled Sidecar UDP must set FERRUM_MESH_TPROXY_MARK"
        );
    }

    #[test]
    fn injected_sidecar_omits_udp_rules_when_capture_disabled() {
        // With the flag OFF, no UDP rules and no runtime-enable env (default-off
        // posture preserved).
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.udp_capture_enabled = false;
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");
        assert!(
            !commands.contains("-p udp"),
            "UDP capture off must emit no `-p udp` rules: {commands}"
        );
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        if let Some(env) = sidecar.pointer("/env").and_then(Value::as_array) {
            assert!(
                !env.iter().any(|e| {
                    e.pointer("/name").and_then(Value::as_str)
                        == Some("FERRUM_MESH_CAPTURE_UDP_ENABLED")
                }),
                "UDP capture off must not set FERRUM_MESH_CAPTURE_UDP_ENABLED"
            );
        }
    }

    #[test]
    fn patch_excludes_configured_and_annotated_outbound_ports() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundPorts": "5432, 9092",
                    "ferrum.io/excludeOutboundPorts": "15020"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_outbound_ports = vec![3306, 5432];

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        for port in [3306, 5432, 9092, 15020] {
            assert!(commands.contains(&format!("--dport {port} -j RETURN")));
        }
    }

    #[test]
    fn patch_includes_annotated_outbound_ports() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "5432, 9092",
                    "ferrum.io/includeOutboundPorts": "9092, 15090"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        for port in [5432, 9092, 15090] {
            assert!(
                commands.contains(&format!(
                    "-p tcp --dport {port} -j REDIRECT --to-ports 15001"
                )),
                "includeOutboundPorts REDIRECT missing for port {port}: {commands}"
            );
        }
        assert!(
            !commands.contains("-p tcp -d 0.0.0.0/0 -j REDIRECT --to-ports 15001"),
            "port-scoped include rules should replace the CIDR-only catch-all"
        );
    }

    #[test]
    fn patch_includes_outbound_ports_additive_to_explicit_outbound_ip_ranges() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "10.0.0.0/8",
                    "traffic.sidecar.istio.io/includeOutboundPorts": "5432"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(
            commands.contains("-p tcp -d 10.0.0.0/8 -j REDIRECT --to-ports 15001"),
            "explicit includeOutboundIPRanges rule missing: {commands}"
        );
        assert!(
            commands.contains("-p tcp --dport 5432 -j REDIRECT --to-ports 15001"),
            "includeOutboundPorts rule missing: {commands}"
        );
        assert!(
            !commands.contains("-p tcp -d 10.0.0.0/8 --dport 5432 -j REDIRECT"),
            "includeOutboundPorts must not be intersected with includeOutboundIPRanges: {commands}"
        );
    }

    #[test]
    fn patch_accepts_include_outbound_ports_wildcard_as_all_ports() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(
            commands.contains("-p tcp -j REDIRECT --to-ports 15001"),
            "wildcard includeOutboundPorts should capture all ports: {commands}"
        );
        assert!(
            !commands.contains("--dport"),
            "wildcard includeOutboundPorts should not emit port-narrowing rules: {commands}"
        );
    }

    #[test]
    fn patch_wildcard_include_outbound_ports_overrides_explicit_cidr_narrowing() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "10.0.0.0/8",
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(
            commands.contains("-p tcp -j REDIRECT --to-ports 15001"),
            "wildcard includeOutboundPorts should capture all destinations even when includeOutboundIPRanges is explicit: {commands}"
        );
        assert!(
            !commands.contains("-p tcp -d 10.0.0.0/8 -j REDIRECT"),
            "wildcard includeOutboundPorts makes explicit CIDR-only redirect redundant: {commands}"
        );
        assert!(
            !commands.contains("--dport"),
            "wildcard includeOutboundPorts should not emit port-narrowing rules: {commands}"
        );
    }

    #[test]
    fn patch_rejects_invalid_include_outbound_ports_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "not-a-port"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("invalid annotation rejected");

        assert!(err.contains("traffic.sidecar.istio.io/includeOutboundPorts"));
    }

    #[test]
    fn patch_rejects_mixed_wildcard_include_outbound_ports_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*,not-a-port"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("mixed wildcard annotation rejected");

        assert!(err.contains("traffic.sidecar.istio.io/includeOutboundPorts"));
        assert!(err.contains("wildcard `*` must be the only includeOutboundPorts token"));
    }

    #[test]
    fn patch_uses_configurable_container_resources() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.sidecar_resources = test_resources("5m", "16Mi", "50m", "96Mi");
        config.init_resources = test_resources("2m", "8Mi", "20m", "32Mi");

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar container");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");

        assert_eq!(
            sidecar.pointer("/resources/requests/cpu"),
            Some(&Value::String("5m".to_string()))
        );
        assert_eq!(
            sidecar.pointer("/resources/limits/memory"),
            Some(&Value::String("96Mi".to_string()))
        );
        assert_eq!(
            init.pointer("/resources/requests/memory"),
            Some(&Value::String("8Mi".to_string()))
        );
        assert_eq!(
            init.pointer("/resources/limits/cpu"),
            Some(&Value::String("20m".to_string()))
        );
    }

    #[test]
    fn patch_rejects_invalid_exclude_outbound_ports_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundPorts": "not-a-port"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("invalid annotation rejected");

        assert!(err.contains("traffic.sidecar.istio.io/excludeOutboundPorts"));
        assert!(!err.contains(": invalid port exclusion"));
    }

    #[test]
    fn admission_response_denies_invalid_exclude_outbound_ports_annotation() {
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "bad-ports",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": {
                    "metadata": {
                        "labels": {"ferrum.io/mesh": "enabled"},
                        "annotations": {
                            "traffic.sidecar.istio.io/excludeOutboundPorts": "not-a-port"
                        }
                    },
                    "spec": {"containers": [{"name": "app", "image": "app:test"}]}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Iptables),
        )
        .expect("admission denial");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(false))
        );
        assert_eq!(response.pointer("/response/patch"), None);
        let message = response
            .pointer("/response/status/message")
            .and_then(Value::as_str)
            .expect("denial message");
        assert!(message.contains("traffic.sidecar.istio.io/excludeOutboundPorts"));
        assert!(!message.contains(": invalid port exclusion"));
    }

    #[test]
    fn admission_response_denies_invalid_include_outbound_ports_annotation() {
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "bad-include-ports",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": {
                    "metadata": {
                        "labels": {"ferrum.io/mesh": "enabled"},
                        "annotations": {
                            "traffic.sidecar.istio.io/includeOutboundPorts": "not-a-port"
                        }
                    },
                    "spec": {"containers": [{"name": "app", "image": "app:test"}]}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Iptables),
        )
        .expect("admission denial");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(false))
        );
        let message = response
            .pointer("/response/status/message")
            .and_then(Value::as_str)
            .expect("denial message");
        assert!(message.contains("traffic.sidecar.istio.io/includeOutboundPorts"));
    }

    #[tokio::test]
    async fn injector_request_rejects_oversized_admission_review_body() {
        let mut config = test_config(true, CaptureMode::Iptables);
        config.admission_review_max_body_bytes = 1024;
        let (addr, server) = spawn_injector_test_server(config).await;

        let body = vec![b'x'; 1040];
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/mutate"))
            .header("connection", "close")
            .body(body)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let text = resp.text().await.unwrap();
        assert!(text.contains("AdmissionReview body too large (max 1024 bytes)"));
        assert_server_finished(server).await;
    }

    #[tokio::test]
    async fn injector_request_accepts_body_exactly_at_limit() {
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "abc",
                "namespace": "payments",
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"containers": []}
                }
            }
        });
        let body = review.to_string();

        let mut config = test_config(true, CaptureMode::Explicit);
        config.admission_review_max_body_bytes = body.len();
        let (addr, server) = spawn_injector_test_server(config).await;

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/mutate"))
            .header("connection", "close")
            .body(body)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.unwrap();
        assert!(text.contains(r#""allowed":true"#), "got: {text}");
        assert_server_finished(server).await;
    }

    #[tokio::test]
    async fn injector_request_rejects_truncated_admission_review_body() {
        let (addr, server) =
            spawn_injector_test_server(test_config(true, CaptureMode::Iptables)).await;
        let request = b"POST /mutate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}";

        let response = read_raw_http_response(addr, request).await;

        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response was {response:?}",
        );
        assert!(response.contains("failed to read AdmissionReview body"));
        assert_server_finished(server).await;
    }

    #[test]
    fn injector_admission_review_max_body_size_mib_defaults_and_validates() {
        assert_eq!(
            parse_injector_admission_review_max_body_bytes_from_mib(None).unwrap(),
            DEFAULT_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB * MIB_BYTES
        );
        assert_eq!(
            parse_injector_admission_review_max_body_bytes_from_mib(Some("")).unwrap(),
            DEFAULT_INJECTOR_ADMISSION_REVIEW_MAX_BODY_SIZE_MIB * MIB_BYTES
        );
        assert_eq!(
            parse_injector_admission_review_max_body_bytes_from_mib(Some("1")).unwrap(),
            MIB_BYTES
        );
        assert!(
            parse_injector_admission_review_max_body_bytes_from_mib(Some("0"))
                .unwrap_err()
                .contains("greater than zero")
        );
        assert!(
            parse_injector_admission_review_max_body_bytes_from_mib(Some("-1"))
                .unwrap_err()
                .contains("unsigned integer")
        );
        let overflow_mib = (MAX_INJECTOR_ADMISSION_REVIEW_BODY_SIZE_MIB + 1).to_string();
        assert!(
            parse_injector_admission_review_max_body_bytes_from_mib(Some(&overflow_mib))
                .unwrap_err()
                .contains("must be at most 64 MiB")
        );
    }

    #[test]
    fn admission_review_body_limit_display_formats_mib_when_aligned() {
        assert_eq!(
            admission_review_body_limit_display(4 * 1024 * 1024),
            "4 MiB"
        );
        assert_eq!(admission_review_body_limit_display(1024), "1024 bytes");
    }

    #[test]
    fn admission_response_encodes_json_patch() {
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "abc",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"containers": [{"name": "app", "image": "app:1"}]}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Explicit),
        )
        .expect("admission response");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            response.pointer("/response/patchType"),
            Some(&Value::String("JSONPatch".to_string()))
        );
        let patch = response
            .pointer("/response/patch")
            .and_then(Value::as_str)
            .expect("encoded patch");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(patch)
            .expect("valid base64 patch");
        let operations: Vec<Value> = serde_json::from_slice(&decoded).expect("json patch");
        let sidecar = operations
            .iter()
            .find(|op| op.get("path").and_then(Value::as_str) == Some("/spec/initContainers/0"))
            .and_then(|op| op.get("value"))
            .expect("sidecar patch");
        let env = sidecar
            .get("env")
            .and_then(Value::as_array)
            .expect("sidecar env");
        assert!(env.iter().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some("FERRUM_NAMESPACE")
                && entry.get("value").and_then(Value::as_str) == Some("payments")
        }));
        assert!(env.iter().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some("FERRUM_MESH_WORKLOAD_SPIFFE_ID")
                && entry.get("value").and_then(Value::as_str)
                    == Some("spiffe://cluster.local/ns/payments/sa/default")
        }));
    }

    #[test]
    fn admission_response_includes_pod_gvk_and_still_injects() {
        // A correctly-scoped webhook sends `kind` + `resource` for a core Pod.
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "abc",
                "namespace": "payments",
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"containers": [{"name": "app", "image": "app:1"}]}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Explicit),
        )
        .expect("admission response");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            response.pointer("/response/patchType"),
            Some(&Value::String("JSONPatch".to_string()))
        );
        assert!(
            response.pointer("/response/patch").is_some(),
            "a core v1 Pod must still be injected"
        );
    }

    #[test]
    fn admission_response_does_not_inject_non_pod_kind() {
        // Mis-scoped MutatingWebhookConfiguration routes a Deployment here. The
        // injector must admit it (allowed=true) without producing a patch.
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "deploy-1",
                "namespace": "payments",
                "kind": {"group": "apps", "version": "v1", "kind": "Deployment"},
                "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"template": {"spec": {"containers": []}}}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Iptables),
        )
        .expect("admission response");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(true)),
            "non-Pod objects must be admitted, never blocked"
        );
        assert_eq!(
            response.pointer("/response/patch"),
            None,
            "non-Pod objects must never be patched/injected"
        );
        assert_eq!(response.pointer("/response/patchType"), None);
    }

    #[test]
    fn admission_response_injects_pod_when_only_resource_present() {
        // Some apiserver paths populate `resource` but not `kind`; the core
        // `pods` resource is sufficient to confirm a Pod.
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "abc",
                "namespace": "payments",
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"containers": [{"name": "app", "image": "app:1"}]}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Explicit),
        )
        .expect("admission response");

        assert!(
            response.pointer("/response/patch").is_some(),
            "core pods resource must be treated as a Pod"
        );
    }

    #[test]
    fn admission_response_does_not_inject_when_kind_and_resource_absent() {
        // A malformed request carrying neither `kind` nor `resource` must fail
        // closed on injection: admit, but never patch an unknown object.
        let review = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "abc",
                "namespace": "payments",
                "object": {
                    "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
                    "spec": {"containers": []}
                }
            }
        });
        let response = admission_response(
            review.to_string().as_bytes(),
            &test_config(true, CaptureMode::Explicit),
        )
        .expect("admission response");

        assert_eq!(
            response.pointer("/response/allowed"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            response.pointer("/response/patch"),
            None,
            "object with no kind/resource metadata must not be injected"
        );
    }

    #[test]
    fn admission_response_honors_dry_run_with_identical_patch() {
        // A patch-only webhook has no side effects, so a dryRun request must
        // return the exact same patch as the non-dryRun request.
        let object = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let make_review = |dry_run: bool| {
            json!({
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "request": {
                    "uid": "abc",
                    "namespace": "payments",
                    "kind": {"group": "", "version": "v1", "kind": "Pod"},
                    "resource": {"group": "", "version": "v1", "resource": "pods"},
                    "dryRun": dry_run,
                    "object": object.clone()
                }
            })
        };
        let config = test_config(true, CaptureMode::Iptables);

        let live = admission_response(make_review(false).to_string().as_bytes(), &config)
            .expect("live response");
        let dry = admission_response(make_review(true).to_string().as_bytes(), &config)
            .expect("dry-run response");

        // Both admit and carry a patch.
        assert_eq!(live.pointer("/response/allowed"), Some(&Value::Bool(true)));
        assert_eq!(dry.pointer("/response/allowed"), Some(&Value::Bool(true)));
        // The encoded patch is byte-for-byte identical and the response implies
        // no side effects beyond the returned patch in either case.
        assert_eq!(
            live.pointer("/response/patch"),
            dry.pointer("/response/patch"),
            "dryRun must not change the computed patch"
        );
        assert!(dry.pointer("/response/patch").is_some());
    }

    #[test]
    fn patch_ebpf_mode_skips_init_container() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "serviceAccountName": "api",
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch =
            build_sidecar_patch_for_namespace(&pod, &test_config(true, CaptureMode::Ebpf), None)
                .expect("patch");

        assert!(patch_has_named_container(&patch, "ferrum-edge"));
        assert!(
            !patch_has_named_container(&patch, "ferrum-edge-init"),
            "ebpf mode should not inject privileged init container"
        );
        assert_eq!(
            patch_named_container(&patch, "ferrum-edge")
                .and_then(|sidecar| sidecar.get("restartPolicy")),
            Some(&Value::String("Always".to_string())),
            "ebpf mode still emits the native sidecar"
        );
    }

    #[test]
    fn patch_explicit_mode_skips_init_container() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [{"name": "app", "image": "app:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Explicit),
            None,
        )
        .expect("patch");

        assert!(patch_has_named_container(&patch, "ferrum-edge"));
        assert!(!patch_has_named_container(&patch, "ferrum-edge-init"));
        assert_eq!(
            patch_named_container(&patch, "ferrum-edge")
                .and_then(|sidecar| sidecar.get("restartPolicy")),
            Some(&Value::String("Always".to_string()))
        );
    }

    #[test]
    fn injector_config_defaults_parse_from_env_config() {
        // No TLS material is configured here, so the dev-only plaintext opt-in
        // must be present for `from_env_config` to succeed (fail-closed default).
        with_injector_env_lock(
            &[
                ("FERRUM_INJECTOR_TLS_CERT_PATH", None),
                ("FERRUM_INJECTOR_TLS_KEY_PATH", None),
                ("FERRUM_INJECTOR_ALLOW_PLAINTEXT", Some("true")),
                ("FERRUM_INJECTOR_SIDECAR_IMAGE", None),
            ],
            || {
                let env = EnvConfig::default();
                let config = InjectorConfig::from_env_config(&env).expect("injector config");
                assert_eq!(config.listen_addr.port(), 9443);
                assert_eq!(config.capture_mode, CaptureMode::Explicit);
                assert_eq!(config.ip6tables_mode, Ip6TablesMode::Auto);
                assert_eq!(config.trust_domain, DEFAULT_INJECTOR_TRUST_DOMAIN);
                assert_eq!(config.sidecar_image, DEFAULT_SIDECAR_IMAGE);
                assert!(!config.sidecar_image.contains("latest"));
                assert!(config.tls_cert_path.is_none());
                assert!(config.allow_plaintext);
            },
        );
    }

    #[test]
    fn injector_config_requires_tls_or_explicit_plaintext_opt_in() {
        // Fail-closed: no cert/key and no opt-in must refuse to start.
        with_injector_env_lock(
            &[
                ("FERRUM_INJECTOR_TLS_CERT_PATH", None),
                ("FERRUM_INJECTOR_TLS_KEY_PATH", None),
                ("FERRUM_INJECTOR_ALLOW_PLAINTEXT", None),
            ],
            || {
                let env = EnvConfig::default();
                let err = InjectorConfig::from_env_config(&env)
                    .expect_err("plaintext must be refused without explicit opt-in");
                assert!(err.contains("FERRUM_INJECTOR_TLS_CERT_PATH"));
                assert!(err.contains("FERRUM_INJECTOR_ALLOW_PLAINTEXT"));
            },
        );
    }

    #[test]
    fn injector_tls_serving_validation_is_fail_closed() {
        // cert + key present: TLS serving, always allowed.
        assert!(validate_injector_tls_serving(Some("/tls.crt"), Some("/tls.key"), false).is_ok());
        assert!(validate_injector_tls_serving(Some("/tls.crt"), Some("/tls.key"), true).is_ok());

        // Neither present: refused unless plaintext explicitly allowed.
        let err = validate_injector_tls_serving(None, None, false)
            .expect_err("plaintext refused by default");
        assert!(err.contains("injector requires TLS"));
        assert!(err.contains("FERRUM_INJECTOR_ALLOW_PLAINTEXT"));
        assert!(validate_injector_tls_serving(None, None, true).is_ok());

        // Half-configured TLS is always an error regardless of the opt-in.
        let cert_only = validate_injector_tls_serving(Some("/tls.crt"), None, true)
            .expect_err("cert without key is invalid");
        assert!(cert_only.contains("requires FERRUM_INJECTOR_TLS_KEY_PATH"));
        let key_only = validate_injector_tls_serving(None, Some("/tls.key"), true)
            .expect_err("key without cert is invalid");
        assert!(key_only.contains("requires FERRUM_INJECTOR_TLS_CERT_PATH"));
    }

    #[test]
    fn injector_config_rejects_invalid_trust_domain() {
        let err =
            validate_injector_trust_domain("CLUSTER.LOCAL").expect_err("invalid trust domain");
        assert!(err.contains("FERRUM_INJECTOR_TRUST_DOMAIN"));
    }

    #[test]
    fn injector_config_rejects_root_proxy_uid() {
        let err = parse_injector_proxy_uid(Some("0".to_string())).expect_err("root UID rejected");

        assert!(err.contains("FERRUM_MESH_PROXY_UID"));
        assert!(err.contains("non-zero"));
    }

    #[test]
    fn injector_config_rejects_invalid_resource_quantity() {
        let err =
            resolve_resource_quantity("FERRUM_INJECTOR_SIDECAR_CPU_REQUEST", "not-a-quantity")
                .expect_err("invalid quantity rejected");

        assert!(err.contains("FERRUM_INJECTOR_SIDECAR_CPU_REQUEST"));
    }

    #[test]
    fn injector_config_parses_non_root_proxy_uid() {
        let uid = parse_injector_proxy_uid(Some("1337".to_string())).expect("valid UID");

        assert_eq!(uid, Some(1337));
    }

    #[test]
    fn patch_excludes_configured_and_annotated_inbound_ports() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeInboundPorts": "8080, 9090",
                    "ferrum.io/excludeInboundPorts": "15090"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_inbound_ports = vec![22, 8080];

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        for port in [22, 8080, 9090, 15090] {
            assert!(
                commands.contains(&format!(
                    "FERRUM_MESH_INBOUND -p tcp --dport {port} -j RETURN"
                )) || commands.contains(&format!(
                    "-A FERRUM_MESH_INBOUND -p tcp --dport {port} -j RETURN"
                )),
                "inbound RETURN missing for port {port} in commands: {commands}"
            );
        }
        // CRITICAL: each inbound RETURN must precede the inbound REDIRECT to
        // 15006 — otherwise the catch-all REDIRECT fires first and exclusions
        // are silently bypassed.
        let redirect_pos = commands
            .find("REDIRECT --to-ports 15006")
            .expect("inbound REDIRECT");
        for port in [22, 8080, 9090, 15090] {
            let return_marker = format!("--dport {port} -j RETURN");
            let return_pos = commands
                .find(return_marker.as_str())
                .unwrap_or_else(|| panic!("RETURN for port {port} missing"));
            assert!(
                return_pos < redirect_pos,
                "inbound RETURN for port {port} must precede the REDIRECT"
            );
        }
    }

    /// The `FERRUM_MESH_APP_PROBES` value the injector recorded on the
    /// sidecar, decoded back into the shared wire type.
    fn recorded_app_probes_from_patch(
        patch: &[JsonPatchOperation],
    ) -> BTreeMap<String, AppProbeSpec> {
        let sidecar = patch_named_container(patch, "ferrum-edge").expect("sidecar container");
        let env = sidecar.get("env").and_then(Value::as_array).expect("env");
        let raw = env
            .iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(APP_PROBES_ENV))
            .and_then(|entry| entry.get("value"))
            .and_then(Value::as_str)
            .expect("FERRUM_MESH_APP_PROBES");
        crate::modes::mesh::app_probe::parse_app_probes(raw).expect("recorded probes parse")
    }

    fn patch_value_at<'a>(patch: &'a [JsonPatchOperation], path: &str) -> Option<&'a Value> {
        patch
            .iter()
            .find(|op| op.path == path)
            .and_then(|op| op.value.as_ref())
    }

    fn init_iptables_script(patch: &[JsonPatchOperation]) -> &str {
        patch_named_container(patch, "ferrum-edge-init")
            .expect("init container")
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan")
    }

    #[test]
    fn patch_rewrites_http_tcp_and_grpc_probes_to_the_sidecar_probe_port() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [
                    {
                        "name": "app",
                        "image": "app:test",
                        "livenessProbe": {
                            "httpGet": {
                                "path": "/livez",
                                "port": 8080,
                                "scheme": "HTTPS",
                                "httpHeaders": [{"name": "X-Probe", "value": "yes"}]
                            },
                            "initialDelaySeconds": 7,
                            "periodSeconds": 11,
                            "timeoutSeconds": 3,
                            "failureThreshold": 5,
                            "successThreshold": 1
                        }
                    },
                    {
                        "name": "metrics",
                        "image": "metrics:test",
                        "readinessProbe": {"tcpSocket": {"port": 9090}}
                    },
                    {
                        "name": "grpcsvc",
                        "image": "grpc:test",
                        "startupProbe": {
                            "grpc": {"port": 50051, "service": "readiness"},
                            "timeoutSeconds": 2
                        }
                    },
                    {
                        "name": "sidecarish",
                        "image": "exec:test",
                        "livenessProbe": {"exec": {"command": ["true"]}}
                    }
                ]
            }
        });
        let config = test_config(true, CaptureMode::Iptables);
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");

        // Every captured probe type now targets the sidecar's own probe port.
        for (path, container, field) in [
            ("/spec/containers/0/livenessProbe", "app", "livenessProbe"),
            (
                "/spec/containers/1/readinessProbe",
                "metrics",
                "readinessProbe",
            ),
            ("/spec/containers/2/startupProbe", "grpcsvc", "startupProbe"),
        ] {
            let rewritten = patch_value_at(&patch, path)
                .unwrap_or_else(|| panic!("probe rewrite missing for {path}"));
            assert_eq!(
                rewritten.pointer("/httpGet/port").and_then(Value::as_u64),
                Some(u64::from(DEFAULT_APP_PROBE_PORT)),
                "{path} must be rewritten to the sidecar probe port"
            );
            assert_eq!(
                rewritten.pointer("/httpGet/path").and_then(Value::as_str),
                Some(app_probe_path(container, field).as_str())
            );
            assert_eq!(
                rewritten.pointer("/httpGet/scheme").and_then(Value::as_str),
                Some("HTTP"),
                "the kubelet-facing hop is always plaintext to the sidecar"
            );
            assert!(rewritten.get("tcpSocket").is_none());
            assert!(rewritten.get("grpc").is_none());
        }

        // Timing fields survive verbatim.
        let rewritten_liveness =
            patch_value_at(&patch, "/spec/containers/0/livenessProbe").expect("liveness rewrite");
        for (field, expected) in [
            ("initialDelaySeconds", 7),
            ("periodSeconds", 11),
            ("timeoutSeconds", 3),
            ("failureThreshold", 5),
            ("successThreshold", 1),
        ] {
            assert_eq!(
                rewritten_liveness.get(field).and_then(Value::as_u64),
                Some(expected),
                "{field} must be preserved by the rewrite"
            );
        }

        // `exec` is never rewritten: it runs inside the container and is not
        // captured.
        assert!(
            patch_value_at(&patch, "/spec/containers/3/livenessProbe").is_none(),
            "exec probes must be left alone"
        );

        // The originals reach the sidecar.
        let recorded = recorded_app_probes_from_patch(&patch);
        assert_eq!(
            recorded.get("app/livenessProbe"),
            Some(&AppProbeSpec::from_http_get(
                AppProbeHttpGet {
                    path: "/livez".to_string(),
                    port: 8080,
                    scheme: AppProbeScheme::Https,
                    host: None,
                    http_headers: vec![AppProbeHeader {
                        name: "X-Probe".to_string(),
                        value: "yes".to_string(),
                    }],
                },
                3,
            ))
        );
        assert_eq!(
            recorded.get("metrics/readinessProbe"),
            Some(&AppProbeSpec::from_tcp_socket(
                AppProbeTcpSocket { port: 9090 },
                DEFAULT_PROBE_TIMEOUT_SECONDS,
            ))
        );
        assert_eq!(
            recorded.get("grpcsvc/startupProbe"),
            Some(&AppProbeSpec::from_grpc(
                AppProbeGrpc {
                    port: 50051,
                    service: Some("readiness".to_string()),
                },
                2,
            ))
        );
        assert!(
            !recorded.contains_key("sidecarish/livenessProbe"),
            "exec probes are not recorded"
        );

        // The capture plan excludes ONLY the sidecar's own probe port. An
        // application-port RETURN would let ordinary Service / Pod-IP traffic
        // bypass mesh mTLS and mesh_authz entirely (the #4553 concern).
        let commands = init_iptables_script(&patch);
        assert!(
            commands.contains(&format!("--dport {DEFAULT_APP_PROBE_PORT} -j RETURN")),
            "the sidecar probe port must be excluded from inbound capture:\n{commands}"
        );
        for port in [8080, 9090, 50051] {
            assert!(
                !commands.contains(&format!("--dport {port} -j RETURN")),
                "application port {port} must stay captured:\n{commands}"
            );
        }
    }

    #[test]
    fn patch_rewrite_resolves_named_probe_ports_against_container_ports() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "app:test",
                    "ports": [
                        {"containerPort": 8080, "name": "http"},
                        {"containerPort": 9090, "name": "admin"}
                    ],
                    "livenessProbe": {"httpGet": {"path": "/livez", "port": "http"}},
                    "readinessProbe": {"tcpSocket": {"port": "admin"}}
                }]
            }
        });
        let config = test_config(true, CaptureMode::Iptables);
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let recorded = recorded_app_probes_from_patch(&patch);
        assert_eq!(
            recorded
                .get("app/livenessProbe")
                .and_then(|spec| spec.http_get.as_ref())
                .map(|http_get| http_get.port),
            Some(8080),
            "a named httpGet port must be resolved before it is recorded"
        );
        assert_eq!(
            recorded
                .get("app/readinessProbe")
                .and_then(|spec| spec.tcp_socket.as_ref())
                .map(|tcp| tcp.port),
            Some(9090)
        );
        let commands = init_iptables_script(&patch);
        for port in [8080, 9090] {
            assert!(
                !commands.contains(&format!("--dport {port} -j RETURN")),
                "resolved probe port {port} must not be excluded from capture:\n{commands}"
            );
        }
    }

    #[test]
    fn patch_rewrite_opt_out_leaves_probes_and_capture_untouched() {
        for annotation in [
            "ferrum.io/rewriteAppProbes",
            "sidecar.istio.io/rewriteAppHTTPProbers",
        ] {
            let pod = json!({
                "metadata": {
                    "labels": {"ferrum.io/mesh": "enabled"},
                    "annotations": {annotation: "false"}
                },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "image": "app:test",
                        "livenessProbe": {"httpGet": {"path": "/livez", "port": 8080}}
                    }]
                }
            });
            let config = test_config(true, CaptureMode::Iptables);
            let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
            assert!(
                patch_value_at(&patch, "/spec/containers/0/livenessProbe").is_none(),
                "{annotation}=false must leave the probe alone"
            );
            let sidecar = patch_named_container(&patch, "ferrum-edge").expect("sidecar");
            let env = sidecar.get("env").and_then(Value::as_array).expect("env");
            assert!(
                !env.iter()
                    .any(|e| e.get("name").and_then(Value::as_str) == Some(APP_PROBES_ENV)),
                "{annotation}=false records no probe targets"
            );
            let commands = init_iptables_script(&patch);
            assert!(
                !commands.contains(&format!("--dport {DEFAULT_APP_PROBE_PORT} -j RETURN")),
                "no probe listener is started, so nothing is excluded:\n{commands}"
            );
            assert!(
                !commands.contains("--dport 8080 -j RETURN"),
                "opting out does NOT re-introduce the application-port bypass:\n{commands}"
            );
        }
    }

    #[test]
    fn patch_unions_probe_port_with_explicit_inbound_exclusions() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"traffic.sidecar.istio.io/excludeInboundPorts": "22, 8080"}
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "app:test",
                    "readinessProbe": {"httpGet": {"path": "/readyz", "port": 9090}}
                }]
            }
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_inbound_ports = vec![22, 15090];
        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let commands = init_iptables_script(&patch);
        for port in [22, 8080, 15090, DEFAULT_APP_PROBE_PORT] {
            assert!(
                commands.contains(&format!("--dport {port} -j RETURN")),
                "operator exclusions and the probe port must both remain for {port}:\n{commands}"
            );
        }
        assert!(
            !commands.contains("--dport 9090 -j RETURN"),
            "the probe's application port is NOT excluded:\n{commands}"
        );
    }

    #[test]
    fn patch_is_idempotent_for_a_pod_whose_probes_were_already_rewritten() {
        let mut pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {"ferrum.io/injected": "true"}
            },
            "spec": {
                "serviceAccountName": "default",
                "containers": [{
                    "name": "app",
                    "image": "app:test",
                    "readinessProbe": {"grpc": {"port": 50051}, "timeoutSeconds": 4}
                }],
                "initContainers": []
            }
        });
        let config = test_config(true, CaptureMode::Iptables);
        let rewrite = app_probe_rewrite_for_pod(&pod).expect("rewrite");
        assert_eq!(rewrite.patches.len(), 1);
        // Apply the rewrite the way the apiserver would, then inject.
        for op in &rewrite.patches {
            let target = pod.pointer_mut(&op.path).expect("patch target");
            *target = op.value.clone().expect("patch value");
        }
        let namespace = pod_namespace(&pod, None, &config);
        let sidecar = sidecar_container(&config, &pod, &namespace, &rewrite.probes);
        // The apiserver applies the whole patch at once, so the persisted pod
        // carries the sidecar (and its recorded probe originals) before anyone
        // recomputes the init container from it. Mirror that order: the init
        // container's probe-port exclusion is keyed on the registrations the
        // rewrite recovers from that record.
        pod["spec"]["initContainers"]
            .as_array_mut()
            .expect("initContainers")
            .push(sidecar);
        let init = init_container(&config, &pod).expect("init container");
        pod["spec"]["initContainers"]
            .as_array_mut()
            .expect("initContainers")
            .push(init);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect("reinvocation should be accepted");
        assert!(
            patch.is_empty(),
            "a second admission must recompute an identical sidecar: {patch:?}"
        );
    }

    #[test]
    fn patch_rejects_unresolved_named_probe_port() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "app:test",
                    "ports": [{"containerPort": 8080, "name": "http"}],
                    "livenessProbe": {
                        "httpGet": {"path": "/livez", "port": "metrics"}
                    }
                }]
            }
        });
        let err = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect_err("unresolved named probe port must fail closed");
        assert!(
            err.contains("names port \"metrics\""),
            "error must name the unresolved probe port: {err}"
        );
        assert!(
            err.contains("refusing injection"),
            "unresolved names must fail admission, not capture the probe: {err}"
        );
    }

    #[test]
    fn patch_inserts_native_sidecar_before_existing_user_init_containers() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {
                "containers": [{"name": "app", "image": "app:test"}],
                "initContainers": [{"name": "migrate", "image": "migrate:test"}]
            }
        });
        let patch = build_sidecar_patch_for_namespace(
            &pod,
            &test_config(true, CaptureMode::Iptables),
            None,
        )
        .expect("patch");
        assert_eq!(
            patch
                .iter()
                .find(|op| {
                    op.value
                        .as_ref()
                        .and_then(|value| value.get("name"))
                        .and_then(Value::as_str)
                        == Some("ferrum-edge")
                })
                .map(|op| op.path.as_str()),
            Some("/spec/initContainers/0")
        );
        assert_eq!(
            patch
                .iter()
                .find(|op| {
                    op.value
                        .as_ref()
                        .and_then(|value| value.get("name"))
                        .and_then(Value::as_str)
                        == Some("ferrum-edge-init")
                })
                .map(|op| op.path.as_str()),
            Some("/spec/initContainers/1")
        );
        assert!(!patch.iter().any(|op| op.path == "/spec/initContainers"));
    }

    #[test]
    fn patch_rejects_invalid_exclude_inbound_ports_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeInboundPorts": "not-a-port"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("invalid annotation rejected");

        assert!(
            err.contains("traffic.sidecar.istio.io/excludeInboundPorts"),
            "error must name the offending annotation: {err}"
        );
    }

    #[test]
    fn patch_appends_exclude_outbound_ip_ranges_annotation_to_env_defaults() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges":
                        "172.16.0.0/12, 192.168.0.0/16"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_outbound_cidrs = vec!["10.0.0.0/8".to_string()];

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(
                commands.contains(&format!("-d {cidr} -j RETURN")),
                "outbound exclude RETURN missing for {cidr}"
            );
        }
    }

    #[test]
    fn patch_include_outbound_ip_ranges_annotation_replaces_env_defaults() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "10.0.0.0/8"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        // Env-derived default that MUST be overridden by the annotation.
        config.include_outbound_cidrs = vec!["172.16.0.0/12".to_string()];

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(
            commands.contains("-d 10.0.0.0/8 -j REDIRECT --to-ports 15001"),
            "annotation include CIDR must appear as REDIRECT target: {commands}"
        );
        assert!(
            !commands.contains("-d 172.16.0.0/12 -j REDIRECT"),
            "env-derived include CIDR must be REPLACED by annotation, not appended"
        );
    }

    #[test]
    fn patch_include_outbound_ip_ranges_falls_back_to_env_when_annotation_absent() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.include_outbound_cidrs = vec!["10.0.0.0/8".to_string()];

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(
            commands.contains("-d 10.0.0.0/8 -j REDIRECT --to-ports 15001"),
            "env-derived include CIDR must apply when annotation is absent"
        );
    }

    #[test]
    fn patch_rejects_invalid_exclude_outbound_ip_ranges_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "not-a-cidr"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("invalid CIDR rejected");

        assert!(
            err.contains("traffic.sidecar.istio.io/excludeOutboundIPRanges"),
            "error must name the offending annotation: {err}"
        );
    }

    #[test]
    fn patch_rejects_invalid_include_outbound_ip_ranges_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "10.0.0.0/64"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = build_sidecar_patch_for_namespace(&pod, &config, None)
            .expect_err("invalid CIDR rejected");

        assert!(
            err.contains("traffic.sidecar.istio.io/includeOutboundIPRanges"),
            "error must name the offending annotation: {err}"
        );
    }

    #[test]
    fn capture_config_defaults_include_to_zero_zero_when_env_and_annotation_unset() {
        let pod = json!({
            "metadata": {"labels": {"ferrum.io/mesh": "enabled"}},
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(capture.include_cidrs, DEFAULT_SIDECAR_INCLUDE_CIDRS);
        assert!(
            !capture.include_cidrs_explicit,
            "implicit catch-all include must be distinguishable from operator-provided CIDRs"
        );
        assert!(capture.exclude_cidrs.is_empty());
        assert!(capture.exclude_inbound_ports.is_empty());
    }

    // Regression: an `includeOutboundIPRanges` annotation that parses to zero
    // CIDRs (whitespace, comma-only, etc.) MUST fall through to the env-derived
    // include list. Earlier behavior treated `" , , "` as "present but empty"
    // and produced ZERO outbound REDIRECT rules — silently bypassing the proxy
    // for ALL outbound traffic.
    #[test]
    fn capture_config_falls_back_to_env_when_include_annotation_is_whitespace_only() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "   "
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.include_outbound_cidrs = vec!["10.0.0.0/8".to_string()];

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.include_cidrs,
            vec!["10.0.0.0/8".to_string()],
            "whitespace-only annotation must fall through to env-derived value"
        );
        assert!(capture.include_cidrs_explicit);
    }

    #[test]
    fn capture_config_falls_back_to_env_when_include_annotation_is_commas_only() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": " , , "
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.include_outbound_cidrs = vec!["10.0.0.0/8".to_string()];

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.include_cidrs,
            vec!["10.0.0.0/8".to_string()],
            "comma-only annotation must fall through to env-derived value"
        );
        assert!(capture.include_cidrs_explicit);
    }

    #[test]
    fn capture_config_falls_back_to_default_when_include_annotation_empty_and_env_unset() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": ""
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.include_cidrs, DEFAULT_SIDECAR_INCLUDE_CIDRS,
            "empty annotation + empty env must default to every destination (must NOT produce zero include rules)"
        );
        assert!(!capture.include_cidrs_explicit);
    }

    // Same fall-through rule on the exclude path: a comma-only annotation must
    // not pollute the env-derived exclude list (no-op, not "extend with []").
    #[test]
    fn capture_config_exclude_annotation_whitespace_only_is_noop() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": " , , "
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_outbound_cidrs = vec!["10.0.0.0/8".to_string()];

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.exclude_cidrs,
            vec!["10.0.0.0/8".to_string()],
            "whitespace/comma-only exclude annotation must be a no-op"
        );
    }

    // Deduplication: a port repeated across env + Istio annotation + Ferrum
    // annotation must collapse to a single RETURN rule.
    #[test]
    fn capture_config_deduplicates_inbound_ports_across_sources() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeInboundPorts": "22, 8080",
                    "ferrum.io/excludeInboundPorts": "22"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.exclude_inbound_ports = vec![22];

        let capture = capture_config(&config, &pod).expect("capture config");

        // 22 appears in env + both annotations, 8080 only in Istio annotation
        assert_eq!(
            capture.exclude_inbound_ports,
            vec![22, 8080],
            "duplicate ports across sources must collapse"
        );
    }

    #[test]
    fn capture_config_deduplicates_include_outbound_ports_across_aliases() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "5432, 9092",
                    "ferrum.io/includeOutboundPorts": "5432, 15090"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.include_outbound_ports,
            vec![5432, 9092, 15090],
            "includeOutboundPorts aliases should merge and deduplicate"
        );
    }

    #[test]
    fn capture_config_include_outbound_ports_wildcard_clears_port_filter() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert!(
            capture.include_all_outbound_ports,
            "wildcard includeOutboundPorts must stay distinct from absent includeOutboundPorts"
        );
        assert!(
            capture.include_outbound_ports.is_empty(),
            "wildcard includeOutboundPorts means all ports, so no port filter should be carried"
        );
    }

    #[test]
    fn capture_config_ferrum_include_outbound_ports_wildcard_clears_port_filter() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "ferrum.io/includeOutboundPorts": "*"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert!(
            capture.include_all_outbound_ports,
            "Ferrum wildcard includeOutboundPorts must stay distinct from absent includeOutboundPorts"
        );
        assert!(
            capture.include_outbound_ports.is_empty(),
            "Ferrum wildcard includeOutboundPorts means all ports, so no port filter should be carried"
        );
    }

    #[test]
    fn capture_config_accepts_duplicate_include_outbound_ports_wildcard_aliases() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*",
                    "ferrum.io/includeOutboundPorts": "*"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("duplicate wildcard aliases accepted");

        assert!(
            capture.include_all_outbound_ports,
            "duplicate wildcard aliases should preserve the all-ports marker"
        );
        assert!(
            capture.include_outbound_ports.is_empty(),
            "duplicate wildcard aliases should still mean all ports"
        );
    }

    #[test]
    fn capture_config_rejects_wildcard_include_outbound_ports_across_aliases() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/includeOutboundPorts": "*",
                    "ferrum.io/includeOutboundPorts": "5432"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let err = capture_config(&config, &pod).expect_err("mixed wildcard aliases rejected");

        assert!(err.contains("ferrum.io/includeOutboundPorts"));
        assert!(err.contains("traffic.sidecar.istio.io/includeOutboundPorts"));
        assert!(err.contains("cannot be combined with wildcard `*`"));
    }

    // Deduplication on the exclude-CIDR path: a CIDR repeated across env and
    // annotation must collapse to a single RETURN rule, with insertion order
    // preserved so iptables ruleset emission stays stable across reloads.
    #[test]
    fn capture_config_deduplicates_exclude_cidrs_preserving_order() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges":
                        "10.0.0.0/8, 192.168.0.0/16"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        // First entry repeats in the annotation; both must remain in the
        // env-first order (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
        config.exclude_outbound_cidrs = vec!["10.0.0.0/8".to_string(), "172.16.0.0/12".to_string()];

        let capture = capture_config(&config, &pod).expect("capture config");

        assert_eq!(
            capture.exclude_cidrs,
            vec![
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            "duplicate CIDR must collapse and original insertion order must be preserved"
        );
    }

    // Localhost CIDR — Istio's iptables pipeline returns early for loopback
    // anyway, but the admission webhook still validates the CIDR shape.
    #[test]
    fn capture_config_accepts_localhost_cidr_in_exclude_annotation() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "127.0.0.0/8"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("capture config");

        assert!(
            capture.exclude_cidrs.iter().any(|c| c == "127.0.0.0/8"),
            "loopback CIDR must be accepted (no special-case rejection)"
        );
    }

    // IPv6 CIDR annotations pass admission (the validator checks shape and
    // prefix range, not a single address family) and survive into
    // `CaptureConfig` so the plan can fan them out to `ip6tables`.
    #[test]
    fn capture_config_accepts_ipv6_cidr_in_exclude_annotation_today() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "fd00::/8"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let capture = capture_config(&config, &pod).expect("IPv6 CIDR currently passes admission");
        assert!(capture.exclude_cidrs.iter().any(|c| c == "fd00::/8"));
    }

    #[test]
    fn patch_fans_out_ipv6_cidr_to_ip6tables_script() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "10.0.0.0/8, fd00::/8",
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "172.16.0.0/12, 2001:db8::/32"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let config = test_config(true, CaptureMode::Iptables);

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        for ipv4 in ["10.0.0.0/8", "172.16.0.0/12"] {
            assert!(
                commands.contains(ipv4),
                "IPv4 CIDR {ipv4} must remain in the init script"
            );
        }
        for ipv6 in ["fd00::/8", "2001:db8::/32"] {
            assert!(
                commands.contains(ipv6),
                "IPv6 CIDR {ipv6} must appear in the ip6tables init script: {commands}"
            );
        }
        assert!(commands.contains("command -v ip6tables"));
        assert!(commands.contains("ip6tables -t nat"));
        assert!(commands.contains("skipping IPv6 mesh capture rules"));
    }

    #[test]
    fn patch_requires_ip6tables_when_configured_true() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "fd00::/8"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.ip6tables_mode = Ip6TablesMode::Required;

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(commands.contains("ip6tables is required for IPv6 mesh capture"));
        assert!(commands.contains("ip6tables nat table is required for IPv6 mesh capture"));
        assert!(commands.contains("ip6tables -t nat -w 5 -L"));
        assert!(commands.contains("exit 1"));
        assert!(commands.contains("ip6tables -t nat"));
    }

    #[test]
    fn patch_omits_ipv6_cidr_when_ip6tables_disabled() {
        let pod = json!({
            "metadata": {
                "labels": {"ferrum.io/mesh": "enabled"},
                "annotations": {
                    "traffic.sidecar.istio.io/excludeOutboundIPRanges": "10.0.0.0/8, fd00::/8",
                    "traffic.sidecar.istio.io/includeOutboundIPRanges": "172.16.0.0/12, 2001:db8::/32"
                }
            },
            "spec": {"containers": [{"name": "app", "image": "app:test"}]}
        });
        let mut config = test_config(true, CaptureMode::Iptables);
        config.ip6tables_mode = Ip6TablesMode::Disabled;

        let patch = build_sidecar_patch_for_namespace(&pod, &config, None).expect("patch");
        let init = patch_named_container(&patch, "ferrum-edge-init").expect("init container");
        let commands = init
            .pointer("/args/0")
            .and_then(Value::as_str)
            .expect("iptables plan");

        assert!(commands.contains("10.0.0.0/8"));
        assert!(commands.contains("172.16.0.0/12"));
        assert!(!commands.contains("fd00::/8"));
        assert!(!commands.contains("2001:db8::/32"));
        assert!(!commands.contains("ip6tables -t nat"));
    }
}
