//! Serverless Function Plugin
//!
//! Calls serverless functions on AWS Lambda, Azure Functions, or Google Cloud
//! Functions as part of the proxy pipeline. Supports two modes:
//!
//! - **pre_proxy**: Invoke the function with request context, use the response
//!   to inject/modify headers before the request is proxied to the backend.
//! - **terminate**: Invoke the function and return its response directly to the
//!   client, bypassing backend proxying entirely.
//!
//! Both modes run in the finalized-request-egress phase, never `before_proxy`:
//! the function is invoked only after request-body transforms and every
//! `on_final_request_body` policy hook have accepted the exact backend-visible
//! representation (advisory `GHSA-4vr5-4wm3-x5xv`). A `pre_proxy` function's
//! header injections are published through the backend header overlay, which the
//! proxy merges after re-establishing gateway-owned assertions and the egress
//! baggage policy.
//!
//! ## Providers
//!
//! - **AWS Lambda**: Uses the Lambda Invoke API with SigV4 request signing.
//!   Requires `aws_region`, `aws_function_name`, and either a literal key pair
//!   (`aws_access_key_id` / `aws_secret_access_key`, from config or the
//!   environment) or `aws_credentials: default_chain`, which resolves and
//!   refreshes the process / workload identity (IRSA, ECS task role, EC2
//!   instance profile) through the AWS SDK default chain in builds with the
//!   `secrets-aws` feature. Invoke API failures (any non-2xx status) are
//!   invocation failures, never function output. `payload_format:
//!   aws_api_gateway_v2` (terminate mode only) sends an API Gateway HTTP API
//!   (payload format 2.0) proxy event and maps the proxy-integration response
//!   (`statusCode`, `headers`, `multiValueHeaders`, `cookies`, `body`,
//!   `isBase64Encoded`) to the client response.
//! - **Azure Functions**: Calls the function's HTTP trigger URL with optional
//!   function key authentication via `x-functions-key` header.
//! - **GCP Cloud Functions**: Calls the function's HTTPS trigger URL with
//!   optional bearer token authentication.
//!
//! ## Environment Variable Fallback
//!
//! Cloud credential fields fall back to well-known environment variables when
//! not set in the plugin config. Config values always take precedence.
//!
//! | Config Field | Env Var Fallback |
//! |---|---|
//! | `aws_region` | `AWS_DEFAULT_REGION`, then `AWS_REGION` |
//! | `aws_access_key_id` | `AWS_ACCESS_KEY_ID` |
//! | `aws_secret_access_key` | `AWS_SECRET_ACCESS_KEY` |
//! | `aws_function_name` | `AWS_LAMBDA_FUNCTION_NAME` |
//! | `aws_session_token` | `AWS_SESSION_TOKEN`, only when the key pair also resolved from the environment |
//! | `azure_function_key` | `FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY` |
//! | `gcp_bearer_token` | `FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN` |
//!
//! The Azure and GCP credentials are sent to the config-chosen `function_url`,
//! so their fallbacks live in the `FERRUM_PLUGIN_SECRET_*` namespace: only a
//! value the environment owner explicitly placed there can be sent, never an
//! ambient cloud or gateway secret.
//!
//! ## Ambient AWS Credential Scope
//!
//! The AWS fallbacks are the process's own cloud identity, not a value the
//! config author supplied. When any of `aws_access_key_id`,
//! `aws_secret_access_key`, or `aws_session_token` resolves from the
//! environment, `aws_region` must be a commercial, GovCloud, or China region,
//! and a config-chosen Lambda endpoint (the host derived from `aws_region`, or
//! the `aws_endpoint_url` override) must be an official AWS Lambda endpoint for
//! that region — see [`crate::plugins::utils::ambient_cloud_credentials`].
//! Admission refuses anything else, and the invocation re-checks the endpoint
//! fail closed. An `AWS_LAMBDA_ENDPOINT_URL` override (used only when the
//! config sets no `aws_endpoint_url`) is set by the same environment owner as
//! the credentials and is trusted like them. A config that carries its own key
//! pair may target any valid endpoint (LocalStack, a mock), and
//! `allow_custom_endpoint_with_ambient_credentials: true` deliberately lifts
//! the scope for a private endpoint (issue #6111).
//!
//! These env vars may themselves be resolved by the gateway's external secret
//! resolution system (Vault, AWS Secrets Manager, etc.) via the `_VAULT`,
//! `_AWS`, `_AZURE`, `_GCP`, or `_FILE` suffixes.
//!
//! ## Configuration
//!
//! ```json
//! {
//!   "provider": "aws_lambda",
//!   "mode": "pre_proxy",
//!   "function_url": "https://my-func.azurewebsites.net/api/transform",
//!   "aws_region": "us-east-1",
//!   "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
//!   "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
//!   "aws_function_name": "my-function",
//!   "aws_qualifier": "$LATEST",
//!   "azure_function_key": "my-function-key",
//!   "gcp_bearer_token": "ya29.example-token",
//!   "forward_body": true,
//!   "forward_headers": ["x-request-id", "authorization"],
//!   "forward_query_params": true,
//!   "timeout_ms": 5000,
//!   "max_response_body_bytes": 10485760,
//!   "on_error": "reject",
//!   "error_status_code": 502
//! }
//! ```

use crate::time_compat::UtcTimestamp;
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use tracing::{debug, info};

use crate::plugins::utils::log_sampling::warn_sampled;
use url::{Host, Url};

use super::utils::ambient_cloud_credentials::{
    ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS, AmbientAwsEndpointScope, AwsCredentialSources,
    AwsService, aws_partition_dns_suffix, is_aws_region,
};
use super::utils::aws_refreshing_credentials::{AwsCredentialFetcher, RefreshingAwsCredentials};
use super::utils::aws_sigv4;
use super::utils::query::{QueryAmbiguity, canonical_query_for_policy, has_valid_percent_triplets};
use super::utils::response_body::{
    BoundedReadError, parse_max_response_body_bytes, read_response_body_bounded,
};
use super::utils::socket_host::is_loopback_ip_literal_endpoint;
use super::{Plugin, PluginHttpClient, PluginResult, RequestContext};

const ALLOWED_CONFIG_FIELDS: &[&str] = &[
    "provider",
    "mode",
    "function_url",
    "aws_region",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_function_name",
    "aws_session_token",
    "aws_qualifier",
    "aws_endpoint_url",
    "aws_credentials",
    "allow_custom_endpoint_with_ambient_credentials",
    "azure_function_key",
    "gcp_bearer_token",
    "payload_format",
    "forward_body",
    "forward_headers",
    "forward_query_params",
    "timeout_ms",
    "max_response_body_bytes",
    "on_error",
    "error_status_code",
    "allow_plaintext",
];

/// Largest accepted `timeout_ms`: the 15-minute maximum duration of a
/// synchronous AWS Lambda invocation, which is also beyond every Azure/GCP
/// HTTP-trigger limit. A larger value is a unit mistake (seconds written into
/// a millisecond field) or a request-hold amplifier, never a real budget.
const MAX_TIMEOUT_MS: u64 = 15 * 60 * 1000;

/// Largest accepted `max_response_body_bytes` (64 MiB). The function response
/// is buffered whole before it is returned or parsed, so this is the per
/// invocation retained-memory ceiling; it matches `ai_federation`'s provider
/// response ceiling and the shared governed-JSON scan budget.
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Fixed failure class for a non-2xx AWS Lambda Invoke API response. Those
/// statuses (throttling, access denied, missing function, oversized payload,
/// service errors) are authored by the Lambda service, not by the function.
const LAMBDA_SERVICE_ERROR: &str = "lambda_service_error";

/// Fixed failure class when `aws_credentials: default_chain` has no usable
/// credential for this invocation.
const AWS_CREDENTIALS_UNAVAILABLE: &str = "aws_credentials_unavailable";

/// Fixed failure class for a malformed API Gateway proxy-integration response.
const INVALID_API_GATEWAY_RESPONSE: &str = "invalid_api_gateway_response";

/// Diagnostic subject for a `default_chain` row whose region or endpoint is
/// outside the ambient-credential scope.
const DEFAULT_CHAIN_CREDENTIAL_ORIGIN: &str =
    "`aws_credentials: default_chain` signs with the gateway process's own AWS identity";

/// Credential fields a `default_chain` row may not also carry.
const AWS_LITERAL_CREDENTIAL_FIELDS: [&str; 3] = [
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
];

/// Recognized string-typed provider fields.
///
/// Their JSON type is checked for every supplied field, not only for the
/// fields the selected provider happens to read. The OpenAPI schema types them
/// unconditionally, and leaving a wrong type admitted on an inactive provider
/// turns a later `provider` change into a constructor error on a row that
/// already validated (issue #5175).
const PROVIDER_STRING_CONFIG_FIELDS: &[&str] = &[
    "aws_region",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_function_name",
    "aws_session_token",
    "aws_qualifier",
    "aws_endpoint_url",
    "azure_function_key",
    "gcp_bearer_token",
];

/// Operator-facing diagnostics for the AWS credentials a SERVING node must
/// resolve from config or its own environment. Only
/// [`CredentialAdmission::Required`] raises them; CP/admin candidate admission
/// defers availability to the data plane (issue #5179).
const AWS_REGION_REQUIRED: &str =
    "`aws_region` is required for aws_lambda (or set AWS_DEFAULT_REGION / AWS_REGION env var)";
const AWS_ACCESS_KEY_ID_REQUIRED: &str =
    "`aws_access_key_id` is required for aws_lambda (or set AWS_ACCESS_KEY_ID env var)";
const AWS_SECRET_ACCESS_KEY_REQUIRED: &str =
    "`aws_secret_access_key` is required for aws_lambda (or set AWS_SECRET_ACCESS_KEY env var)";
const AWS_FUNCTION_NAME_REQUIRED: &str =
    "`aws_function_name` is required for aws_lambda (or set AWS_LAMBDA_FUNCTION_NAME env var)";

const DEFAULT_INSTANCE_ID: &str = "standalone";

/// Maximum custom trailer entries accepted from a gRPC terminate function
/// response. Protocol-owned `grpc-status` / `grpc-message` /
/// `grpc-status-details-bin` are counted separately via dedicated fields.
const MAX_GRPC_TERMINATE_CUSTOM_TRAILERS: usize = 32;
/// Per-trailer **wire** value byte cap. Bounds one field only; the size of the
/// block a peer must accept is bounded separately by
/// [`MAX_GRPC_TERMINATE_TERMINAL_BLOCK_BYTES`].
///
/// This bound is applied to the bytes that actually reach the trailer block,
/// after sanitization and after any re-encoding — not to some pre-image of
/// them. `grpc_message` is therefore bounded here rather than only by
/// `max_response_body_bytes` (which can be many MiB), and
/// `status_details_base64` is bounded by its re-encoded base64 length rather
/// than by the decoded byte count that base64 expands 4/3 beyond.
const MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES: usize = 8 * 1024;
/// Largest decoded `grpc-status-details-bin` payload whose standard-base64
/// re-encoding still fits [`MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES`]. Base64
/// emits four characters per three input bytes, so the decoded ceiling is
/// three quarters of the wire ceiling.
const MAX_GRPC_TERMINATE_STATUS_DETAILS_DECODED_BYTES: usize =
    MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES / 4 * 3;
/// Per-field accounting overhead an HTTP/2 peer adds when charging a header
/// list against `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 9113 §6.5.2: name length +
/// value length + 32). HTTP/3 charges the same shape for a field section
/// against `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2), so one constant
/// covers both wire protocols this contract can terminate on.
const GRPC_TERMINATE_HEADER_FIELD_OVERHEAD_BYTES: usize = 32;
/// Aggregate ceiling for the COMPLETE terminal metadata block the contract
/// authors — every emitted field, not one value at a time.
///
/// [`MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES`] alone bounds only a single field.
/// With [`MAX_GRPC_TERMINATE_CUSTOM_TRAILERS`] custom entries plus the
/// protocol-owned `grpc-message` / `grpc-status-details-bin`, a contract could
/// authorize ~256 KiB of trailer values and still pass every per-entry check —
/// far beyond any header-list size a peer is obliged to accept, and retained in
/// memory until emission. The block is therefore charged as a whole.
///
/// 16 KiB is the established repository floor for this resource: proxy H2
/// listeners never advertise a `SETTINGS_MAX_HEADER_LIST_SIZE` below
/// `MIN_H2_HEADER_LIST_SIZE` (16 KiB, `src/proxy/mod.rs`), while the configured
/// header budget defaults to 32 KiB (`FERRUM_MAX_HEADER_SIZE_BYTES`) and the
/// admin listener advertises 64 KiB. Staying at the smallest of those keeps an
/// accepted terminal block deliverable on every H2/H3 client Ferrum expects,
/// rather than accepted here and reset by the peer.
const MAX_GRPC_TERMINATE_TERMINAL_BLOCK_BYTES: usize = 16 * 1024;
/// Allowed top-level keys in the terminate-mode native-gRPC JSON contract.
const GRPC_TERMINATE_RESPONSE_FIELDS: &[&str] = &[
    "grpc_status",
    "grpc_message",
    "message_base64",
    "status_details_base64",
    "trailers",
];
/// Max characters of one function-controlled field-name fragment rendered into
/// an operator diagnostic. A hostile key must not dominate the log line.
const MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS: usize = 64;
/// Max characters of a complete terminate-contract operator diagnostic. Caps
/// the log record even when several field fragments are present.
const MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS: usize = 256;
/// How many unknown top-level member names may appear in the diagnostic sample.
/// The full inventory is never collected or joined solely for logging.
const MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE: usize = 3;

#[derive(Debug)]
struct InvocationFailure {
    code: &'static str,
    operator_detail: String,
    must_reject: bool,
    /// True when the failure is proven to have occurred before any request bytes
    /// could reach the function: payload serialization, provider request signing,
    /// or a transport class that never went on the wire (connect refused/timeout,
    /// DNS, TLS, pool/port exhaustion, or an egress-policy denial). Such a failure
    /// caused no external side effect, so a terminate-mode dedup owner marked in
    /// anticipation of the call must be released rather than retained until TTL.
    /// Defaults to `false` so ambiguous/post-wire outcomes stay fail-closed.
    proven_pre_wire: bool,
    /// True when the failure describes the function's own OUTPUT
    /// representation rather than the transport or the provider's error
    /// signalling. The native gRPC terminate contract forbids falling through
    /// to the backend on malformed or oversized function output even with
    /// `on_error: "continue"`, and the raw response-size ceiling fires in
    /// `invoke` — before `build_native_grpc_terminate_response` can mark its
    /// own refusals mandatory — so that branch is promoted from this flag
    /// (`GHSA-4xpr-23qf-v649`). Ordinary transport and provider failures leave
    /// it `false` and keep the documented `continue` behavior.
    describes_function_output: bool,
}

impl InvocationFailure {
    fn new(code: &'static str, operator_detail: impl Into<String>) -> Self {
        Self {
            code,
            operator_detail: operator_detail.into(),
            must_reject: false,
            proven_pre_wire: false,
            describes_function_output: false,
        }
    }

    /// A failure caused by the function's own response representation rather
    /// than by the call. See [`Self::describes_function_output`].
    fn function_output(code: &'static str, operator_detail: impl Into<String>) -> Self {
        Self {
            describes_function_output: true,
            ..Self::new(code, operator_detail)
        }
    }

    /// A failure proven to have occurred before any request reached the function.
    fn pre_wire(code: &'static str, operator_detail: impl Into<String>) -> Self {
        Self {
            code,
            operator_detail: operator_detail.into(),
            must_reject: false,
            proven_pre_wire: true,
            describes_function_output: false,
        }
    }

    fn governed_input(code: &'static str, operator_detail: impl Into<String>) -> Self {
        Self {
            code,
            operator_detail: operator_detail.into(),
            must_reject: true,
            // Governed-input rejections happen in `build_invocation_payload`,
            // before the outbound call, so no external side effect can exist.
            proven_pre_wire: true,
            describes_function_output: false,
        }
    }

    fn with_pre_wire(mut self, proven_pre_wire: bool) -> Self {
        self.proven_pre_wire = proven_pre_wire;
        self
    }
}

/// Cloud provider for the serverless function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Provider {
    AwsLambda,
    AzureFunctions,
    GcpCloudFunctions,
}

/// What to do with the function's response.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InvocationMode {
    /// Call function, inject response headers, continue proxying.
    PreProxy,
    /// Call function, return its response directly to the client.
    Terminate,
}

fn parse_invocation_mode(config: &Value) -> Result<InvocationMode, String> {
    match config.get("mode") {
        Some(Value::String(s)) => match s.as_str() {
            "pre_proxy" => Ok(InvocationMode::PreProxy),
            "terminate" => Ok(InvocationMode::Terminate),
            other => Err(format!(
                "serverless_function: unknown `mode` {other:?} (expected `pre_proxy` or `terminate`)"
            )),
        },
        None => Ok(InvocationMode::PreProxy),
        Some(_) => Err("serverless_function: `mode` must be a string".to_string()),
    }
}

/// Parse only the static capabilities used by cross-plugin composition
/// admission. This deliberately does not resolve provider credentials or any
/// node-local environment values.
pub(crate) fn security_composition_capabilities(config: &Value) -> Result<(bool, bool), String> {
    if !config.is_object() {
        return Err("serverless_function: config must be an object".to_string());
    }
    let mode = parse_invocation_mode(config)?;
    let forward_body = optional_bool(config, "forward_body")?.unwrap_or(false);
    Ok((forward_body, mode == InvocationMode::Terminate))
}

/// Whether this admission must resolve the node-local provider credentials.
///
/// CP and admin candidate admission runs on a node that legitimately has no
/// data-plane AWS/Azure/GCP environment, so requiring those values there would
/// refuse a row every serving node can construct (issue #5179). This mirrors
/// the per-mode tolerance model used for every other node-local plugin
/// dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialAdmission {
    /// Runtime cache construction on a serving node: every credential the
    /// selected provider needs must resolve from config or this node's
    /// environment now.
    Required,
    /// CP / admin candidate admission: validate every supplied field, but
    /// defer node-local credential availability to the serving node.
    Deferred,
}

impl CredentialAdmission {
    /// Resolve one node-local credential.
    ///
    /// `Required` turns absence into the operator-facing configuration error;
    /// `Deferred` reports absence as `Ok(None)`, which stops shape-only
    /// admission without failing the row.
    fn require(self, value: Option<String>, missing: &str) -> Result<Option<String>, String> {
        match (value, self) {
            (Some(value), _) => Ok(Some(value)),
            (None, Self::Deferred) => Ok(None),
            (None, Self::Required) => Err(format!("serverless_function: {missing}")),
        }
    }
}

/// What to do when the function call fails.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ErrorAction {
    Continue,
    Reject,
}

/// Where an `aws_lambda` row's signing credentials come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AwsCredentialMode {
    /// A literal key pair from config, or from `AWS_ACCESS_KEY_ID` /
    /// `AWS_SECRET_ACCESS_KEY` (plus `AWS_SESSION_TOKEN`), resolved once.
    Static,
    /// The AWS SDK default chain (environment, profiles, web identity, ECS,
    /// IMDS), cached and refreshed before expiry.
    DefaultChain,
}

fn parse_aws_credential_mode(config: &Value) -> Result<AwsCredentialMode, String> {
    match config.get("aws_credentials") {
        None => Ok(AwsCredentialMode::Static),
        Some(Value::String(value)) => match value.as_str() {
            "static" => Ok(AwsCredentialMode::Static),
            "default_chain" => Ok(AwsCredentialMode::DefaultChain),
            _ => Err(
                "serverless_function: unknown `aws_credentials` (expected `static` or `default_chain`)"
                    .to_string(),
            ),
        },
        Some(_) => Err("serverless_function: `aws_credentials` must be a string".to_string()),
    }
}

/// Request event / response contract between the gateway and the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadFormat {
    /// The Ferrum invocation payload and response contracts.
    Ferrum,
    /// AWS API Gateway HTTP API proxy integration, payload format 2.0.
    AwsApiGatewayV2,
}

fn parse_payload_format(config: &Value) -> Result<PayloadFormat, String> {
    match config.get("payload_format") {
        None => Ok(PayloadFormat::Ferrum),
        Some(Value::String(value)) => match value.as_str() {
            "ferrum" => Ok(PayloadFormat::Ferrum),
            "aws_api_gateway_v2" => Ok(PayloadFormat::AwsApiGatewayV2),
            _ => Err(
                "serverless_function: unknown `payload_format` (expected `ferrum` or `aws_api_gateway_v2`)"
                    .to_string(),
            ),
        },
        Some(_) => Err("serverless_function: `payload_format` must be a string".to_string()),
    }
}

/// How an `aws_lambda` instance obtains the credentials it signs with.
#[derive(Clone)]
enum AwsLambdaCredentials {
    /// Resolved once at construction; the signing input is built once too.
    Static(aws_sigv4::AwsSigV4Config),
    /// Read lock-free from a refreshing cache on every invocation.
    DefaultChain(RefreshingAwsCredentials),
}

/// AWS Lambda–specific configuration.
#[derive(Clone)]
struct AwsLambdaConfig {
    region: String,
    credentials: AwsLambdaCredentials,
    /// Set when a credential came from the process environment or the default
    /// chain and the operator did not opt out: the only endpoints those
    /// credentials may be signed for (issue #6111). Re-checked before every
    /// invocation.
    ambient_endpoint_scope: Option<AmbientAwsEndpointScope>,
}

pub struct ServerlessFunction {
    http_client: PluginHttpClient,
    provider: Provider,
    mode: InvocationMode,
    /// For Azure/GCP: the user-supplied URL. For AWS: the computed Lambda Invoke API URL.
    function_url: String,
    /// Parsed destination used to prevent signed path/query credentials from
    /// returning to clients through function-controlled URL-valued headers.
    function_destination: FunctionDestination,
    /// Credential-safe structural form used in every diagnostic and client error path.
    function_display_url: String,
    function_hostname: Option<String>,
    metadata_prefix: String,
    aws_config: Option<AwsLambdaConfig>,
    /// Pre-validated `x-functions-key` field value. Parsing at construction
    /// keeps a credential that cannot form an HTTP header out of the serving
    /// cache instead of failing `RequestBuilder::build()` on every request
    /// (issue #5189).
    azure_function_key: Option<HeaderValue>,
    /// Pre-validated `Authorization: Bearer …` field value, for the same
    /// reason as [`Self::azure_function_key`].
    gcp_authorization_header: Option<HeaderValue>,
    payload_format: PayloadFormat,
    /// Forward the request body; also whether the body must be buffered.
    forward_body: bool,
    /// Lowercased, de-duplicated (first occurrence kept) forwarded names.
    forward_headers: Vec<String>,
    forward_query_params: bool,
    timeout_ms: u64,
    max_response_body_bytes: usize,
    on_error: ErrorAction,
    error_status_code: u16,
}

impl ServerlessFunction {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        Self::new_with_instance_id(config, http_client, DEFAULT_INSTANCE_ID)
    }

    pub(crate) fn new_with_instance_id(
        config: &Value,
        http_client: PluginHttpClient,
        instance_id: &str,
    ) -> Result<Self, String> {
        Self::construct(config, http_client, instance_id, None)
    }

    /// Serving-node construction. `default_chain_fetcher` replaces the AWS SDK
    /// default chain for `aws_credentials: default_chain`; only the test
    /// helpers pass one.
    fn construct(
        config: &Value,
        http_client: PluginHttpClient,
        instance_id: &str,
        default_chain_fetcher: Option<AwsCredentialFetcher>,
    ) -> Result<Self, String> {
        match Self::admit(
            config,
            http_client,
            instance_id,
            CredentialAdmission::Required,
            default_chain_fetcher,
        )? {
            Some(plugin) => Ok(plugin),
            // `Required` either resolves every credential the selected
            // provider needs or returns `Err` above, so the shape-only short
            // circuit is unreachable from this entry point.
            None => Err(
                "serverless_function: credential resolution was skipped during construction"
                    .to_string(),
            ),
        }
    }

    /// Strict shape-only admission for CP / admin candidate configs.
    ///
    /// Validates every supplied field — including fields belonging to a
    /// provider this row does not select — but does not require the AWS /
    /// Azure / GCP credentials that intentionally resolve only from a data
    /// plane's environment or external secret backend. Runtime cache
    /// construction on the serving node still resolves and validates them fail
    /// closed (issue #5179).
    pub fn validate_config(config: &Value, http_client: PluginHttpClient) -> Result<(), String> {
        Self::admit(
            config,
            http_client,
            DEFAULT_INSTANCE_ID,
            CredentialAdmission::Deferred,
            None,
        )
        .map(|_| ())
    }

    /// Shared admission behind both entry points.
    ///
    /// Returns `Ok(None)` only under [`CredentialAdmission::Deferred`] when a
    /// node-local credential the selected provider needs is absent: everything
    /// supplied has already been validated at that point, and availability is
    /// the serving node's contract.
    fn admit(
        config: &Value,
        http_client: PluginHttpClient,
        instance_id: &str,
        credentials: CredentialAdmission,
        default_chain_fetcher: Option<AwsCredentialFetcher>,
    ) -> Result<Option<Self>, String> {
        let config_object = config
            .as_object()
            .ok_or_else(|| "serverless_function: config must be an object".to_string())?;

        crate::util::unknown_keys::reject_unknown_keys(
            config_object,
            "config",
            ALLOWED_CONFIG_FIELDS,
            "serverless_function: `config`: ",
        )?;
        // Every key is known by now, so the null field is named from the
        // schema-authored list: only those names may enter the backtick span.
        if let Some(field) = ALLOWED_CONFIG_FIELDS
            .iter()
            .copied()
            .find(|field| config_object.get(*field).is_some_and(Value::is_null))
        {
            let is_required = field == "provider"
                || (field == "function_url"
                    && matches!(
                        config_object.get("provider").and_then(Value::as_str),
                        Some("azure_functions") | Some("gcp_cloud_functions")
                    ));
            let detail = if is_required {
                "is required and must not be null"
            } else {
                "must not be null; omit the field instead"
            };
            return Err(format!(
                "serverless_function: `config` field `{field}` {detail}"
            ));
        }

        let provider = match config.get("provider").and_then(Value::as_str) {
            Some("aws_lambda") => Provider::AwsLambda,
            Some("azure_functions") => Provider::AzureFunctions,
            Some("gcp_cloud_functions") => Provider::GcpCloudFunctions,
            Some(other) => {
                return Err(format!(
                    "serverless_function: unknown `provider` {:?} — must be `aws_lambda`, \
                     `azure_functions`, or `gcp_cloud_functions`",
                    other
                ));
            }
            None => {
                return Err(
                    "serverless_function: `provider` is required — must be `aws_lambda`, \
                     `azure_functions`, or `gcp_cloud_functions`"
                        .to_string(),
                );
            }
        };

        // Every recognized provider field the operator SUPPLIED is validated
        // here, before provider dispatch, so admission does not depend on
        // which provider happens to read the field (issues #5175, #5181,
        // #5189). Values a provider resolves from the environment are
        // revalidated in the provider branch, where the effective value is
        // known.
        validate_supplied_provider_fields(config)?;

        // Strict mode validation. Silently defaulting an unknown value (e.g.
        // a typo'd "terminat") to `pre_proxy` would mask configuration errors
        // and silently change semantic intent.
        let mode = parse_invocation_mode(config)?;

        let forward_body = optional_bool(config, "forward_body")?.unwrap_or(false);
        let forward_query_params = optional_bool(config, "forward_query_params")?.unwrap_or(false);

        let forward_headers = parse_forward_headers(config)?;

        let timeout_ms = optional_u64(config, "timeout_ms")?.unwrap_or(5000);
        if timeout_ms == 0 {
            return Err("serverless_function: `timeout_ms` must be > 0".to_string());
        }
        if timeout_ms > MAX_TIMEOUT_MS {
            return Err(format!(
                "serverless_function: `timeout_ms` must be at most {MAX_TIMEOUT_MS} (15 minutes)"
            ));
        }

        let max_response_body_bytes = parse_max_response_body_bytes(
            config,
            "serverless_function",
            "max_response_body_bytes",
            10 * 1024 * 1024,
        )?;
        if max_response_body_bytes > MAX_RESPONSE_BODY_BYTES {
            return Err(format!(
                "serverless_function: `max_response_body_bytes` must be at most \
                 {MAX_RESPONSE_BODY_BYTES} (64 MiB)"
            ));
        }

        let payload_format = parse_payload_format(config)?;
        if payload_format == PayloadFormat::AwsApiGatewayV2 {
            if provider != Provider::AwsLambda {
                return Err(
                    "serverless_function: `payload_format: aws_api_gateway_v2` requires \
                     `provider: aws_lambda`"
                        .to_string(),
                );
            }
            if mode != InvocationMode::Terminate {
                return Err(
                    "serverless_function: `payload_format: aws_api_gateway_v2` requires \
                     `mode: terminate`; pre_proxy keeps the Ferrum request/response contract"
                        .to_string(),
                );
            }
        }

        let aws_credential_mode = parse_aws_credential_mode(config)?;
        if aws_credential_mode == AwsCredentialMode::DefaultChain
            && let Some(field) = AWS_LITERAL_CREDENTIAL_FIELDS
                .into_iter()
                .find(|field| config.get(*field).is_some())
        {
            return Err(format!(
                "serverless_function: `{field}` cannot be combined with \
                 `aws_credentials: default_chain`, which resolves credentials from the AWS \
                 default credential chain"
            ));
        }

        // Strict `on_error` validation — a typo here changes whether a function
        // failure rejects the request or silently continues, so silent
        // defaulting is unacceptable.
        let on_error = match config.get("on_error") {
            Some(Value::String(s)) => match s.as_str() {
                "reject" => ErrorAction::Reject,
                "continue" => ErrorAction::Continue,
                other => {
                    return Err(format!(
                        "serverless_function: unknown `on_error` {other:?} (expected `reject` or `continue`)"
                    ));
                }
            },
            None => ErrorAction::Reject,
            Some(_) => {
                return Err("serverless_function: `on_error` must be a string".to_string());
            }
        };

        let allow_custom_endpoint_with_ambient_credentials =
            optional_bool(config, ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS)?.unwrap_or(false);

        let raw_status = optional_u64(config, "error_status_code")?.unwrap_or(502);
        if !(400..=599).contains(&raw_status) {
            return Err(format!(
                "serverless_function: `error_status_code` must be in range 400-599 (got \"{raw_status}\")"
            ));
        }
        let error_status_code = raw_status as u16;

        // Validate `function_url` whenever it is supplied, including for AWS
        // Lambda where invocation uses a derived URL. This keeps runtime
        // admission aligned with the OpenAPI field schema instead of silently
        // accepting an invalid value only because this provider ignores it.
        let configured_function_url = match config.get("function_url") {
            Some(Value::String(url)) => {
                validate_function_url(url)?;
                screen_configured_plaintext(config, "function_url", url)?;
                Some(url.clone())
            }
            None => None,
            Some(_) => {
                return Err("serverless_function: `function_url` must be a string".to_string());
            }
        };

        // Provider-specific config + URL construction.
        // Config fields take precedence; well-known env vars are used as fallback.
        let (function_url, aws_config, azure_function_key, gcp_authorization_header) =
            match &provider {
                Provider::AwsLambda => {
                    // Shape-only admission cannot see a serving node's
                    // environment, but a row without its own key pair signs
                    // with the process credentials wherever it is served, so
                    // the config-chosen region and endpoint are screened here
                    // as well (issue #6111). The serving node re-checks the
                    // effective values below once every one is resolved.
                    if credentials == CredentialAdmission::Deferred
                        && !allow_custom_endpoint_with_ambient_credentials
                    {
                        screen_shape_only_ambient_lambda_config(config, aws_credential_mode)?;
                    }

                    // Node-local credential resolution. Under
                    // `CredentialAdmission::Deferred` an absent value is not a
                    // configuration error — a CP or admin node legitimately has
                    // no data-plane AWS environment — so admission stops here
                    // with every supplied field already validated.
                    let region = optional_config_string(config, "aws_region")?
                        .or_else(|| env_non_empty("AWS_DEFAULT_REGION"))
                        .or_else(|| env_non_empty("AWS_REGION"));
                    let Some(region) = credentials.require(region, AWS_REGION_REQUIRED)? else {
                        return Ok(None);
                    };

                    // A literal key pair is resolved now; `default_chain` resolves
                    // credentials per invocation from the refreshing cache below.
                    let static_key_pair = match aws_credential_mode {
                        AwsCredentialMode::Static => {
                            let access_key_id =
                                optional_config_string(config, "aws_access_key_id")?
                                    .or_else(|| env_non_empty("AWS_ACCESS_KEY_ID"));
                            let Some(access_key_id) =
                                credentials.require(access_key_id, AWS_ACCESS_KEY_ID_REQUIRED)?
                            else {
                                return Ok(None);
                            };
                            // The key id is interpolated into `Authorization`, so
                            // the effective value — config or environment — must
                            // be an HTTP field value, exactly like the Azure/GCP
                            // credentials (issue #5189).
                            credential_header_value("aws_access_key_id", &access_key_id)?;

                            let secret_access_key =
                                optional_config_string(config, "aws_secret_access_key")?
                                    .or_else(|| env_non_empty("AWS_SECRET_ACCESS_KEY"));
                            let Some(secret_access_key) = credentials
                                .require(secret_access_key, AWS_SECRET_ACCESS_KEY_REQUIRED)?
                            else {
                                return Ok(None);
                            };
                            Some((access_key_id, secret_access_key))
                        }
                        AwsCredentialMode::DefaultChain => None,
                    };

                    let function_name = optional_config_string(config, "aws_function_name")?
                        .or_else(|| env_non_empty("AWS_LAMBDA_FUNCTION_NAME"));
                    let Some(function_name) =
                        credentials.require(function_name, AWS_FUNCTION_NAME_REQUIRED)?
                    else {
                        return Ok(None);
                    };
                    // The env fallback is an operator-supplied identifier too,
                    // so the Invoke URI grammar applies to the effective value
                    // rather than only to the config literal (issue #5181).
                    validate_aws_function_name(&function_name)?;

                    // Where each credential came from decides whether the
                    // endpoint is scoped below (issue #6111). An STS session
                    // token is bound to its access key, so the environment
                    // token only completes an environment key pair.
                    let mut credential_sources = match aws_credential_mode {
                        AwsCredentialMode::Static => configured_aws_credential_sources(config),
                        AwsCredentialMode::DefaultChain => AwsCredentialSources::default(),
                    };
                    let session_token = if static_key_pair.is_some() {
                        match optional_config_string(config, "aws_session_token")? {
                            Some(token) => Some(token),
                            None if credential_sources.may_use_environment_session_token() => {
                                let token = env_non_empty("AWS_SESSION_TOKEN");
                                credential_sources.session_token_from_env = token.is_some();
                                token
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    // Sent verbatim as `x-amz-security-token`.
                    if let Some(token) = session_token.as_deref() {
                        credential_header_value("aws_session_token", token)?;
                    }

                    let qualifier = optional_config_string(config, "aws_qualifier")?;
                    if let Some(ref qualifier) = qualifier {
                        validate_aws_qualifier(qualifier)?;
                    }

                    // Optional override for the AWS Lambda endpoint base URL.
                    // Defaults to the public Lambda endpoint for the region.
                    // Primarily used by integration tests against a mock
                    // server; supports LocalStack / VPC-internal Lambda endpoints
                    // too. Must be a fully-formed http(s) URL with no path.
                    //
                    // Validate at plugin construction (same `validate_function_url`
                    // used by the Azure/GCP `function_url` paths) so a malformed
                    // value — e.g. `localhost:4566` without a scheme, or
                    // `tcp://…` — surfaces as a deterministic startup/config
                    // error instead of a per-request invoke failure later.
                    let endpoint_override = optional_config_string(config, "aws_endpoint_url")?;
                    let endpoint_from_env = endpoint_override.is_none();
                    let endpoint_override =
                        endpoint_override.or_else(|| env_non_empty("AWS_LAMBDA_ENDPOINT_URL"));
                    if let Some(ref endpoint) = endpoint_override {
                        validate_aws_endpoint_url(endpoint)?;
                    }

                    // Log which values came from env vars (without leaking secrets)
                    if config["aws_region"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .is_none()
                    {
                        info!("serverless_function: aws_region resolved from environment variable");
                    }
                    if aws_credential_mode == AwsCredentialMode::Static
                        && config["aws_access_key_id"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .is_none()
                    {
                        info!(
                            "serverless_function: aws_access_key_id resolved from environment variable"
                        );
                    }

                    // Build the Lambda Invoke API URL. `aws_endpoint_url`
                    // (or `AWS_LAMBDA_ENDPOINT_URL`) overrides the public
                    // Lambda host so tests and on-prem/LocalStack deployments
                    // can route invocations to a mock or VPC-internal endpoint.
                    let base = endpoint_override
                        .as_deref()
                        .map(|s| s.trim_end_matches('/').to_string())
                        .unwrap_or_else(|| {
                            format!(
                                "https://lambda.{region}.{}",
                                aws_partition_dns_suffix(&region)
                            )
                        });
                    let mut url =
                        format!("{base}/2015-03-31/functions/{function_name}/invocations");
                    if let Some(ref q) = qualifier {
                        url.push_str("?Qualifier=");
                        url.push_str(&aws_sigv4::uri_encode(q, true));
                    }

                    // Process-environment and default-chain credentials may
                    // only be signed for an official Lambda endpoint of the
                    // configured region when the config chose the endpoint: the
                    // derived host (a hostile `aws_region` is interpolated into
                    // it) or the `aws_endpoint_url` override (issue #6111). An
                    // endpoint from `AWS_LAMBDA_ENDPOINT_URL` is chosen by the
                    // same environment owner as the credentials, so it is
                    // trusted like them. The region is screened either way, so
                    // the serving node and shape-only admission agree.
                    let ambient_origin = match aws_credential_mode {
                        AwsCredentialMode::DefaultChain => {
                            Some(DEFAULT_CHAIN_CREDENTIAL_ORIGIN.to_string())
                        }
                        AwsCredentialMode::Static if credential_sources.is_ambient() => {
                            Some(environment_credential_origin(credential_sources))
                        }
                        AwsCredentialMode::Static => None,
                    };
                    let ambient_endpoint_scope = match ambient_origin {
                        None => None,
                        Some(_) if allow_custom_endpoint_with_ambient_credentials => {
                            info!(
                                "serverless_function: process-environment AWS credentials may be sent to a custom Lambda endpoint (`allow_custom_endpoint_with_ambient_credentials` is true)"
                            );
                            None
                        }
                        Some(origin) => {
                            ensure_ambient_lambda_region(&region, &origin)?;
                            if endpoint_from_env && endpoint_override.is_some() {
                                info!(
                                    "serverless_function: process-environment AWS credentials are sent to the `AWS_LAMBDA_ENDPOINT_URL` endpoint set in the same environment"
                                );
                                None
                            } else {
                                let scope =
                                    AmbientAwsEndpointScope::new(AwsService::Lambda, &region);
                                ensure_ambient_lambda_endpoint(&scope, &url, &origin)?;
                                Some(scope)
                            }
                        }
                    };

                    let lambda_credentials = match static_key_pair {
                        Some((access_key_id, secret_access_key)) => {
                            AwsLambdaCredentials::Static(aws_sigv4::AwsSigV4Config {
                                region: region.clone(),
                                access_key_id,
                                secret_access_key,
                                session_token,
                            })
                        }
                        None => {
                            let fetcher = match default_chain_fetcher {
                                Some(fetcher) => fetcher,
                                // Whether this binary carries the AWS SDK chain
                                // is a serving-node property, like the
                                // credentials themselves: shape-only admission
                                // has validated everything the row supplies.
                                None if credentials == CredentialAdmission::Deferred => {
                                    return Ok(None);
                                }
                                None => aws_default_chain_fetcher(&region)?,
                            };
                            AwsLambdaCredentials::DefaultChain(RefreshingAwsCredentials::new(
                                fetcher,
                            ))
                        }
                    };

                    let aws_cfg = AwsLambdaConfig {
                        region,
                        credentials: lambda_credentials,
                        ambient_endpoint_scope,
                    };

                    (url, Some(aws_cfg), None, None)
                }
                Provider::AzureFunctions => {
                    let url = configured_function_url.ok_or_else(|| {
                        "serverless_function: `function_url` is required for azure_functions"
                            .to_string()
                    })?;

                    let key = optional_config_string(config, "azure_function_key")?
                        .or_else(|| env_non_empty(AZURE_FUNCTIONS_KEY_ENV));
                    if config["azure_function_key"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .is_none()
                        && key.is_some()
                    {
                        info!(
                            "serverless_function: azure_function_key resolved from {AZURE_FUNCTIONS_KEY_ENV} env var"
                        );
                    }

                    let key = key
                        .map(|key| credential_header_value("azure_function_key", &key))
                        .transpose()?;

                    (url, None, key, None)
                }
                Provider::GcpCloudFunctions => {
                    let url = configured_function_url.ok_or_else(|| {
                        "serverless_function: `function_url` is required for gcp_cloud_functions"
                            .to_string()
                    })?;

                    let token = optional_config_string(config, "gcp_bearer_token")?
                        .or_else(|| env_non_empty(GCP_BEARER_TOKEN_ENV));
                    if config["gcp_bearer_token"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .is_none()
                        && token.is_some()
                    {
                        info!(
                            "serverless_function: gcp_bearer_token resolved from {GCP_BEARER_TOKEN_ENV} env var"
                        );
                    }

                    let authorization_header = token
                        .map(|token| gcp_authorization_header_value(&token))
                        .transpose()?;

                    (url, None, None, authorization_header)
                }
            };

        // Extract hostname for DNS warmup
        let function_hostname = Url::parse(&function_url)
            .ok()
            .and_then(|u| http_url_hostname(&u, "function_url").ok());
        let function_destination = FunctionDestination::new(&function_url)?;
        let function_display_url = redact_serverless_url(&function_url);
        let metadata_prefix = format!(
            "serverless_function.{}.",
            encode_metadata_segment(instance_id)
        );

        Ok(Some(Self {
            http_client,
            provider,
            mode,
            function_url,
            function_destination,
            function_display_url,
            function_hostname,
            metadata_prefix,
            aws_config,
            azure_function_key,
            gcp_authorization_header,
            payload_format,
            forward_body,
            forward_headers,
            forward_query_params,
            timeout_ms,
            max_response_body_bytes,
            on_error,
            error_status_code,
        }))
    }

    /// Build and serialize the JSON payload sent to the serverless function.
    ///
    /// `finalized_body` is the backend-visible request body: request-body
    /// transforms have run and every final request-policy hook has accepted it
    /// (GHSA-4vr5-4wm3-x5xv). The function therefore observes exactly what the
    /// backend would, including operator-configured removals and redactions.
    ///
    /// The payload is written straight into the request buffer from borrowed
    /// request state: the body is never copied into an intermediate JSON value,
    /// and a binary body is base64-encoded while it is written.
    fn build_invocation_payload(
        &self,
        ctx: &RequestContext,
        proxy_headers: &HashMap<String, String>,
        finalized_body: &[u8],
    ) -> Result<Vec<u8>, InvocationFailure> {
        let headers = self.forwarded_headers(ctx, proxy_headers)?;

        let query_params = if self.forward_query_params {
            unambiguous_query_params(ctx)?
        } else {
            Vec::new()
        };
        // Sorted by decoded name for a stable payload. Safe only because the
        // canonical query is unambiguous here: every name occurs exactly once,
        // so reordering cannot pick a different value than the backend runs.
        let mut sorted_query: Vec<(&str, &str)> = query_params
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        sorted_query.sort_unstable_by_key(|(name, _)| *name);

        let body = if self.forward_body {
            Some(forwarded_body(ctx, proxy_headers, finalized_body)?)
        } else {
            None
        };

        let body_bytes = match &body {
            Some(PayloadBody::Utf8(text)) => text.len(),
            Some(PayloadBody::Base64(bytes)) => bytes.len().div_ceil(3).saturating_mul(4),
            None => 0,
        };
        let mut payload = Vec::with_capacity(body_bytes.saturating_add(1024));
        let written = match self.payload_format {
            PayloadFormat::Ferrum => serde_json::to_writer(
                &mut payload,
                &FerrumInvocationPayload {
                    ctx,
                    headers: &headers,
                    query_params: &sorted_query,
                    body_content_type: body
                        .as_ref()
                        .and_then(|_| proxy_headers.get("content-type"))
                        .map(String::as_str),
                    body,
                },
            ),
            PayloadFormat::AwsApiGatewayV2 => {
                let mut cookies = Vec::new();
                let mut user_agent = None;
                let mut event_headers = Vec::with_capacity(headers.len());
                for (name, value) in headers {
                    // Payload format 2.0 carries request cookies in their own
                    // array rather than in `headers`.
                    if name == "cookie" {
                        cookies.extend(
                            value
                                .split(';')
                                .map(str::trim)
                                .filter(|cookie| !cookie.is_empty()),
                        );
                        continue;
                    }
                    if name == "user-agent" {
                        user_agent = Some(value);
                    }
                    event_headers.push((name, value));
                }
                serde_json::to_writer(
                    &mut payload,
                    &ApiGatewayV2Event {
                        ctx,
                        raw_query_string: encode_raw_query_string(&query_params),
                        cookies,
                        headers: &event_headers,
                        query_params: &sorted_query,
                        user_agent,
                        body,
                    },
                )
            }
        };
        written.map_err(|_| {
            InvocationFailure::pre_wire(
                "payload_serialization_failed",
                "failed to serialize function payload",
            )
        })?;
        Ok(payload)
    }

    /// The configured headers present in the finalized backend-visible view.
    ///
    /// Before a backend call (`pre_proxy`) a request that also carries another
    /// spelling of a configured name (`x_tenant` for `x-tenant`) is refused: a
    /// backend may read that field as the configured one, and the function would
    /// decide without having seen it.
    fn forwarded_headers<'a>(
        &'a self,
        ctx: &RequestContext,
        proxy_headers: &'a HashMap<String, String>,
    ) -> Result<Vec<(&'a str, &'a str)>, InvocationFailure> {
        let mut headers = Vec::with_capacity(self.forward_headers.len());
        for key in &self.forward_headers {
            // Read only the effective `before_proxy` header map. Falling back
            // to `ctx.headers` would resurrect field lines an earlier
            // `before_proxy` plugin deliberately removed — `authorization`
            // under `strip_authorization_on_success`, or a gateway-owned
            // `claim_headers` destination whose claim was absent — and hand
            // that client-supplied value to the function as if the gateway had
            // asserted it. `ctx.headers` is the pristine ingress map and is
            // never the outbound view; on the no-clone path the handler has
            // already moved it into `proxy_headers`.
            // Issue #4164: the same client-identity rule the primary and
            // secondary request boundaries apply. An untrusted peer's
            // `X-Real-IP` never reaches the real backend, so it must not reach
            // a function that may treat it as authoritative either — even when
            // an operator listed it explicitly. The gateway's own resolved
            // address is already in the payload as `client_ip`. A trusted
            // peer's assertion still rides, matching primary dispatch.
            if crate::proxy::headers::is_untrusted_real_ip_header(key, ctx.forwarding_peer_trusted)
            {
                continue;
            }
            if self.mode == InvocationMode::PreProxy
                && proxy_headers.keys().any(|name| {
                    name != key
                        && crate::proxy::headers::field_names_equivalent_for_backends(name, key)
                        && !self.forward_headers.contains(name)
                })
            {
                return Err(InvocationFailure::governed_input(
                    "ambiguous_header_spelling",
                    format!("request carries another spelling of the forwarded header {key}"),
                ));
            }
            if let Some(value) = proxy_headers.get(key) {
                headers.push((key.as_str(), value.as_str()));
            }
        }
        Ok(headers)
    }

    /// Invoke the serverless function and return (status_code, headers, body_bytes).
    async fn invoke(
        &self,
        payload_bytes: Vec<u8>,
        ctx: &RequestContext,
    ) -> Result<(u16, HashMap<String, String>, Bytes), InvocationFailure> {
        let client = self.http_client.get().map_err(|_| {
            InvocationFailure::pre_wire("invocation_failed", "plugin HTTP client unavailable")
        })?;
        let mut req_builder = client
            .post(&self.function_url)
            .header("content-type", "application/json")
            .timeout(std::time::Duration::from_millis(self.timeout_ms));
        // A function URL that resolves back to the gateway is refused at the
        // proxy hop limit like a looping route (issue #6128).
        req_builder = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(
            req_builder,
            crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
        );

        // Provider-specific auth
        match &self.provider {
            Provider::AwsLambda => {
                if let Some(ref aws) = self.aws_config {
                    let refreshed;
                    let signing: &aws_sigv4::AwsSigV4Config = match &aws.credentials {
                        AwsLambdaCredentials::Static(signing) => signing,
                        AwsLambdaCredentials::DefaultChain(chain) => {
                            // Lock-free while the cached credential is fresh;
                            // waits (bounded) only when none is usable.
                            let snapshot = chain.credentials().await.map_err(|unavailable| {
                                InvocationFailure::pre_wire(
                                    AWS_CREDENTIALS_UNAVAILABLE,
                                    unavailable.reason,
                                )
                            })?;
                            refreshed = snapshot.signing_config(&aws.region);
                            &refreshed
                        }
                    };
                    let now = UtcTimestamp::now();
                    let auth_headers =
                        sign_lambda_request(signing, &self.function_url, &payload_bytes, &now)
                            .map_err(|_| {
                                InvocationFailure::pre_wire(
                                    "request_signing_failed",
                                    "failed to sign AWS Lambda invocation",
                                )
                            })?;
                    for (k, v) in &auth_headers {
                        req_builder = req_builder.header(k.as_str(), v.as_bytes());
                    }
                }
            }
            Provider::AzureFunctions => {
                // Pre-validated at construction, so this conversion cannot
                // fail and stall every request at `build()` (issue #5189).
                if let Some(ref key) = self.azure_function_key {
                    req_builder = req_builder.header("x-functions-key", key.clone());
                }
            }
            Provider::GcpCloudFunctions => {
                if let Some(ref auth_header) = self.gcp_authorization_header {
                    req_builder = req_builder.header("authorization", auth_header.clone());
                }
            }
        }

        let request = req_builder.body(payload_bytes);

        let response = self
            .http_client
            .execute_redacted_tracked_classified(
                request,
                "serverless_function",
                &self.function_display_url,
                &ctx.plugin_http_call_ns,
            )
            .await
            .map_err(|failure| {
                // `request_reached_wire` is the authoritative provider-I/O
                // boundary: a false value proves no request bytes reached the
                // function (request-build failure, connect refused/timeout, DNS,
                // TLS, pool/port exhaustion, or an egress-policy denial), so the
                // dedup owner can be released instead of retained. A true value
                // (timeout after send, reset mid-response, etc.) is an ambiguous
                // outcome and stays fail-closed.
                InvocationFailure::new(
                    "invocation_failed",
                    format!("{} invoking serverless function", failure.error_class),
                )
                .with_pre_wire(!failure.request_reached_wire)
            })?;

        let status = response.status().as_u16();
        // The synchronous Lambda Invoke API answers 200 for every executed
        // invocation — the function's own result, success or error, is the
        // body. Any other status (throttling, access denied, a missing or
        // misnamed function, an oversized payload, a service fault) is authored
        // by the Lambda service, not by the function, so it is an invocation
        // failure under `on_error` / `error_status_code` and its body — which
        // names ARNs and account ids — is never read or returned. Azure and GCP
        // HTTP triggers author their own status, so they keep passthrough.
        if self.provider == Provider::AwsLambda && !(200..=299).contains(&status) {
            let detail = match lambda_error_type(response.headers()) {
                Some(error_type) => {
                    format!("AWS Lambda Invoke API returned HTTP {status} ({error_type})")
                }
                None => format!("AWS Lambda Invoke API returned HTTP {status}"),
            };
            return Err(InvocationFailure::new(LAMBDA_SERVICE_ERROR, detail));
        }
        let lambda_function_error = self.provider == Provider::AwsLambda
            && response.headers().contains_key("x-amz-function-error");
        // Only Ferrum-format terminate mode returns the provider's response
        // headers. Avoid the filtering and destination-inspection work for
        // pre_proxy responses, whose JSON body alone supplies request-header
        // candidates/metadata, and for API Gateway responses, whose headers
        // come from the function's proxy-integration result.
        let response_headers = if self.mode == InvocationMode::Terminate
            && self.payload_format == PayloadFormat::Ferrum
        {
            sanitize_function_response_headers(response.headers(), &self.function_destination)
        } else {
            HashMap::new()
        };

        // Stream the response body with a hard cap. Calling `.bytes().await`
        // would buffer the whole payload before any size check fires — a
        // misbehaving function could exhaust gateway memory regardless of
        // `max_response_body_bytes`. The bounded reader aborts the stream as
        // soon as the running total crosses the limit.
        let body = read_response_body_bounded(response, self.max_response_body_bytes)
            .await
            .map_err(|error| match error {
                // The function's OUTPUT representation, not the call: a
                // native gRPC terminate contract must reject rather than fall
                // through on it (`GHSA-4xpr-23qf-v649`).
                BoundedReadError::LimitExceeded { .. } => InvocationFailure::function_output(
                    "response_body_too_large",
                    "function response exceeded max_response_body_bytes",
                ),
                BoundedReadError::Stream(_) => InvocationFailure::new(
                    "response_body_read_failed",
                    "failed to read function response body",
                ),
            })?;

        // AWS Lambda returns HTTP 200 even on function errors, signaling via
        // X-Amz-Function-Error header. Treat this as an invocation failure.
        if lambda_function_error {
            return Err(InvocationFailure::new(
                "lambda_function_error",
                "AWS Lambda reported a function error",
            ));
        }

        Ok((status, response_headers, body))
    }

    fn metadata_key(&self, suffix: &str) -> String {
        let mut key = String::with_capacity(self.metadata_prefix.len() + suffix.len());
        key.push_str(&self.metadata_prefix);
        key.push_str(suffix);
        key
    }

    fn record_failure(&self, ctx: &mut RequestContext, failure: &InvocationFailure) {
        ctx.metadata
            .insert(self.metadata_key("error_class"), failure.code.to_string());
    }

    fn failure_result(&self, ctx: &mut RequestContext, failure: InvocationFailure) -> PluginResult {
        warn_sampled!(
            error_class = failure.code,
            destination = %self.function_display_url,
            detail = %failure.operator_detail,
            "serverless_function invocation failed"
        );
        self.record_failure(ctx, &failure);
        if self.on_error == ErrorAction::Continue && !failure.must_reject {
            PluginResult::Continue
        } else {
            PluginResult::Reject {
                status_code: self.error_status_code,
                body: format!(
                    r#"{{"error":"serverless function invocation failed","code":"{}"}}"#,
                    failure.code
                ),
                headers: HashMap::new(),
            }
        }
    }

    fn pre_invocation_failure_result(
        &self,
        ctx: &mut RequestContext,
        failure: InvocationFailure,
    ) -> PluginResult {
        let result = self.failure_result(ctx, failure);
        if !matches!(&result, PluginResult::Continue)
            && let Some(state) = ctx.plugin_state_opt_mut()
        {
            state
                .serverless_pre_invocation_rejection_owners
                .extend(state.request_deduplication_states.keys().copied());
        }
        result
    }
}

fn optional_bool(config: &Value, key: &str) -> Result<Option<bool>, String> {
    match config.get(key) {
        Some(Value::Bool(value)) => Ok(Some(*value)),
        None => Ok(None),
        Some(_) => Err(format!("serverless_function: `{key}` must be a boolean")),
    }
}

fn optional_u64(config: &Value, key: &str) -> Result<Option<u64>, String> {
    match config.get(key) {
        Some(Value::Number(value)) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("serverless_function: `{key}` must be an unsigned integer")),
        None => Ok(None),
        Some(_) => Err(format!(
            "serverless_function: `{key}` must be an unsigned integer"
        )),
    }
}

fn optional_config_string(config: &Value, key: &str) -> Result<Option<String>, String> {
    match config.get(key) {
        Some(Value::String(value)) => Ok((!value.is_empty()).then(|| value.clone())),
        None => Ok(None),
        Some(_) => Err(format!("serverless_function: `{key}` must be a string")),
    }
}

/// Failure class for an invocation refused because process-environment AWS
/// credentials would be signed for an endpoint outside their scope.
const AMBIENT_ENDPOINT_REFUSED: &str = "ambient_credential_endpoint_refused";

/// Environment fallback for `azure_function_key`. The key is sent to the
/// config-chosen `function_url`, so the fallback is confined to the
/// plugin-secret namespace rather than an ambient cloud variable.
const AZURE_FUNCTIONS_KEY_ENV: &str = "FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY";

/// Environment fallback for `gcp_bearer_token`, confined to the plugin-secret
/// namespace for the same reason as [`AZURE_FUNCTIONS_KEY_ENV`].
const GCP_BEARER_TOKEN_ENV: &str = "FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN";

fn env_non_empty(env_var: &str) -> Option<String> {
    std::env::var(env_var).ok().filter(|s| !s.is_empty())
}

/// Whether the config itself carries a non-empty value for `field`, the same
/// rule [`optional_config_string`] applies before an environment fallback.
fn config_string_present(config: &Value, field: &str) -> bool {
    config
        .get(field)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
}

/// The AWS key pair fields this row leaves to the process environment (issue
/// #6111). The session token is never marked here: it only falls back to the
/// environment once the key pair actually resolved from it.
fn configured_aws_credential_sources(config: &Value) -> AwsCredentialSources {
    AwsCredentialSources {
        access_key_id_from_env: !config_string_present(config, "aws_access_key_id"),
        secret_access_key_from_env: !config_string_present(config, "aws_secret_access_key"),
        session_token_from_env: false,
    }
}

/// Shape-only (CP/admin) screen of a Lambda row that relies on process
/// credentials (issue #6111).
///
/// The admitting node cannot see a serving node's environment, but a row that
/// omits its key pair signs with the process credentials wherever it is
/// served, so the region and endpoint the config itself chooses are screened
/// here. Without a configured region the serving node supplies one, so the
/// endpoint is pinned to the service and to a well-formed region only.
fn screen_shape_only_ambient_lambda_config(
    config: &Value,
    credential_mode: AwsCredentialMode,
) -> Result<(), String> {
    let origin = match credential_mode {
        AwsCredentialMode::DefaultChain => DEFAULT_CHAIN_CREDENTIAL_ORIGIN.to_string(),
        AwsCredentialMode::Static => {
            let sources = configured_aws_credential_sources(config);
            if !sources.is_ambient() {
                return Ok(());
            }
            environment_credential_origin(sources)
        }
    };
    let region = optional_config_string(config, "aws_region")?;
    if let Some(region) = region.as_deref() {
        ensure_ambient_lambda_region(region, &origin)?;
    }
    if let Some(endpoint) = optional_config_string(config, "aws_endpoint_url")? {
        let scope = match region.as_deref() {
            Some(region) => AmbientAwsEndpointScope::new(AwsService::Lambda, region),
            None => AmbientAwsEndpointScope::any_region(AwsService::Lambda),
        };
        ensure_ambient_lambda_endpoint(&scope, &endpoint, &origin)?;
    }
    Ok(())
}

/// Diagnostic subject for a row whose key pair resolved from the process
/// environment: the schema fields involved, never a value.
fn environment_credential_origin(credential_sources: AwsCredentialSources) -> String {
    format!(
        "{} resolved from the process environment",
        credential_sources.ambient_field_list()
    )
}

/// Refuse a region outside the modelled AWS partitions for a row that signs
/// with process credentials. `origin` names where those credentials come from;
/// the diagnostic never echoes the region.
fn ensure_ambient_lambda_region(region: &str, origin: &str) -> Result<(), String> {
    if is_aws_region(region) {
        return Ok(());
    }
    Err(format!(
        "serverless_function: {origin}, so `aws_region` must be \
         a commercial, GovCloud, or China AWS region (for example `us-east-1`, `us-gov-west-1`, \
         or `cn-north-1`); set the AWS credentials in the plugin config, or set \
         `{ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS}: true` to use the process credentials \
         with another partition or a private endpoint deliberately"
    ))
}

/// Refuse a Lambda endpoint outside the ambient-credential scope.
///
/// The diagnostic names where the credentials come from (`origin`: the schema
/// fields that resolved from the environment, or the default chain) and the
/// accepted endpoint shapes, never the configured endpoint, region, or any
/// credential.
fn ensure_ambient_lambda_endpoint(
    scope: &AmbientAwsEndpointScope,
    endpoint: &str,
    origin: &str,
) -> Result<(), String> {
    if let Ok(url) = Url::parse(endpoint)
        && scope.permits_url(&url)
    {
        return Ok(());
    }
    Err(format!(
        "serverless_function: {origin}, so the Lambda endpoint \
         must be an official AWS Lambda endpoint for the configured region over HTTPS on the \
         default port (`https://lambda[-fips].<region>.amazonaws.com`, \
         `https://lambda[-fips].<region>.api.aws`, or an interface VPC endpoint \
         `https://vpce-<id>[-<az>].lambda[-fips].<region>.vpce.amazonaws.com`, where `<region>` \
         is a commercial or GovCloud region; a `cn-*` region uses `amazonaws.com.cn` and the \
         dual-stack `api.amazonwebservices.com.cn` instead); set the AWS credentials in the \
         plugin config, or set \
         `{ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS}: true` to send the process \
         credentials to this endpoint deliberately"
    ))
}

fn parse_forward_headers(config: &Value) -> Result<Vec<String>, String> {
    let Some(value) = config.get("forward_headers") else {
        return Ok(Vec::new());
    };

    let Value::Array(headers) = value else {
        return Err("serverless_function: `forward_headers` must be an array".to_string());
    };

    let mut parsed = Vec::with_capacity(headers.len());
    for (idx, header) in headers.iter().enumerate() {
        let name = header.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
            format!("serverless_function: `forward_headers[{idx}]` must be a non-empty string")
        })?;
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            format!("serverless_function: `forward_headers[{idx}]` is not a valid HTTP header name")
        })?;
        let name = name.to_ascii_lowercase();
        // A repeated name forwards one value once; keeping the first
        // occurrence preserves the payload's field order.
        if !parsed.contains(&name) {
            parsed.push(name);
        }
    }

    Ok(parsed)
}

/// Anchored AWS Lambda `Invoke` `FunctionName` grammar.
///
/// Copied from the AWS Lambda API reference URI-parameter pattern, which
/// covers a bare name, a name with a version/alias suffix, a partial ARN, and
/// a full ARN. Compiled once from a literal; a malformed literal is a build
/// defect this `expect` surfaces at first use rather than a runtime input
/// path, matching the shared resource-ID regexes in `src/config/types.rs`.
static AWS_FUNCTION_NAME_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\A(arn:(aws[a-zA-Z-]*)?:lambda:)?([a-z]{2}(-gov)?(-iso([a-z])?)?-[a-z]+-[0-9]:)?([0-9]{12}:)?(function:)?[a-zA-Z0-9_.-]+(:(\$LATEST|[a-zA-Z0-9_-]+))?\z",
    )
    .expect("AWS Lambda function-name pattern is a valid regex")
});

/// Anchored AWS Lambda `Invoke` `Qualifier` grammar (a version number, an
/// alias name, or `$LATEST`). The empty alternative the AWS pattern allows is
/// unreachable here: an empty config string is treated as absent.
static AWS_QUALIFIER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[a-zA-Z0-9$_-]+\z").expect("AWS Lambda qualifier pattern is a valid regex")
});

/// Longest `FunctionName` the Lambda Invoke API accepts.
const MAX_AWS_FUNCTION_NAME_CHARS: usize = 170;
/// Longest `Qualifier` the Lambda Invoke API accepts.
const MAX_AWS_QUALIFIER_CHARS: usize = 128;

/// Validate every recognized provider field the operator actually supplied,
/// independently of which provider this row selects.
///
/// Provider-specific parsing used to run only inside the selected branch, so a
/// wrong JSON type on another provider's field was silently admitted even
/// though the OpenAPI schema types every one of them unconditionally, and a
/// later `provider` change turned an already-persisted row into a constructor
/// error (issue #5175). The same argument applies to the values themselves: an
/// identifier the Lambda Invoke API rejects (issue #5181) or a credential that
/// cannot form an HTTP header (issue #5189) is a deterministic operator error
/// whichever provider is active.
fn validate_supplied_provider_fields(config: &Value) -> Result<(), String> {
    // Typed whenever supplied, even when no configured URL uses it.
    allow_plaintext_config(config)?;
    for field in PROVIDER_STRING_CONFIG_FIELDS {
        if let Some(value) = config.get(*field)
            && !value.is_string()
        {
            return Err(format!("serverless_function: `{field}` must be a string"));
        }
    }
    if let Some(endpoint) = optional_config_string(config, "aws_endpoint_url")? {
        validate_aws_endpoint_url(&endpoint)?;
        screen_configured_plaintext(config, "aws_endpoint_url", &endpoint)?;
    }
    if let Some(function_name) = optional_config_string(config, "aws_function_name")? {
        validate_aws_function_name(&function_name)?;
    }
    if let Some(qualifier) = optional_config_string(config, "aws_qualifier")? {
        validate_aws_qualifier(&qualifier)?;
    }
    // The access key id is interpolated into `Authorization` and the session
    // token is sent verbatim as `x-amz-security-token`, so both must be HTTP
    // field values. The secret access key is only HMAC input and is not
    // screened.
    if let Some(key_id) = optional_config_string(config, "aws_access_key_id")? {
        credential_header_value("aws_access_key_id", &key_id)?;
    }
    if let Some(token) = optional_config_string(config, "aws_session_token")? {
        credential_header_value("aws_session_token", &token)?;
    }
    if let Some(key) = optional_config_string(config, "azure_function_key")? {
        credential_header_value("azure_function_key", &key)?;
    }
    if let Some(token) = optional_config_string(config, "gcp_bearer_token")? {
        gcp_authorization_header_value(&token)?;
    }
    Ok(())
}

/// Reject a Lambda function name/ARN the Invoke API cannot address.
///
/// The value is interpolated into the invocation URL, so a deterministic
/// syntax error (a space, an empty segment, a stray `/`) is an operator
/// mistake that belongs at admission rather than at every invocation. This
/// does not check that the function EXISTS or that the credentials may call
/// it. The diagnostic is fixed and never echoes the configured value.
fn validate_aws_function_name(function_name: &str) -> Result<(), String> {
    if function_name.chars().count() > MAX_AWS_FUNCTION_NAME_CHARS {
        return Err(format!(
            "serverless_function: `aws_function_name` must be at most \
             {MAX_AWS_FUNCTION_NAME_CHARS} characters"
        ));
    }
    if !AWS_FUNCTION_NAME_REGEX.is_match(function_name) {
        return Err(
            "serverless_function: `aws_function_name` is not a valid Lambda function name, \
             partial ARN, or full ARN"
                .to_string(),
        );
    }
    Ok(())
}

/// Reject a Lambda version/alias qualifier the Invoke API cannot address.
fn validate_aws_qualifier(qualifier: &str) -> Result<(), String> {
    if qualifier.chars().count() > MAX_AWS_QUALIFIER_CHARS {
        return Err(format!(
            "serverless_function: `aws_qualifier` must be at most \
             {MAX_AWS_QUALIFIER_CHARS} characters"
        ));
    }
    if !AWS_QUALIFIER_REGEX.is_match(qualifier) {
        return Err(
            "serverless_function: `aws_qualifier` is not a valid Lambda version or alias \
             qualifier"
                .to_string(),
        );
    }
    Ok(())
}

/// Parse a provider credential into the exact `HeaderValue` the invocation
/// sends.
///
/// Without this, a credential carrying a newline or another byte no HTTP
/// header value may contain reaches the serving cache and fails inside
/// `RequestBuilder::build()` on every request instead of failing admission
/// (issue #5189). The diagnostic names the field and never reflects the
/// credential, and the parsed value is marked sensitive so it is redacted
/// anywhere a header map is rendered.
fn credential_header_value(field: &str, value: &str) -> Result<HeaderValue, String> {
    let mut header = crate::util::http_headers::header_value_from_text(value)
        .map_err(|_| format!("serverless_function: `{field}` is not a valid HTTP header value"))?;
    header.set_sensitive(true);
    Ok(header)
}

/// The `Authorization` field value a GCP invocation sends. Validated as the
/// ASSEMBLED `Bearer <token>` string, which is what reqwest converts.
fn gcp_authorization_header_value(token: &str) -> Result<HeaderValue, String> {
    let mut value = String::with_capacity("Bearer ".len() + token.len());
    value.push_str("Bearer ");
    value.push_str(token);
    credential_header_value("gcp_bearer_token", &value)
}

/// Validate a function URL (Azure/GCP `function_url`).
fn validate_function_url(url: &str) -> Result<(), String> {
    validate_http_url_field(url, "function_url")
}

/// Shared HTTP(S) URL validator for `function_url` (Azure/GCP) and the AWS
/// Lambda `aws_endpoint_url` override. Surfaces the field name in the error
/// so operators see exactly which config key was rejected.
fn validate_http_url_field(url: &str, field: &str) -> Result<(), String> {
    // Reject raw ASCII whitespace and control bytes BEFORE parsing. The URL
    // parser strips tab/CR/LF anywhere and percent-encodes a literal space, so
    // a value containing them is admitted under one spelling and sent under
    // another, and the published OpenAPI grammar rejects it outright. Failing
    // here keeps the configured string, the parsed destination used for
    // credential-leak screening, and the schema on one contract (issue #5178).
    if url
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(format!(
            "serverless_function: `{field}` must not contain ASCII whitespace or control characters"
        ));
    }

    let parsed = Url::parse(url).map_err(|_| format!("serverless_function: invalid `{field}`"))?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(format!(
                "serverless_function: `{field}` must use http:// or https://"
            ));
        }
    }

    if !has_non_empty_authority(url) {
        return Err(format!(
            "serverless_function: `{field}` must include a hostname or IP address"
        ));
    }
    http_url_hostname(&parsed, field)?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "serverless_function: `{field}` must not contain URL userinfo; use the provider credential fields"
        ));
    }
    if parsed.fragment().is_some() {
        return Err(format!(
            "serverless_function: `{field}` must not contain a URL fragment"
        ));
    }

    Ok(())
}

/// Refuse a configured cleartext `function_url` / `aws_endpoint_url` unless its
/// host is a loopback IP literal or the config sets `allow_plaintext: true`.
/// The invocation carries the request payload and the provider credential
/// (function key, bearer token, or SigV4 signature). The trusted
/// `AWS_LAMBDA_ENDPOINT_URL` environment fallback is not screened here.
fn screen_configured_plaintext(config: &Value, field: &str, url: &str) -> Result<(), String> {
    let allow_plaintext = allow_plaintext_config(config)?;
    let Ok(parsed) = Url::parse(url) else {
        return Ok(());
    };
    if parsed.scheme() == "http"
        && !allow_plaintext
        && !is_loopback_ip_literal_endpoint(url, parsed.host())
    {
        return Err(format!(
            "serverless_function: `{field}` uses `http://` to a host that is not a loopback IP literal, which is rejected by default; use `https://` or set `allow_plaintext: true`"
        ));
    }
    Ok(())
}

/// `allow_plaintext`: omitted means `false`; any non-boolean is refused (an
/// explicit `null` never reaches here — the constructor refuses nulls first).
fn allow_plaintext_config(config: &Value) -> Result<bool, String> {
    match config.get("allow_plaintext") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err("serverless_function: `allow_plaintext` must be a boolean".to_string()),
    }
}

fn validate_aws_endpoint_url(url: &str) -> Result<(), String> {
    validate_http_url_field(url, "aws_endpoint_url")?;
    let parsed = Url::parse(url)
        .map_err(|_| "serverless_function: invalid `aws_endpoint_url`".to_string())?;
    if parsed.path() != "/" || parsed.query().is_some() {
        return Err(
            "serverless_function: `aws_endpoint_url` must be an HTTP(S) origin without a path, query, or fragment"
                .to_string(),
        );
    }
    Ok(())
}

/// Return a credential-safe structural URL suitable for logs, diagnostics, and
/// admin projections. Paths and queries can carry signed trigger credentials,
/// so only the origin is retained verbatim.
pub fn redact_serverless_url(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return "[REDACTED_URL]".to_string();
    };
    let mut redacted = parsed.origin().ascii_serialization();
    if parsed.path() != "/" {
        redacted.push_str("/[REDACTED_PATH]");
    }
    if parsed.query().is_some() {
        redacted.push_str("?[REDACTED_QUERY]");
    }
    redacted
}

fn encode_metadata_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

fn reject_encoded_request_body(
    ctx: &RequestContext,
    headers: &HashMap<String, String>,
) -> Result<(), InvocationFailure> {
    // The buffered body in `ctx.request_body_bytes` is the ORIGINAL client body,
    // so its content coding is described by the ORIGINAL request headers. A
    // header-only `request_transformer` (priority 3000) that removed or renamed
    // `Content-Encoding` before this serverless egress (priority 3025) leaves the
    // transformed `headers` map identity-clean while the compressed bytes remain;
    // the init-time marker preserves that original state so the boundary cannot be
    // bypassed by an earlier header transform.
    if ctx
        .metadata
        .contains_key(crate::proxy::ORIGIN_ENCODED_REQUEST_METADATA_KEY)
    {
        return Err(InvocationFailure::governed_input(
            "encoded_request_body_unsupported",
            "governed request body used a non-identity content-encoding",
        ));
    }
    if let Some(encoding) = headers.get("content-encoding")
        && crate::proxy::content_encoding_declares_non_identity(encoding)
    {
        return Err(InvocationFailure::governed_input(
            "encoded_request_body_unsupported",
            "governed request body used a non-identity content-encoding",
        ));
    }
    Ok(())
}

/// The decoded backend-visible query parameters, in their canonical order.
fn unambiguous_query_params(
    ctx: &RequestContext,
) -> Result<Vec<(String, String)>, InvocationFailure> {
    // Decode the exact backend-visible bytes — transformer-published outbound
    // query (when present) composed with authentication-owned credential
    // strips — through the same shared canonicalizer OPA and
    // `mesh_route_dispatch` use, so a delegated pre-proxy decision can never be
    // made on a value different from the one the backend executes (advisories
    // GHSA-j2j6-f9c7-hh85, GHSA-gr4p-3qw3-87r5).
    let canonical = canonical_query_for_policy(ctx);
    if let Some(ambiguity) = canonical.first_ambiguity() {
        // Fixed-cardinality classes; never echo query bytes.
        return Err(match ambiguity {
            QueryAmbiguity::LiteralPlus => InvocationFailure::governed_input(
                "ambiguous_query_encoding",
                "query forwarding rejected a raw '+' character",
            ),
            QueryAmbiguity::MalformedPercentEncoding => InvocationFailure::governed_input(
                "invalid_query_encoding",
                "query forwarding rejected malformed percent encoding",
            ),
            QueryAmbiguity::NonUtf8Name => InvocationFailure::governed_input(
                "invalid_query_encoding",
                "query parameter name was not valid percent-encoded UTF-8",
            ),
            QueryAmbiguity::NonUtf8Value => InvocationFailure::governed_input(
                "invalid_query_encoding",
                "query parameter value was not valid percent-encoded UTF-8",
            ),
            QueryAmbiguity::DuplicateName => InvocationFailure::governed_input(
                "duplicate_query_parameter",
                "query forwarding rejected a duplicate decoded parameter name",
            ),
            QueryAmbiguity::SemicolonSeparator => InvocationFailure::governed_input(
                "ambiguous_query_encoding",
                "query forwarding rejected a raw ';' character",
            ),
        });
    }
    if canonical.is_empty()
        && ctx.raw_query_string().is_none()
        && ctx.outbound_query_string().is_none()
        && !ctx.query_params.is_empty()
    {
        return Err(InvocationFailure::governed_input(
            "raw_query_unavailable",
            "query parameters were materialized without their original encoded representation",
        ));
    }
    Ok(canonical
        .params()
        .iter()
        .map(|param| (param.name.clone(), param.value.clone()))
        .collect())
}

/// Re-encode the unambiguous decoded query as an API Gateway
/// `rawQueryString`: every byte outside the RFC 3986 unreserved set is
/// percent-encoded, so the function decodes exactly the values the backend
/// receives.
fn encode_raw_query_string(params: &[(String, String)]) -> String {
    let mut raw = String::new();
    for (index, (name, value)) in params.iter().enumerate() {
        if index > 0 {
            raw.push('&');
        }
        raw.push_str(&aws_sigv4::uri_encode(name, true));
        raw.push('=');
        raw.push_str(&aws_sigv4::uri_encode(value, true));
    }
    raw
}

/// The forwarded finalized request body, after the fail-closed encoding and
/// availability checks.
fn forwarded_body<'b>(
    ctx: &RequestContext,
    proxy_headers: &HashMap<String, String>,
    finalized_body: &'b [u8],
) -> Result<PayloadBody<'b>, InvocationFailure> {
    reject_encoded_request_body(ctx, proxy_headers)?;
    // `finalized_body` is authoritative. `ctx.request_body_bytes` is not read
    // for content — it would be the PRE-transform client body — but its
    // absence still witnesses that the gateway never collected a body for this
    // request, which is the one case where an empty `finalized_body` is not a
    // faithful representation of a request that may carry one. Fail closed
    // rather than invoke the function on a silently truncated payload.
    if finalized_body.is_empty()
        && ctx.request_body_bytes.is_none()
        && crate::proxy::request_may_have_body(&ctx.method, proxy_headers)
    {
        return Err(InvocationFailure::governed_input(
            "request_body_unavailable",
            "governed request body was unavailable before function invocation",
        ));
    }
    // Keep a single authoritative, lossless body representation. JSON parsing
    // here would collapse duplicate object members and rewrite lexical
    // number/whitespace forms before the external policy sees them, while the
    // unchanged bytes continue to the backend. Valid UTF-8 has a unique byte
    // encoding, so a JSON string round-trip is lossless; arbitrary bytes use
    // base64. Always emit the encoding, and carry the active hook Content-Type
    // separately as an interpretation hint rather than letting it change the
    // bytes.
    Ok(match std::str::from_utf8(finalized_body) {
        Ok(text) => PayloadBody::Utf8(text),
        Err(_) => PayloadBody::Base64(finalized_body),
    })
}

/// One forwarded request body, borrowed from the finalized representation.
enum PayloadBody<'a> {
    /// Exact UTF-8 bytes, written as a JSON string.
    Utf8(&'a str),
    /// Arbitrary bytes, written as standard base64 while serializing.
    Base64(&'a [u8]),
}

impl PayloadBody<'_> {
    fn is_base64(&self) -> bool {
        matches!(self, Self::Base64(_))
    }
}

impl Serialize for PayloadBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Utf8(text) => serializer.serialize_str(text),
            // `collect_str` streams the encoder's output through the JSON
            // string writer, so the base64 form is never materialized.
            Self::Base64(bytes) => serializer.collect_str(&base64::display::Base64Display::new(
                bytes,
                &base64::engine::general_purpose::STANDARD,
            )),
        }
    }
}

/// Ordered `name -> value` pairs serialized as a JSON object.
struct StrPairs<'a>(&'a [(&'a str, &'a str)]);

impl Serialize for StrPairs<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in self.0 {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

/// The Ferrum invocation payload (`payload_format: ferrum`). Field order and
/// spelling are the published contract.
struct FerrumInvocationPayload<'a> {
    ctx: &'a RequestContext,
    headers: &'a [(&'a str, &'a str)],
    query_params: &'a [(&'a str, &'a str)],
    body: Option<PayloadBody<'a>>,
    body_content_type: Option<&'a str>,
}

impl Serialize for FerrumInvocationPayload<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("method", &self.ctx.method)?;
        map.serialize_entry("path", &self.ctx.path)?;
        map.serialize_entry("client_ip", &self.ctx.client_ip)?;
        if let Some(consumer) = self.ctx.identified_consumer.as_ref() {
            map.serialize_entry("consumer_username", &consumer.username)?;
        }
        if let Some(identity) = self.ctx.authenticated_identity.as_ref() {
            map.serialize_entry("authenticated_identity", identity)?;
        }
        if !self.headers.is_empty() {
            map.serialize_entry("headers", &StrPairs(self.headers))?;
        }
        if !self.query_params.is_empty() {
            map.serialize_entry("query_params", &StrPairs(self.query_params))?;
        }
        if let Some(body) = self.body.as_ref() {
            map.serialize_entry("body", body)?;
            map.serialize_entry(
                "body_encoding",
                if body.is_base64() { "base64" } else { "utf8" },
            )?;
            if let Some(content_type) = self.body_content_type {
                map.serialize_entry("body_content_type", content_type)?;
            }
        }
        map.end()
    }
}

/// An API Gateway HTTP API proxy event, payload format 2.0
/// (`payload_format: aws_api_gateway_v2`), built from the same finalized
/// request view and fail-closed header/query/body selection as the Ferrum
/// payload. Only configured `forward_headers` appear in `headers` /
/// `cookies`, only an unambiguous forwarded query in `rawQueryString` /
/// `queryStringParameters`, and the body only with `forward_body`.
struct ApiGatewayV2Event<'a> {
    ctx: &'a RequestContext,
    raw_query_string: String,
    cookies: Vec<&'a str>,
    headers: &'a [(&'a str, &'a str)],
    query_params: &'a [(&'a str, &'a str)],
    user_agent: Option<&'a str>,
    body: Option<PayloadBody<'a>>,
}

impl Serialize for ApiGatewayV2Event<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("version", "2.0")?;
        map.serialize_entry("routeKey", "$default")?;
        map.serialize_entry("rawPath", &self.ctx.path)?;
        map.serialize_entry("rawQueryString", &self.raw_query_string)?;
        if !self.cookies.is_empty() {
            map.serialize_entry("cookies", &self.cookies)?;
        }
        map.serialize_entry("headers", &StrPairs(self.headers))?;
        if !self.query_params.is_empty() {
            map.serialize_entry("queryStringParameters", &StrPairs(self.query_params))?;
        }
        map.serialize_entry(
            "requestContext",
            &api_gateway_v2_request_context(self.ctx, self.user_agent),
        )?;
        if let Some(body) = self.body.as_ref() {
            map.serialize_entry("body", body)?;
        }
        map.serialize_entry(
            "isBase64Encoded",
            &self.body.as_ref().is_some_and(PayloadBody::is_base64),
        )?;
        map.end()
    }
}

/// The small `requestContext` object of a payload format 2.0 event. The
/// gateway's authenticated consumer / identity ride as Lambda-authorizer
/// context, the slot API Gateway uses for authorizer-supplied identity.
fn api_gateway_v2_request_context(ctx: &RequestContext, user_agent: Option<&str>) -> Value {
    let mut http = serde_json::Map::new();
    http.insert("method".to_string(), Value::String(ctx.method.clone()));
    http.insert("path".to_string(), Value::String(ctx.path.clone()));
    http.insert("sourceIp".to_string(), Value::String(ctx.client_ip.clone()));
    if let Some(user_agent) = user_agent {
        http.insert(
            "userAgent".to_string(),
            Value::String(user_agent.to_string()),
        );
    }
    let mut context = serde_json::Map::new();
    context.insert("http".to_string(), Value::Object(http));
    context.insert("routeKey".to_string(), Value::from("$default"));
    context.insert("stage".to_string(), Value::from("$default"));
    context.insert(
        "time".to_string(),
        Value::String(ctx.timestamp_received.to_common_log_format()),
    );
    context.insert(
        "timeEpoch".to_string(),
        Value::from(ctx.timestamp_received.unix_timestamp_millis()),
    );
    let mut lambda = serde_json::Map::new();
    if let Some(consumer) = ctx.identified_consumer.as_ref() {
        lambda.insert(
            "consumer_username".to_string(),
            Value::String(consumer.username.clone()),
        );
    }
    if let Some(identity) = ctx.authenticated_identity.as_ref() {
        lambda.insert(
            "authenticated_identity".to_string(),
            Value::String(identity.clone()),
        );
    }
    if !lambda.is_empty() {
        let mut authorizer = serde_json::Map::new();
        authorizer.insert("lambda".to_string(), Value::Object(lambda));
        context.insert("authorizer".to_string(), Value::Object(authorizer));
    }
    Value::Object(context)
}

fn invalid_api_gateway_response(operator_detail: &'static str) -> InvocationFailure {
    InvocationFailure::function_output(INVALID_API_GATEWAY_RESPONSE, operator_detail)
}

/// Most response header field lines one API Gateway result may author
/// (`headers`, `multiValueHeaders`, and `cookies` together). Far above any
/// real proxy-integration response, and far below the `http::HeaderMap`
/// capacity whose overflow would panic.
const MAX_API_GATEWAY_RESPONSE_HEADER_FIELDS: usize = 128;
/// Aggregate name + value bytes across those field lines, matching the
/// default `FERRUM_MAX_HEADER_SIZE_BYTES` header budget.
const MAX_API_GATEWAY_RESPONSE_HEADER_BYTES: usize = 32 * 1024;

/// Function-authored response header field lines, bounded in count and bytes
/// before any `HeaderMap` is built.
#[derive(Default)]
struct ApiGatewayResponseHeaders {
    fields: Vec<(HeaderName, HeaderValue)>,
    bytes: usize,
}

impl ApiGatewayResponseHeaders {
    /// Add one field line. With `merge_identical`, a name/value pair already
    /// present (names compared case-insensitively) is not added again: API
    /// Gateway merges `headers` and `multiValueHeaders` that way, so the same
    /// `Location` in both containers is one field line, not a repeated
    /// singleton the sanitizer would have to drop.
    fn push(
        &mut self,
        name: &str,
        value: &str,
        merge_identical: bool,
    ) -> Result<(), InvocationFailure> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            invalid_api_gateway_response(
                "API Gateway response header name is not a valid HTTP field name",
            )
        })?;
        let value = crate::util::http_headers::header_value_from_text(value).map_err(|_| {
            invalid_api_gateway_response(
                "API Gateway response header value is not a valid HTTP field value",
            )
        })?;
        if merge_identical
            && self.fields.iter().any(|(existing_name, existing_value)| {
                *existing_name == name && *existing_value == value
            })
        {
            return Ok(());
        }
        if self.fields.len() >= MAX_API_GATEWAY_RESPONSE_HEADER_FIELDS {
            return Err(invalid_api_gateway_response(
                "API Gateway response declares too many header field lines",
            ));
        }
        self.bytes = self
            .bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.len());
        if self.bytes > MAX_API_GATEWAY_RESPONSE_HEADER_BYTES {
            return Err(invalid_api_gateway_response(
                "API Gateway response headers exceed the aggregate header budget",
            ));
        }
        self.fields.push((name, value));
        Ok(())
    }

    /// The bounded field lines as a `HeaderMap`, using only the non-panicking
    /// capacity APIs.
    fn into_header_map(self) -> Result<http::HeaderMap, InvocationFailure> {
        let capacity_error =
            || invalid_api_gateway_response("API Gateway response headers exceed header capacity");
        let mut map =
            http::HeaderMap::try_with_capacity(self.fields.len()).map_err(|_| capacity_error())?;
        for (name, value) in self.fields {
            map.try_append(name, value).map_err(|_| capacity_error())?;
        }
        Ok(map)
    }
}

/// Map a Lambda result written for an API Gateway proxy integration to the
/// client response, following the payload format 2.0 rules:
///
/// - A JSON object with `statusCode` is a structured response: `statusCode`
///   (an integer in 200-599, the statuses terminate mode returns), optional
///   `headers` (string values), `multiValueHeaders` (arrays of strings, merged
///   with `headers` so an identical name/value pair counts once), `cookies`
///   (one `Set-Cookie` each), `body` (a string), and `isBase64Encoded` (decode
///   `body` from standard base64). Other members are ignored, as API Gateway
///   ignores them. At most 128 header field lines and 32 KiB of header
///   names and values are accepted.
/// - A JSON string is the decoded string as the body, with status 200 and
///   `content-type: application/json`, as API Gateway returns it.
/// - Any other JSON value is returned as-is with status 200 and
///   `content-type: application/json`.
///
/// The bytes are screened for duplicate members first: which `statusCode`,
/// `headers`, or `body` the gateway honors must not depend on the parser.
/// Mapped headers go through the same sanitization as provider response headers
/// (hop-by-hop, credential, provider-control, and signed-URL leak screening).
/// Malformed output is refused with a fixed class and never echoed.
fn api_gateway_v2_terminate_response(
    body: Bytes,
    function_destination: &FunctionDestination,
) -> Result<(u16, HashMap<String, String>, Bytes), InvocationFailure> {
    if crate::util::json_dup_keys::slice_ambiguity(&body).is_some() {
        return Err(invalid_api_gateway_response(
            "API Gateway response is ambiguous (duplicate JSON members or scan budget exceeded)",
        ));
    }
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|_| invalid_api_gateway_response("API Gateway response is not valid JSON"))?;
    let inferred_headers = || {
        let mut headers = HashMap::with_capacity(1);
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers
    };
    let object = match &parsed {
        Value::Object(object) if object.contains_key("statusCode") => object,
        Value::String(text) => {
            return Ok((
                200,
                inferred_headers(),
                Bytes::copy_from_slice(text.as_bytes()),
            ));
        }
        _ => return Ok((200, inferred_headers(), body)),
    };

    let status = object
        .get("statusCode")
        .and_then(Value::as_u64)
        .filter(|status| (200..=599).contains(status))
        .ok_or_else(|| {
            invalid_api_gateway_response(
                "API Gateway `statusCode` must be an integer in the range 200-599",
            )
        })?;
    // Lossless: the range check above bounds it to 599.
    let status = status as u16;

    let mut response_headers = ApiGatewayResponseHeaders::default();
    if let Some(headers) = object.get("headers") {
        let headers = headers.as_object().ok_or_else(|| {
            invalid_api_gateway_response("API Gateway `headers` must be an object")
        })?;
        for (name, value) in headers {
            let value = value.as_str().ok_or_else(|| {
                invalid_api_gateway_response("API Gateway `headers` values must be strings")
            })?;
            response_headers.push(name, value, true)?;
        }
    }
    if let Some(headers) = object.get("multiValueHeaders") {
        let headers = headers.as_object().ok_or_else(|| {
            invalid_api_gateway_response("API Gateway `multiValueHeaders` must be an object")
        })?;
        for (name, values) in headers {
            let values = values.as_array().ok_or_else(|| {
                invalid_api_gateway_response(
                    "API Gateway `multiValueHeaders` values must be arrays of strings",
                )
            })?;
            for value in values {
                let value = value.as_str().ok_or_else(|| {
                    invalid_api_gateway_response(
                        "API Gateway `multiValueHeaders` values must be arrays of strings",
                    )
                })?;
                response_headers.push(name, value, true)?;
            }
        }
    }
    if let Some(cookies) = object.get("cookies") {
        let cookies = cookies.as_array().ok_or_else(|| {
            invalid_api_gateway_response("API Gateway `cookies` must be an array of strings")
        })?;
        for cookie in cookies {
            let cookie = cookie.as_str().ok_or_else(|| {
                invalid_api_gateway_response("API Gateway `cookies` must be an array of strings")
            })?;
            response_headers.push("set-cookie", cookie, false)?;
        }
    }
    let header_map = response_headers.into_header_map()?;

    let is_base64_encoded = match object.get("isBase64Encoded") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(invalid_api_gateway_response(
                "API Gateway `isBase64Encoded` must be a boolean",
            ));
        }
    };
    let response_body = match object.get("body") {
        None => Bytes::new(),
        Some(Value::String(text)) if is_base64_encoded => {
            // Never larger than the already size-capped function response.
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(text.as_bytes())
                .map_err(|_| {
                    invalid_api_gateway_response(
                        "API Gateway `body` must be standard base64 when `isBase64Encoded` is true",
                    )
                })?;
            Bytes::from(decoded)
        }
        Some(Value::String(text)) => Bytes::copy_from_slice(text.as_bytes()),
        Some(_) => {
            return Err(invalid_api_gateway_response(
                "API Gateway `body` must be a string",
            ));
        }
    };

    let headers = sanitize_function_response_headers(&header_map, function_destination);
    Ok((status, headers, response_body))
}

/// A bounded, credential-free AWS error type for operator diagnostics: the
/// `x-amzn-ErrorType` exception name (for example `TooManyRequestsException`),
/// without the URI suffix AWS may append and without any message text.
fn lambda_error_type(headers: &http::HeaderMap) -> Option<String> {
    const MAX_ERROR_TYPE_CHARS: usize = 64;
    let value = headers.get("x-amzn-errortype")?.to_str().ok()?;
    let name: String = value
        .split(':')
        .next()
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .take(MAX_ERROR_TYPE_CHARS)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The AWS SDK default credential chain for `region`.
#[cfg(feature = "secrets-aws")]
fn aws_default_chain_fetcher(region: &str) -> Result<AwsCredentialFetcher, String> {
    Ok(super::utils::aws_refreshing_credentials::aws_default_chain_fetcher(region))
}

/// Builds without `secrets-aws` carry no AWS SDK credential chain, so a
/// serving node refuses the row instead of admitting one that cannot sign.
#[cfg(not(feature = "secrets-aws"))]
fn aws_default_chain_fetcher(_region: &str) -> Result<AwsCredentialFetcher, String> {
    Err(
        "serverless_function: `aws_credentials: default_chain` requires a build with the \
         `secrets-aws` (or `cloud-secrets`) Cargo feature, which this binary was built without"
            .to_string(),
    )
}

#[derive(Clone)]
struct FunctionDestination {
    url: Url,
    sensitive_path: Option<String>,
    sensitive_query_pairs: Vec<(String, String)>,
    sensitive_authority_scalars: Vec<String>,
    has_unresolved_encoding: bool,
}

impl FunctionDestination {
    fn new(raw: &str) -> Result<Self, String> {
        let url = Url::parse(raw)
            .map_err(|_| "serverless_function: invalid function destination URL".to_string())?;
        let mut has_unresolved_encoding = false;
        let sensitive_path = if url.path() != "/" && !url.path().is_empty() {
            let decoded = decode_percent_layers(url.path());
            has_unresolved_encoding |= !decoded.fully_decoded;
            Some(decoded.value)
        } else {
            None
        };
        let (sensitive_query_pairs, query_has_unresolved_encoding) = decoded_url_query_pairs(&url);
        let sensitive_authority_scalars = normalized_authority_scalar_forms(&sensitive_query_pairs);
        has_unresolved_encoding |= query_has_unresolved_encoding;
        Ok(Self {
            url,
            sensitive_path,
            sensitive_query_pairs,
            sensitive_authority_scalars,
            has_unresolved_encoding,
        })
    }

    fn uri_reference_exposes_destination(&self, reference: &str) -> bool {
        // If the accepted destination itself exceeds the bounded decoding
        // budget, no function-controlled URL-valued header can be proven
        // credential free. Keep accepting the provider URL, but strip such
        // response headers fail closed.
        if self.has_unresolved_encoding {
            return true;
        }
        self.uri_reference_exposes_destination_inner(reference, 0)
    }

    fn uri_reference_exposes_destination_inner(&self, reference: &str, depth: usize) -> bool {
        // A signed destination makes an unparseable URI reference unsafe:
        // Ferrum cannot prove that an encoded credential is absent, so fail
        // closed by removing the field. Valid benign relative/absolute
        // references remain eligible below.
        let decoded_reference = decode_percent_layers(reference);
        if !decoded_reference.fully_decoded {
            return true;
        }
        let Some(candidate) = self
            .url
            .join(reference)
            .ok()
            .or_else(|| self.url.join(&decoded_reference.value).ok())
        else {
            return true;
        };

        // Do not forward redirect userinfo supplied by a function. It is both a
        // credential-bearing URI surface and unnecessary for identifying a
        // benign redirect destination.
        if !candidate.username().is_empty() || candidate.password().is_some() {
            return true;
        }

        // URL normalization removes an explicit default port (`:443` for
        // HTTPS and `:80` for HTTP). Inspect the supplied authority before
        // normalization so a protected query scalar cannot be hidden there.
        let exposes_explicit_port_scalar = explicit_uri_authority_port(reference)
            .into_iter()
            .chain(explicit_uri_authority_port(&decoded_reference.value))
            .any(|port| self.sensitive_query_scalars().any(|value| value == port));
        if exposes_explicit_port_scalar {
            return true;
        }

        // A function can exfiltrate a DNS-compatible signed query component
        // through the authority even when the path/query/fragment are benign.
        // URL parsing lowercases ASCII domains and IDNA-normalizes Unicode, so
        // compare both original and normalized scalar forms at complete
        // hostname-label (or IP-segment) boundaries.
        let exposes_host_scalar = candidate.host_str().is_some_and(|host| {
            self.sensitive_authority_scalars
                .iter()
                .any(|value| authority_contains_scalar_sequence(host, value))
        });
        let exposes_port_scalar = candidate.port().is_some_and(|port| {
            let port = port.to_string();
            self.sensitive_query_scalars()
                .any(|value| value == port.as_str())
        });
        if exposes_host_scalar || exposes_port_scalar {
            return true;
        }

        // A protected query component can itself be a syntactically valid URI
        // scheme. URL parsing normalizes schemes to ASCII lowercase, so compare
        // exact components case-insensitively instead of allowing a function to
        // echo a signed scalar as `secret://attacker.example`.
        if self
            .sensitive_query_scalars()
            .any(|value| value.eq_ignore_ascii_case(candidate.scheme()))
        {
            return true;
        }

        let (candidate_pairs, query_has_unresolved_encoding) = decoded_url_query_pairs(&candidate);
        if query_has_unresolved_encoding {
            return true;
        }

        let candidate_path = decode_percent_layers(candidate.path());
        if !candidate_path.fully_decoded {
            return true;
        }
        let candidate_path = candidate_path.value;
        let exposes_signed_path = self
            .sensitive_path
            .as_deref()
            .is_some_and(|path| path_contains_segment_sequence(&candidate_path, path));
        // A signed path is credential material even if the function copies it
        // onto another authority. Restricting this comparison to same-origin
        // references would disclose path-embedded tokens through an attacker-
        // controlled host. Match the complete configured path at segment
        // boundaries anywhere in the candidate: adding a prefix or descendant
        // segment does not stop the signed path from being echoed, while
        // lookalikes such as `/signed/triggered` remain distinct.
        if exposes_signed_path {
            return true;
        }

        // Query credentials can also be copied into an attacker-controlled
        // redirect path or path parameter. Match complete URI components so a
        // value such as `secret/value` is blocked at `/secret/value`,
        // `/next;leak=secret/value`, and `/next?leak=secret/value`, while
        // `/secret/value-extra` remains distinct.
        if self
            .sensitive_query_scalars()
            .any(|value| uri_component_contains_sequence(&candidate_path, value))
        {
            return true;
        }

        // Query credentials are unsafe even when copied onto another host,
        // path, or parameter name. Compare decoded pairs and protected scalar
        // components exactly so reordering, renaming, key/value swapping, and
        // ordinary percent-encoding changes cannot evade the check without
        // introducing substring false positives.
        if candidate_pairs.iter().any(|candidate| {
            self.sensitive_query_pairs
                .iter()
                .any(|sensitive| candidate == sensitive)
                || self
                    .sensitive_query_scalars()
                    .any(|component| candidate.0 == component || candidate.1 == component)
                || self.sensitive_path.as_deref().is_some_and(|path| {
                    let protected_path = path.trim_matches('/');
                    !protected_path.is_empty()
                        && (candidate.0 == protected_path || candidate.1 == protected_path)
                })
        }) {
            return true;
        }

        // URL-bearing fields commonly embed their next destination in an
        // encoded query value, path segment, or fragment. Inspect those URI
        // references recursively, but only when they are syntactically
        // URI-like: treating every scalar as a relative path would remove
        // benign lookalike values such as
        // `https://example.test/next?label=signed/trigger-extra` that resemble
        // but do not match the signed destination. (An exact copy of the signed
        // path into a query scalar is already blocked above as a renamed
        // disclosure.) When a structural reference remains at the depth
        // boundary, fail closed rather than silently treating uninspected
        // nesting as safe.
        for (key, value) in &candidate_pairs {
            if self.nested_reference_exposes_destination(nested_uri_reference(key), depth)
                || self.nested_reference_exposes_destination(nested_uri_reference(value), depth)
            {
                return true;
            }
        }
        let mut nested_path_references = 0;
        for reference in nested_path_uri_references(&candidate_path) {
            nested_path_references += 1;
            if nested_path_references > MAX_NESTED_PATH_URI_REFERENCES
                || self.nested_reference_exposes_destination(Some(reference), depth)
            {
                return true;
            }
        }
        if let Some(fragment) = candidate.fragment() {
            let decoded_fragment = decode_percent_layers(fragment);
            if !decoded_fragment.fully_decoded {
                return true;
            }
            // Fragments are client-visible to the destination page even when
            // they are scalar rather than URI-shaped. Compare their decoded
            // content directly at URI-component boundaries before the nested
            // reference check so `#secret/value` and
            // `#leak=secret/value` cannot expose a signed query value (and the
            // same applies to a configured signed path).
            if self.sensitive_path.as_deref().is_some_and(|path| {
                // Path-edge slashes are structural delimiters, unlike the
                // slash bytes retained in protected query scalars. Omit
                // them only for this scalar-fragment path comparison so
                // both `#signed/trigger` and `#/signed/trigger` remain
                // governed without weakening query-scalar matching.
                uri_component_contains_sequence(&decoded_fragment.value, path.trim_matches('/'))
            }) || self
                .sensitive_query_scalars()
                .any(|value| uri_component_contains_sequence(&decoded_fragment.value, value))
            {
                return true;
            }
            if self.nested_reference_exposes_destination(
                nested_uri_reference(&decoded_fragment.value),
                depth,
            ) {
                return true;
            }
        }

        false
    }

    /// Credential-bearing scalar components from the configured query.
    ///
    /// Both non-empty sides are protected. Although many signed URLs carry the
    /// secret in a value, providers can place credential material in a query
    /// key even when that key also has a value (for example
    /// `?SIGNED_TOKEN=1`). Choosing only one side would let a redirect copy the
    /// other into a renamed key, value, path, or fragment. Slashes are data in
    /// these decoded scalars and must remain intact for exact comparison.
    fn sensitive_query_scalars(&self) -> impl Iterator<Item = &str> {
        self.sensitive_query_pairs
            .iter()
            .flat_map(|(key, value)| [key.as_str(), value.as_str()])
            .filter(|component| !component.is_empty())
    }

    fn nested_reference_exposes_destination(&self, reference: Option<&str>, depth: usize) -> bool {
        let Some(reference) = reference else {
            return false;
        };
        depth >= MAX_NESTED_DESTINATION_DEPTH
            || self.uri_reference_exposes_destination_inner(reference, depth + 1)
    }

    fn response_header_exposes_destination(
        &self,
        kind: UrlValuedResponseHeader,
        value: &str,
    ) -> bool {
        if value.len() > MAX_URL_VALUED_RESPONSE_HEADER_BYTES {
            return true;
        }
        match kind {
            UrlValuedResponseHeader::Location | UrlValuedResponseHeader::ContentLocation => {
                self.uri_reference_exposes_destination(value)
            }
            UrlValuedResponseHeader::Refresh => match refresh_uri_reference(value) {
                Ok(Some(reference)) => self.uri_reference_exposes_destination(reference),
                Ok(None) => false,
                Err(()) => true,
            },
            UrlValuedResponseHeader::Link => self.link_header_exposes_destination(value),
        }
    }

    fn link_header_exposes_destination(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let mut cursor = 0;
        let mut targets = 0;

        loop {
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            if cursor == bytes.len() {
                return true;
            }
            if bytes[cursor] != b'<' {
                return true;
            }
            let target_start = cursor + 1;
            let Some(relative_end) = value[target_start..].find('>') else {
                return true;
            };
            let target_end = target_start + relative_end;
            targets += 1;
            if targets > MAX_LINK_HEADER_TARGETS
                || self.uri_reference_exposes_destination(&value[target_start..target_end])
            {
                return true;
            }

            cursor = target_end + 1;
            let mut quoted = false;
            let mut escaped = false;
            let mut has_next_target = false;
            while cursor < bytes.len() {
                let byte = bytes[cursor];
                if quoted {
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        quoted = false;
                    }
                } else if byte == b'"' {
                    quoted = true;
                } else if byte == b',' {
                    cursor += 1;
                    has_next_target = true;
                    break;
                } else if byte == b'<' {
                    return true;
                }
                cursor += 1;
            }
            if quoted || escaped {
                return true;
            }
            if cursor == bytes.len() {
                return has_next_target;
            }
        }
    }
}

fn nested_uri_reference(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    // An encoded absolute URL embedded in a path commonly appears as
    // `/https://host/...` after decoding. Remove only that transport slash;
    // ordinary absolute-path references retain their leading slash.
    if let Some(without_slash) = trimmed.strip_prefix('/')
        && (has_ascii_case_insensitive_prefix(without_slash, "http://")
            || has_ascii_case_insensitive_prefix(without_slash, "https://"))
    {
        return Some(without_slash);
    }

    (has_ascii_case_insensitive_prefix(trimmed, "http://")
        || has_ascii_case_insensitive_prefix(trimmed, "https://")
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('?')
        || trimmed.starts_with('#'))
    .then_some(trimmed)
}

fn decoded_url_query_pairs(url: &Url) -> (Vec<(String, String)>, bool) {
    let mut pairs = Vec::new();
    let mut has_unresolved_encoding = false;
    for pair in url
        .query()
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|pair| !pair.is_empty())
    {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        // A URL query is not necessarily form data. Decode percent escapes
        // without translating a literal '+' to a space so signed tokens that
        // contain '+' compare consistently with their `%2B` representation.
        let key = decode_percent_layers(key);
        let value = decode_percent_layers(value);
        has_unresolved_encoding |= !key.fully_decoded || !value.fully_decoded;
        pairs.push((key.value, value.value));
    }
    (pairs, has_unresolved_encoding)
}

fn normalized_authority_scalar_forms(pairs: &[(String, String)]) -> Vec<String> {
    let mut forms = Vec::new();
    let mut seen = HashSet::new();
    for component in pairs
        .iter()
        .flat_map(|(key, value)| [key.as_str(), value.as_str()])
        .filter(|component| !component.is_empty())
    {
        for form in [
            Some(component.to_string()),
            normalized_authority_scalar(component),
        ]
        .into_iter()
        .flatten()
        {
            let dedup_key = form.to_ascii_lowercase();
            if seen.insert(dedup_key) {
                forms.push(form);
            }
        }
    }
    forms
}

fn normalized_authority_scalar(value: &str) -> Option<String> {
    Some(match Host::parse(value).ok()? {
        Host::Domain(hostname) => hostname,
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    })
}

fn authority_contains_scalar_sequence(candidate: &str, sensitive: &str) -> bool {
    let candidate = candidate.as_bytes();
    let sensitive = sensitive.as_bytes();
    if sensitive.is_empty() || sensitive.len() > candidate.len() {
        return false;
    }

    candidate
        .windows(sensitive.len())
        .enumerate()
        .any(|(index, window)| {
            if !window.eq_ignore_ascii_case(sensitive) {
                return false;
            }
            let end = index + sensitive.len();
            let starts_at_boundary = sensitive
                .first()
                .copied()
                .is_some_and(is_authority_scalar_boundary)
                || index == 0
                || candidate
                    .get(index - 1)
                    .copied()
                    .is_some_and(is_authority_scalar_boundary);
            let ends_at_boundary = sensitive
                .last()
                .copied()
                .is_some_and(is_authority_scalar_boundary)
                || end == candidate.len()
                || candidate
                    .get(end)
                    .copied()
                    .is_some_and(is_authority_scalar_boundary);
            starts_at_boundary && ends_at_boundary
        })
}

fn is_authority_scalar_boundary(byte: u8) -> bool {
    matches!(byte, b'.' | b':' | b'[' | b']')
}

fn path_contains_segment_sequence(candidate: &str, sensitive: &str) -> bool {
    if sensitive.is_empty() {
        return false;
    }
    candidate.match_indices(sensitive).any(|(index, _)| {
        let end = index + sensitive.len();
        let starts_at_boundary = sensitive.starts_with('/')
            || index == 0
            || candidate.as_bytes().get(index - 1) == Some(&b'/');
        let ends_at_boundary = sensitive.ends_with('/')
            || end == candidate.len()
            || candidate.as_bytes().get(end) == Some(&b'/');
        starts_at_boundary && ends_at_boundary
    })
}

fn uri_component_contains_sequence(candidate: &str, sensitive: &str) -> bool {
    if sensitive.is_empty() {
        return false;
    }
    candidate.match_indices(sensitive).any(|(index, _)| {
        let end = index + sensitive.len();
        let starts_at_boundary = sensitive.starts_with('/')
            || index == 0
            || candidate
                .as_bytes()
                .get(index - 1)
                .copied()
                .is_some_and(is_uri_component_boundary);
        let ends_at_boundary = sensitive.ends_with('/')
            || end == candidate.len()
            || candidate
                .as_bytes()
                .get(end)
                .copied()
                .is_some_and(is_uri_component_boundary);
        starts_at_boundary && ends_at_boundary
    })
}

fn is_uri_component_boundary(byte: u8) -> bool {
    !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn nested_path_uri_references(value: &str) -> impl Iterator<Item = &str> {
    value.char_indices().filter_map(move |(index, _)| {
        let reference = &value[index..];
        let starts_at_boundary = index == 0
            || value
                .as_bytes()
                .get(index - 1)
                .copied()
                .is_some_and(is_uri_component_boundary);
        (starts_at_boundary
            && (has_ascii_case_insensitive_prefix(reference, "http://")
                || has_ascii_case_insensitive_prefix(reference, "https://")))
        .then_some(reference)
    })
}

fn explicit_uri_authority_port(value: &str) -> Option<&str> {
    let value = value.trim();
    let authority_and_suffix = if let Some(authority) = value.strip_prefix("//") {
        authority
    } else {
        let scheme_end = value.find(':')?;
        let scheme = &value[..scheme_end];
        if !is_valid_uri_scheme(scheme)
            || !value
                .get(scheme_end..)
                .is_some_and(|suffix| suffix.starts_with("://"))
        {
            return None;
        }
        value.get(scheme_end + "://".len()..)?
    };
    let authority_end = authority_and_suffix
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_suffix.len());
    let authority = &authority_and_suffix[..authority_end];
    let host_and_port = authority.rsplit('@').next()?;
    let port = if let Some(bracketed) = host_and_port.strip_prefix('[') {
        let closing_bracket = bracketed.find(']')? + 1;
        host_and_port
            .get(closing_bracket + 1..)?
            .strip_prefix(':')?
    } else {
        host_and_port.rsplit_once(':')?.1
    };
    (!port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())).then_some(port)
}

fn is_valid_uri_scheme(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn has_ascii_case_insensitive_prefix(value: &str, prefix: &str) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix.as_bytes()))
}

const MAX_REDIRECT_PERCENT_DECODE_LAYERS: usize = 8;
const MAX_NESTED_DESTINATION_DEPTH: usize = 2;
const MAX_URL_VALUED_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const MAX_LINK_HEADER_TARGETS: usize = 32;
const MAX_NESTED_PATH_URI_REFERENCES: usize = 32;

#[derive(Clone, Copy)]
enum UrlValuedResponseHeader {
    Location,
    ContentLocation,
    Refresh,
    Link,
}

impl UrlValuedResponseHeader {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "location" => Some(Self::Location),
            "content-location" => Some(Self::ContentLocation),
            "refresh" => Some(Self::Refresh),
            "link" => Some(Self::Link),
            _ => None,
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Location => 0,
            Self::ContentLocation => 1,
            Self::Refresh => 2,
            Self::Link => 3,
        }
    }

    fn allows_combined_values(self) -> bool {
        matches!(self, Self::Link)
    }
}

fn is_refresh_delay_separator(character: char) -> bool {
    matches!(character, ';' | ',') || character.is_ascii_whitespace()
}

fn refresh_uri_reference(value: &str) -> Result<Option<&str>, ()> {
    let value = value.trim_start_matches(|character: char| character.is_ascii_whitespace());
    let Some(separator) = value.find(is_refresh_delay_separator) else {
        return Ok(None);
    };
    // The browser Refresh algorithm accepts semicolon, comma, or ASCII
    // whitespace after the leading delay. Consume a repeated separator run
    // conservatively so it cannot hide a client-visible destination.
    let directive = value[separator..]
        .trim_start_matches(is_refresh_delay_separator)
        .trim();
    if directive.is_empty() {
        return Ok(None);
    }
    if !has_ascii_case_insensitive_prefix(directive, "url") {
        // Refresh consumers accept a bare URI after the delay separator even
        // without `url=`. Any non-empty scalar is also a valid relative URI
        // reference, so inspect it as a target; benign extensions still pass
        // when they do not expose the signed destination.
        return Ok(Some(directive));
    }
    let after_name = &directive["url".len()..];
    if after_name
        .as_bytes()
        .first()
        .is_some_and(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
    {
        return Ok(Some(directive));
    }
    let Some(target) = after_name.trim_start().strip_prefix('=') else {
        return Err(());
    };
    let target = target.trim();
    if target.is_empty() {
        return Err(());
    }
    if matches!(target.as_bytes()[0], b'\'' | b'"') {
        let quote = target.as_bytes()[0];
        if target.len() < 2 || target.as_bytes()[target.len() - 1] != quote {
            return Err(());
        }
        let unquoted = &target[1..target.len() - 1];
        if unquoted.is_empty() || unquoted.as_bytes().contains(&quote) {
            return Err(());
        }
        Ok(Some(unquoted))
    } else {
        Ok(Some(target))
    }
}

struct DecodedPercentLayers {
    value: String,
    fully_decoded: bool,
}

fn decode_percent_layers(value: &str) -> DecodedPercentLayers {
    let mut decoded = value.to_string();
    for _ in 0..MAX_REDIRECT_PERCENT_DECODE_LAYERS {
        let Some(next) = strictly_decode_percent_layer(&decoded) else {
            return DecodedPercentLayers {
                value: decoded,
                fully_decoded: false,
            };
        };
        if next == decoded {
            return DecodedPercentLayers {
                value: decoded,
                fully_decoded: true,
            };
        }
        decoded = next;
    }
    let Some(next) = strictly_decode_percent_layer(&decoded) else {
        return DecodedPercentLayers {
            value: decoded,
            fully_decoded: false,
        };
    };
    DecodedPercentLayers {
        fully_decoded: next == decoded,
        value: decoded,
    }
}

fn strictly_decode_percent_layer(value: &str) -> Option<String> {
    if !has_valid_percent_triplets(value) {
        return None;
    }
    percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|decoded| decoded.into_owned())
}

fn sanitize_function_response_headers(
    headers: &http::HeaderMap,
    function_destination: &FunctionDestination,
) -> HashMap<String, String> {
    let connection_listed: HashSet<HeaderName> =
        crate::proxy::headers::parse_connection_listed_headers(headers)
            .into_iter()
            .collect();
    let mut safe: HashMap<String, String> = HashMap::new();
    let mut destination_header_blocked = [false; 4];
    for (name, value) in headers {
        let lower = name.as_str();
        if connection_listed.contains(name)
            || crate::proxy::headers::is_backend_response_strip_header(lower)
            || is_protocol_managed_or_unsafe_response_header(lower)
        {
            continue;
        }
        // GHSA-j26x-88q2-wq5m: keep UTF-8 obs-text (a non-ASCII
        // `Content-Disposition` filename) exactly as every backend-response
        // collector does; only a value that is not valid UTF-8 is dropped,
        // and that drop is counted.
        let Some(value) = crate::proxy::backend_response_field_value_str(name, value) else {
            continue;
        };
        if let Some(kind) = UrlValuedResponseHeader::from_name(lower) {
            let index = kind.index();
            if destination_header_blocked[index]
                || function_destination.response_header_exposes_destination(kind, value)
            {
                safe.remove(lower);
                destination_header_blocked[index] = true;
                continue;
            }
            if safe.contains_key(lower) {
                // Location, Content-Location, and Refresh are singleton
                // fields. Folding duplicate lines can synthesize a new URI
                // scalar that neither original line exposed, so fail closed.
                // Link is list-valued; preserve it only after validating the
                // exact combined field that Ferrum will return downstream.
                let combined_is_unsafe = if kind.allows_combined_values() {
                    match safe.get_mut(lower) {
                        Some(existing) => {
                            existing.push_str(", ");
                            existing.push_str(value);
                            function_destination.response_header_exposes_destination(kind, existing)
                        }
                        None => true,
                    }
                } else {
                    true
                };
                if combined_is_unsafe {
                    safe.remove(lower);
                    destination_header_blocked[index] = true;
                }
                continue;
            }
        }
        if lower == "set-cookie" {
            crate::proxy::headers::append_set_cookie_header(&mut safe, value.to_string());
        } else {
            safe.entry(lower.to_string())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(value);
                })
                .or_insert_with(|| value.to_string());
        }
    }
    safe
}

fn is_protocol_managed_or_unsafe_response_header(name: &str) -> bool {
    matches!(
        name,
        "content-length"
            | "authorization"
            | "proxy-authorization"
            | "authentication-info"
            | "proxy-authentication-info"
            | "cookie"
            | "x-api-key"
            | "x-functions-key"
            | "alt-svc"
            | "server"
            | "via"
            | "cf-ray"
    ) || name.starts_with("x-amz-")
        || name.starts_with("x-goog-")
        || name.starts_with("x-functions-")
        || name.starts_with("x-ms-")
        || name.starts_with("x-azure-")
        || name.starts_with("x-cloud-")
        || name.starts_with("x-envoy-")
}

fn http_url_hostname(parsed: &Url, field: &str) -> Result<String, String> {
    let host = parsed.host().ok_or_else(|| {
        format!("serverless_function: `{field}` must include a hostname or IP address")
    })?;

    Ok(match host {
        Host::Domain(hostname) => hostname.to_string(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    })
}

fn has_non_empty_authority(url: &str) -> bool {
    let Some((_, after_scheme)) = url.split_once(':') else {
        return false;
    };
    let Some(authority_and_path) = after_scheme.strip_prefix("//") else {
        return false;
    };
    let authority_end = authority_and_path
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_path.len());

    authority_end > 0
}

fn request_content_type<'a>(
    headers: &'a HashMap<String, String>,
    ctx: &'a RequestContext,
) -> Option<&'a str> {
    headers
        .get("content-type")
        .map(String::as_str)
        .or_else(|| ctx.headers.get("content-type").map(String::as_str))
}

/// True when the frontend classified this request as native gRPC.
///
/// The request-scoped flavor is the ONLY classification used here. Production
/// frontends stamp `RequestContext::request_http_flavor` once at intake, and
/// every downstream consumer of the framed terminate contract — the reject
/// finalizer's `is_grpc_request`, the H1/H2 body builder, and the H3 writers —
/// keys off that same intake decision. The live effective `content-type` is
/// mutable: `request_transformer` runs before this plugin and can rewrite a
/// Plain request's `content-type` to `application/grpc`. Honouring that would
/// make `serverless_function` author a framed unary response for a request the
/// frontend and finalizer still treat as ordinary HTTP, so the header is not
/// consulted.
///
/// gRPC-Web is a separate question with the opposite problem — see
/// [`is_grpc_web_terminate_request`], where the live header is *insufficient*
/// rather than untrustworthy.
fn is_native_grpc_terminate_request(ctx: &RequestContext) -> bool {
    ctx.is_native_grpc_request()
}

/// True when the client spoke gRPC-Web, including after translation.
///
/// The live `content-type` alone cannot answer this: `grpc_web` (priority 260)
/// runs its `on_request_received` / `before_proxy` well ahead of this plugin
/// (3025) and rewrites both `ctx.headers` and the effective header view to
/// `application/grpc`, so a translated browser request is indistinguishable
/// from native gRPC by header inspection at this point. The request-scoped
/// markers are the authoritative signal — the translation claim
/// (`request_is_grpc_web_translated`) and the retained client representation
/// used by pass-through deployments that omit the plugin
/// (`client_uses_grpc_web`) — and neither is derivable from client input.
fn is_grpc_web_terminate_request(headers: &HashMap<String, String>, ctx: &RequestContext) -> bool {
    if crate::plugins::grpc_web::request_is_grpc_web_translated(ctx)
        || crate::plugins::grpc_web::client_uses_grpc_web(ctx)
    {
        return true;
    }
    request_content_type(headers, ctx)
        .is_some_and(crate::plugins::grpc_web::is_grpc_web_content_type)
}

fn sanitize_grpc_terminate_message(message: &str) -> String {
    message
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Render a function-controlled field name for an operator diagnostic: control
/// characters, Unicode line separators, and the surrounding quote delimiter
/// become single-line escapes, and the displayed fragment is capped at
/// [`MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS`].
fn render_grpc_terminate_diagnostic_field_name(name: &str) -> String {
    let mut out = String::new();
    let mut displayed = 0usize;
    for ch in name.chars() {
        let segment = match ch {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            '\'' => "\\'".to_string(),
            '\\' => "\\\\".to_string(),
            '\u{2028}' => "\\u{2028}".to_string(),
            '\u{2029}' => "\\u{2029}".to_string(),
            c if c.is_control() => format!("\\u{{{:04x}}}", c as u32),
            c => c.to_string(),
        };
        let segment_chars = segment.chars().count();
        if displayed.saturating_add(segment_chars) > MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS
        {
            if displayed < MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS {
                out.push('…');
            }
            break;
        }
        displayed = displayed.saturating_add(segment_chars);
        out.push_str(&segment);
    }
    out
}

/// Bound a terminate-contract operator detail to a single line of at most
/// [`MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS`] characters.
fn bound_grpc_terminate_operator_detail(detail: String) -> String {
    let single_line: String = detail
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let char_count = single_line.chars().count();
    if char_count <= MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS {
        return single_line;
    }
    let keep = MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS.saturating_sub(1);
    let truncated: String = single_line.chars().take(keep).collect();
    format!("{truncated}…")
}

/// Fail-closed terminate-contract refusal under the fixed client-visible class.
/// The operator detail is bounded and single-line; the client only sees `code`.
fn invalid_grpc_terminate_response(operator_detail: impl Into<String>) -> InvocationFailure {
    InvocationFailure::new(
        "invalid_grpc_terminate_response",
        bound_grpc_terminate_operator_detail(operator_detail.into()),
    )
}

/// Diagnostic for unknown top-level contract members: a deterministic bounded
/// sample plus a count, never an unbounded joined inventory of names.
/// Returns `None` when every member is recognized.
fn unknown_grpc_terminate_fields_detail<'a>(
    unknown_keys: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let mut unknown_count = 0usize;
    let mut sample: Vec<&'a str> = Vec::with_capacity(MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE);
    for key in unknown_keys {
        unknown_count += 1;
        if sample.len() < MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE {
            sample.push(key);
        }
    }
    if unknown_count == 0 {
        return None;
    }
    let mut rendered = String::from("unknown gRPC terminate response field(s) (");
    rendered.push_str(&unknown_count.to_string());
    rendered.push_str("): ");
    for (index, key) in sample.iter().enumerate() {
        if index > 0 {
            rendered.push_str(", ");
        }
        rendered.push('\'');
        rendered.push_str(&render_grpc_terminate_diagnostic_field_name(key));
        rendered.push('\'');
    }
    if unknown_count > sample.len() {
        rendered.push_str(", …");
    }
    Some(rendered)
}

/// Encode a sanitized status message into the canonical `grpc-message` wire
/// form required by the gRPC HTTP/2 mapping:
///
/// ```text
/// Status-Message         = Percent-Encoded
/// Percent-Encoded        = 1*(Percent-Byte-Unescaped / Percent-Encoded-Byte)
/// Percent-Byte-Unescaped = %x20-%x24 / %x26-%x7E
/// Percent-Encoded-Byte   = "%" 2HEXDIG
/// ```
///
/// Bytes the grammar allows unescaped stay literal. `%` (0x25) is escaped so an
/// author's literal percent sign cannot be decoded by the client as an escape,
/// and every byte outside `0x20..=0x7E` — ASCII controls the CR/LF sanitizer
/// does not cover, `DEL`, and each UTF-8 continuation byte of a non-ASCII
/// character — is escaped as `%XX`. Hex digits are uppercase, matching the
/// canonical form other gRPC implementations emit.
///
/// The result is pure printable ASCII, so it is a valid HTTP field value by
/// construction, contains no CR/LF, and is a fixed point of the gateway's
/// downstream `sanitize_grpc_message` (the input was already trimmed, so no
/// leading/trailing space survives to be trimmed again). That is what keeps the
/// emitted value byte-stable across the H1/H2 normalizer and both H3 writers.
fn percent_encode_grpc_message(message: &str) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(message.len());
    for &byte in message.as_bytes() {
        if matches!(byte, 0x20..=0x24 | 0x26..=0x7e) {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
            encoded.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
        }
    }
    encoded
}

/// Frame one uncompressed unary gRPC DATA message: flag(0) + BE length + bytes.
fn frame_uncompressed_unary_grpc_message(message: &[u8]) -> Result<Bytes, String> {
    let len = u32::try_from(message.len()).map_err(|_| {
        "serverless_function: gRPC terminate message exceeds u32 length".to_string()
    })?;
    let mut framed = Vec::with_capacity(5 + message.len());
    framed.push(0);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    Ok(Bytes::from(framed))
}

/// Decode a standard-base64 contract field under a decoded-byte ceiling.
///
/// `limit_label` names the ceiling that was violated so an operator can tell a
/// `max_response_body_bytes` overrun apart from a trailer-value overrun without
/// reading the source.
fn decode_bounded_base64_field(
    value: &str,
    field: &str,
    max_decoded_bytes: usize,
    limit_label: &str,
) -> Result<Vec<u8>, String> {
    // Reject standard/base64url alphabet waste that would decode far beyond the
    // ceiling before allocating the decoded buffer.
    let approx_decoded = value.len().saturating_mul(3) / 4;
    if approx_decoded > max_decoded_bytes.saturating_add(3) {
        return Err(format!(
            "serverless_function: gRPC terminate '{field}' exceeds {limit_label}"
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value.as_bytes())
        .map_err(|_| {
            format!("serverless_function: gRPC terminate '{field}' must be standard base64")
        })?;
    if decoded.len() > max_decoded_bytes {
        return Err(format!(
            "serverless_function: gRPC terminate '{field}' exceeds {limit_label}"
        ));
    }
    Ok(decoded)
}

fn is_reserved_grpc_terminate_trailer_name(name: &str) -> bool {
    crate::proxy::grpc_proxy::is_reserved_grpc_terminal_metadata(name)
        || name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("grpc-encoding")
        || name.eq_ignore_ascii_case("grpc-accept-encoding")
}

/// Charge a built terminate field map the way an H2/H3 peer charges a header
/// list: name bytes + value bytes + per-field overhead, over every field.
///
/// Returns `None` on arithmetic overflow so the caller fails closed rather than
/// wrapping into an apparently small total.
fn grpc_terminate_terminal_block_bytes(fields: &HashMap<String, String>) -> Option<usize> {
    let mut total: usize = 0;
    for (name, value) in fields {
        total = total
            .checked_add(name.len())?
            .checked_add(value.len())?
            .checked_add(GRPC_TERMINATE_HEADER_FIELD_OVERHEAD_BYTES)?;
    }
    Some(total)
}

/// Parse the terminate-mode native-gRPC JSON contract and build the client
/// RejectBinary parts (HTTP 200 + `application/grpc` + framed unary body /
/// trailers-only signalling).
///
/// Contract (fail-closed, unknown fields rejected):
/// ```json
/// {
///   "grpc_status": 0,
///   "grpc_message": "optional",
///   "message_base64": "optional raw protobuf bytes",
///   "status_details_base64": "optional grpc-status-details-bin",
///   "trailers": { "x-custom": "value" }
/// }
/// ```
///
/// The gateway owns framing and reserved terminal metadata. Compression and
/// streaming forms are rejected explicitly.
///
/// The raw bytes are screened with the shared bounded duplicate-member scanner
/// ([`crate::util::json_dup_keys`], advisory `GHSA-c78j-5w9p-cpq6`) BEFORE
/// `serde_json` collapses them. `serde_json` keeps the LAST of duplicate object
/// members, so without this screen a function response carrying
/// `"grpc_status": 0` twice — or spelling one of them with a `\u` escape, or
/// duplicating a member of the nested `trailers` object — would have the
/// gateway author a terminal status/trailer set that a first-wins parser reading
/// the same bytes never agrees with. That authored representation is exactly
/// what `FramedGrpcUnaryProvenance` then binds and emits as trailers, so the
/// ambiguity must be refused rather than resolved.
fn build_native_grpc_terminate_response(
    function_http_status: u16,
    body: &[u8],
    max_response_body_bytes: usize,
) -> Result<(u16, Bytes, HashMap<String, String>), InvocationFailure> {
    if !(200..=299).contains(&function_http_status) {
        return Err(InvocationFailure::new(
            "invalid_grpc_terminate_status",
            format!(
                "gRPC terminate requires a 2xx function HTTP status, got {function_http_status}"
            ),
        ));
    }

    // Screen the RAW bytes before `serde_json` collapses duplicate members. The
    // scanner walks nested objects under explicit budgets and compares DECODED
    // member names, so an escaped-equivalent spelling and a duplicate inside
    // `trailers` are both caught; budget exhaustion fails closed as well.
    // Ordinary malformed bytes report nothing here and keep the existing
    // malformed-body diagnostic below.
    //
    // `reason` is one of a fixed set of `&'static str` values and never contains
    // any byte of the inspected document, so this stays operator-safe even
    // though the function response is attacker-influencable through the request.
    if let Some(reason) = crate::util::json_dup_keys::slice_ambiguity(body) {
        return Err(invalid_grpc_terminate_response(format!(
            "gRPC terminate function response is ambiguous: {reason}"
        )));
    }

    let parsed: Value = serde_json::from_slice(body).map_err(|_| {
        invalid_grpc_terminate_response("gRPC terminate function response must be a JSON object")
    })?;
    let object = parsed.as_object().ok_or_else(|| {
        invalid_grpc_terminate_response("gRPC terminate function response must be a JSON object")
    })?;

    // Reject unsupported streaming / compression contract shapes explicitly
    // before the generic unknown-field diagnostic so operators get a precise
    // reason rather than a field-list error.
    if object.contains_key("streaming")
        || object.contains_key("messages")
        || object.contains_key("grpc_encoding")
        || object.contains_key("message_compressed")
        || object.contains_key("compression")
    {
        return Err(InvocationFailure::new(
            "unsupported_grpc_terminate_encoding",
            "gRPC terminate supports only uncompressed unary responses",
        ));
    }

    // Never collect/sort/join an unbounded inventory of unknown names solely for
    // logging. serde_json::Map iterates in a fixed order for a given body (the
    // `preserve_order` feature is enabled transitively, by `bson`, so that is
    // document order), so the first sample slots are deterministic; only a
    // bounded sample plus a count is rendered, and each name fragment is
    // escaped/capped.
    if let Some(detail) = unknown_grpc_terminate_fields_detail(
        object
            .keys()
            .map(String::as_str)
            .filter(|key| !GRPC_TERMINATE_RESPONSE_FIELDS.contains(key)),
    ) {
        return Err(invalid_grpc_terminate_response(detail));
    }

    let grpc_status = object
        .get("grpc_status")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            invalid_grpc_terminate_response(
                "gRPC terminate response requires integer 'grpc_status'",
            )
        })?;
    if grpc_status > u64::from(u32::MAX) {
        return Err(invalid_grpc_terminate_response(
            "gRPC terminate 'grpc_status' is out of range",
        ));
    }
    let grpc_status = grpc_status as u32;

    let grpc_message = match object.get("grpc_message") {
        None => None,
        Some(Value::String(message)) => {
            // The contract documents `grpc_message` as human-readable text, but
            // the wire field is `Percent-Encoded` per the gRPC HTTP mapping.
            // Normalize CR/LF deterministically first, then encode; emitting the
            // raw text would put a bare `%` (which clients decode as an escape)
            // and raw non-ASCII bytes into a field whose grammar forbids both.
            let sanitized = sanitize_grpc_terminate_message(message);
            if sanitized.is_empty() {
                None
            } else {
                let encoded = percent_encode_grpc_message(&sanitized);
                // `grpc_message` becomes a terminal trailer value, so it is
                // bound by the same advertised wire ceiling every other trailer
                // value is. Without this it inherits only
                // `max_response_body_bytes` — many MiB on a default deployment —
                // and a single status message could dominate the TRAILERS block.
                // The check is on the ENCODED bytes because those are what reach
                // the wire: percent-encoding expands a byte threefold, so
                // bounding the pre-encoding string would admit a ~24 KiB field.
                if encoded.len() > MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES {
                    return Err(invalid_grpc_terminate_response(format!(
                        "gRPC terminate 'grpc_message' exceeds {MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES} bytes once percent-encoded"
                    )));
                }
                // Custom trailers are field-value validated below; hold the
                // protocol-owned message to the same bar. Percent-encoding
                // already guarantees printable ASCII, so this cannot fire today
                // — it is retained so a future change to the encoder fails
                // closed here rather than silently dropping `grpc-message` at
                // trailer construction, where `header_value_from_text` errors are
                // discarded.
                if crate::util::http_headers::header_value_from_text(&encoded).is_err() {
                    return Err(invalid_grpc_terminate_response(
                        "gRPC terminate 'grpc_message' is not a valid HTTP field value",
                    ));
                }
                Some(encoded)
            }
        }
        Some(_) => {
            return Err(invalid_grpc_terminate_response(
                "gRPC terminate 'grpc_message' must be a string",
            ));
        }
    };

    // Message bytes are raw protobuf (not length-prefixed). Frame overhead is 5
    // bytes; keep the framed unary payload within max_response_body_bytes.
    let max_message_bytes = max_response_body_bytes.saturating_sub(5);
    let message_bytes = match object.get("message_base64") {
        None => None,
        Some(Value::String(encoded)) => {
            if encoded.is_empty() {
                Some(Vec::new())
            } else {
                Some(
                    decode_bounded_base64_field(
                        encoded,
                        "message_base64",
                        max_message_bytes,
                        "max_response_body_bytes",
                    )
                    .map_err(invalid_grpc_terminate_response)?,
                )
            }
        }
        Some(_) => {
            return Err(invalid_grpc_terminate_response(
                "gRPC terminate 'message_base64' must be a string",
            ));
        }
    };

    let status_details = match object.get("status_details_base64") {
        None => None,
        Some(Value::String(encoded)) => {
            if encoded.is_empty() {
                None
            } else {
                // The ceiling is on the re-encoded wire value, so the decoded
                // ceiling is scaled down by base64's 4/3 expansion. Bounding the
                // decoded bytes at the wire cap instead would admit a ~10.9 KiB
                // trailer value.
                let details_limit_label = format!(
                    "the {MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES}-byte \
                     grpc-status-details-bin trailer value ceiling"
                );
                let decoded = decode_bounded_base64_field(
                    encoded,
                    "status_details_base64",
                    MAX_GRPC_TERMINATE_STATUS_DETAILS_DECODED_BYTES,
                    &details_limit_label,
                )
                .map_err(invalid_grpc_terminate_response)?;
                // grpc-status-details-bin is a binary trailer; re-encode the
                // validated bytes so only well-formed base64 reaches the wire.
                let reencoded = base64::engine::general_purpose::STANDARD.encode(decoded);
                // Belt-and-braces on the value that is actually emitted: the
                // decoded ceiling above is derived from this one, so a future
                // change to either constant cannot silently widen the wire cap.
                if reencoded.len() > MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES {
                    return Err(invalid_grpc_terminate_response(format!(
                        "gRPC terminate 'status_details_base64' re-encodes to more than \
                         {MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES} bytes"
                    )));
                }
                Some(reencoded)
            }
        }
        Some(_) => {
            return Err(invalid_grpc_terminate_response(
                "gRPC terminate 'status_details_base64' must be a string",
            ));
        }
    };

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert("grpc-status".to_string(), grpc_status.to_string());
    if let Some(message) = grpc_message {
        response_headers.insert("grpc-message".to_string(), message);
    }
    if let Some(details) = status_details {
        response_headers.insert("grpc-status-details-bin".to_string(), details);
    }

    if let Some(trailers_value) = object.get("trailers") {
        let trailers = trailers_value.as_object().ok_or_else(|| {
            invalid_grpc_terminate_response(
                "gRPC terminate 'trailers' must be an object of string values",
            )
        })?;
        if trailers.len() > MAX_GRPC_TERMINATE_CUSTOM_TRAILERS {
            return Err(invalid_grpc_terminate_response(format!(
                "gRPC terminate 'trailers' exceeds {MAX_GRPC_TERMINATE_CUSTOM_TRAILERS} entries"
            )));
        }
        // HTTP/gRPC metadata names are case-insensitive, so `X-Foo` and `x-foo`
        // are the SAME trailer. JSON object members are not: both survive
        // parsing as distinct keys and would collapse on insertion, silently
        // emitting whichever the map iterated last. That is nondeterministic
        // (map order) and loses an authored value, so reject it with a
        // field-specific diagnostic instead.
        //
        // Deliberately scoped to case folding: the shared `json_dup_keys` screen
        // at the top of this function already refused every JSON-level duplicate
        // member name (including this nested `trailers` object), so what remains
        // here is the HTTP-specific collision that JSON considers two distinct
        // members.
        let mut seen_trailer_names: HashSet<String> = HashSet::with_capacity(trailers.len());
        for (name, value) in trailers {
            let displayed_name = render_grpc_terminate_diagnostic_field_name(name);
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer name '{displayed_name}' is not a valid HTTP field name"
                ))
            })?;
            let lower = header_name.as_str();
            let displayed_lower = render_grpc_terminate_diagnostic_field_name(lower);
            if !crate::plugins::grpc_web::is_grpc_metadata_name(lower) {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer name '{displayed_name}' is outside the gRPC metadata name alphabet"
                )));
            }
            if !seen_trailer_names.insert(lower.to_string()) {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate 'trailers' declares '{displayed_lower}' more than once; \
                     trailer names are case-insensitive"
                )));
            }
            if is_reserved_grpc_terminate_trailer_name(lower) {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer '{displayed_lower}' is protocol-owned; use the dedicated contract fields"
                )));
            }
            let value = value.as_str().ok_or_else(|| {
                invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer '{displayed_lower}' must be a string"
                ))
            })?;
            if value.len() > MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer '{displayed_lower}' exceeds {MAX_GRPC_TERMINATE_TRAILER_VALUE_BYTES} bytes"
                )));
            }
            if !crate::plugins::grpc_web::is_valid_trailer_value(value)
                || crate::util::http_headers::header_value_from_text(value).is_err()
            {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate trailer '{displayed_lower}' is not a valid gRPC ASCII value"
                )));
            }
            if lower.ends_with("-bin") && !crate::plugins::grpc_web::is_base64_metadata_value(value)
            {
                return Err(invalid_grpc_terminate_response(format!(
                    "gRPC terminate binary trailer '{displayed_lower}' must contain standard base64, with or without padding"
                )));
            }
            // Values are validated above and never interpolated into diagnostics.
            response_headers.insert(lower.to_string(), value.to_string());
        }
    }

    // Aggregate bound on the COMPLETE terminal metadata block. Per-entry and
    // per-count limits above bound one field and the field count; neither bounds
    // the block a peer actually has to accept. `response_headers` is exactly what
    // both authored shapes emit — the framed shape sends it as trailers, the
    // status-only shape as a Trailers-Only HEADERS block — so charging the map
    // here covers both. The gateway's own `content-type` is charged too: it
    // shares that single block in the trailers-only shape, and counting it is
    // the conservative direction.
    //
    // The diagnostic is fixed text: it names no trailer, echoes no value, and so
    // cannot leak attacker- or function-supplied material into operator logs.
    let block_bytes = grpc_terminate_terminal_block_bytes(&response_headers).ok_or_else(|| {
        invalid_grpc_terminate_response(
            "gRPC terminate terminal metadata block size is not representable",
        )
    })?;
    if block_bytes > MAX_GRPC_TERMINATE_TERMINAL_BLOCK_BYTES {
        return Err(invalid_grpc_terminate_response(format!(
            "gRPC terminate terminal metadata exceeds the {MAX_GRPC_TERMINATE_TERMINAL_BLOCK_BYTES}-byte \
             aggregate header-list budget (names + values + 32 bytes per field)"
        )));
    }

    let framed_body = match message_bytes {
        Some(message) => frame_uncompressed_unary_grpc_message(&message)
            .map_err(invalid_grpc_terminate_response)?,
        None => Bytes::new(),
    };
    if framed_body.len() > max_response_body_bytes {
        return Err(invalid_grpc_terminate_response(
            "framed gRPC terminate response exceeds max_response_body_bytes",
        ));
    }

    Ok((200, framed_body, response_headers))
}

// ---------------------------------------------------------------------------
// AWS SigV4 request signing — delegates to shared utils::aws_sigv4 module
// ---------------------------------------------------------------------------

/// Sign an AWS Lambda Invoke API request using SigV4.
/// Returns the headers that must be added to the request.
fn sign_lambda_request(
    config: &aws_sigv4::AwsSigV4Config,
    url_str: &str,
    payload: &[u8],
    now: &UtcTimestamp,
) -> Result<Vec<(String, String)>, String> {
    aws_sigv4::sign_request(
        config,
        "lambda",
        "POST",
        url_str,
        "application/json",
        payload,
        now,
    )
}

/// Test helpers — exposed for unit tests.
#[doc(hidden)]
#[allow(dead_code)]
pub mod test_helpers {
    use super::*;

    /// Expose SigV4 signing for deterministic unit testing.
    /// `aws_config` is a JSON object with `region`, `access_key_id`, `secret_access_key`,
    /// `function_name`.
    pub fn sign_aws_request_test(
        aws_config: &Value,
        url: &str,
        payload: &[u8],
        now: &UtcTimestamp,
    ) -> Result<Vec<(String, String)>, String> {
        let config = aws_sigv4::AwsSigV4Config {
            region: aws_config["region"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            access_key_id: aws_config["access_key_id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            secret_access_key: aws_config["secret_access_key"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            session_token: aws_config["session_token"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from),
        };
        sign_lambda_request(&config, url, payload, now)
    }

    /// Serving-node construction with `fetcher` standing in for the AWS SDK
    /// default chain of an `aws_credentials: default_chain` row, so the
    /// refreshing-credential path is exercised in every build, including one
    /// without the `secrets-aws` feature. Every other admission rule —
    /// including the ambient endpoint scope — applies unchanged.
    pub fn new_with_default_chain_fetcher_test(
        config: &Value,
        http_client: PluginHttpClient,
        fetcher: AwsCredentialFetcher,
    ) -> Result<ServerlessFunction, String> {
        ServerlessFunction::construct(config, http_client, DEFAULT_INSTANCE_ID, Some(fetcher))
    }

    pub fn frame_uncompressed_unary_grpc_message_test(message: &[u8]) -> Result<Bytes, String> {
        frame_uncompressed_unary_grpc_message(message)
    }

    /// The canonical `grpc-message` percent encoder, so the wire form asserted
    /// by tests is the one the plugin actually emits.
    pub fn percent_encode_grpc_message_test(message: &str) -> String {
        percent_encode_grpc_message(message)
    }

    pub fn build_native_grpc_terminate_response_test(
        function_http_status: u16,
        body: &[u8],
        max_response_body_bytes: usize,
    ) -> Result<(u16, Bytes, HashMap<String, String>), String> {
        build_native_grpc_terminate_response(function_http_status, body, max_response_body_bytes)
            .map_err(|failure| failure.operator_detail)
    }

    /// The failure CODE for a refused terminate contract. That code — not the
    /// operator detail — is the only thing `failure_result` puts in the
    /// client-visible reject body, so a test that pins the fail-closed class
    /// must assert on it rather than on the log-only diagnostic.
    pub fn build_native_grpc_terminate_response_error_code_test(
        function_http_status: u16,
        body: &[u8],
        max_response_body_bytes: usize,
    ) -> Result<(), &'static str> {
        build_native_grpc_terminate_response(function_http_status, body, max_response_body_bytes)
            .map(|_| ())
            .map_err(|failure| failure.code)
    }

    /// Complete operator-diagnostic character ceiling for terminate-contract
    /// refusals. Pinned by hostile-input diagnostic tests.
    pub const MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS_TEST: usize =
        MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS;

    /// Per field-name fragment character ceiling inside those diagnostics.
    pub const MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS_TEST: usize =
        MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS;

    /// Maximum unknown top-level names sampled into the diagnostic.
    pub const MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE_TEST: usize =
        MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE;
}

#[async_trait]
impl Plugin for ServerlessFunction {
    fn name(&self) -> &str {
        "serverless_function"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::SERVERLESS_FUNCTION
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::NONE
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_GRPC_PROTOCOLS
    }

    /// The backend relies on the function in both modes: a `pre_proxy` function
    /// may refuse the request and authors backend-visible headers, and a
    /// `terminate` route must never reach the backend. A WebSocket upgrade does
    /// not run this plugin, so the route refuses it. `on_error: continue`
    /// tolerates a failed call, not a request that never made one.
    fn gates_request_admission(&self) -> bool {
        true
    }

    /// A `pre_proxy` function still publishes backend-visible request headers.
    /// It no longer mutates the `before_proxy` header map — this plugin has no
    /// `before_proxy` hook — but its injections land in the backend header
    /// overlay during the finalized-request-egress phase, which is LATER than
    /// the `before_proxy` write it replaced.
    ///
    /// This capability is the composition signal for "backend-visible request
    /// headers change at or after my effective priority", not "I write the
    /// `before_proxy` map". Reporting `false` here would silently admit
    /// `request_deduplication` (priority 3010) alongside a `pre_proxy` function
    /// at 3025, letting deduplication fingerprint headers the function goes on
    /// to change, and would diverge from the pure candidate view in
    /// `plugin_cache::ServerlessSecurityCompositionPlugin` — candidate admission
    /// would reject a chain runtime construction accepted.
    fn modifies_request_headers(&self) -> bool {
        self.mode == InvocationMode::PreProxy
    }

    /// The function is invoked in the finalized-request-egress phase, after
    /// body transforms and every final request-policy hook, so no request
    /// egress happens before finalization (GHSA-4vr5-4wm3-x5xv).
    fn dispatches_finalized_request_egress(&self) -> bool {
        true
    }

    fn requires_prior_request_deduplication(&self) -> bool {
        self.mode == InvocationMode::Terminate
    }

    /// Keeps the buffered-body collection (and therefore
    /// `ctx.request_body_bytes`, the "a body was collected" witness) in front of
    /// the transform/final-hook phases. The bytes the function receives come
    /// from the finalized phase parameter, never from this early buffer.
    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.forward_body
    }

    /// The invocation payload is built from the canonical decoding of the
    /// forwarded query, so it is identical on H1/H2/H3 (advisory
    /// GHSA-gr4p-3qw3-87r5). Declared when the query is forwarded.
    fn requires_decoded_query_params(&self) -> bool {
        self.forward_query_params
    }

    fn should_buffer_request_body(&self, _ctx: &RequestContext) -> bool {
        self.forward_body
    }

    fn needs_request_body_bytes(&self) -> bool {
        self.forward_body
    }

    fn needs_request_body_text(&self) -> bool {
        false
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        self.function_hostname
            .as_ref()
            .map(|h| vec![h.clone()])
            .unwrap_or_default()
    }

    /// Invoke the function over the finalized, backend-visible request.
    ///
    /// `headers` is the immutable finalized pre-egress baseline and `body` is
    /// exactly what the primary backend would receive; every final
    /// request-policy hook (WAF body rules, OpenAPI request schema, body
    /// validation, the post-transform request-size ceiling) has already accepted
    /// that representation. A `pre_proxy` function publishes its supported
    /// post-policy header injections through `backend_header_overlay`, which the
    /// proxy merges into the outbound map after re-establishing gateway-owned
    /// assertions and the egress baggage policy.
    async fn dispatch_finalized_request_egress(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
        backend_header_overlay: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Read the PRIVATE typed claim, not the public
        // `ai_stream_router_claimed` metadata key: invoking a function is
        // irreversible egress of the finalized provider-bound representation,
        // so a later plugin deleting that observability marker must not be able
        // to hand the committed provider credential, model, destination, and
        // query to a function (`GHSA-xhp5-hqj8-3mwg`).
        if ctx.has_ai_stream_router_claim() {
            return PluginResult::Continue;
        }

        // Process-environment AWS credentials are scoped to official Lambda
        // endpoints (issue #6111). Admission already refused anything else;
        // this re-check keeps the invariant at the signing boundary and fails
        // closed regardless of `on_error`, before any byte is sent.
        if let Some(scope) = self
            .aws_config
            .as_ref()
            .and_then(|aws| aws.ambient_endpoint_scope.as_ref())
            && !scope.permits_url(&self.function_destination.url)
        {
            warn_sampled!(
                error_class = AMBIENT_ENDPOINT_REFUSED,
                destination = %self.function_display_url,
                "serverless_function: refused to sign a Lambda invocation with process-environment AWS credentials for an endpoint outside the official AWS Lambda scope"
            );
            ctx.metadata.insert(
                self.metadata_key("error_class"),
                AMBIENT_ENDPOINT_REFUSED.to_string(),
            );
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .serverless_pre_invocation_rejection_owners
                    .extend(state.request_deduplication_states.keys().copied());
            }
            return PluginResult::Reject {
                status_code: 500,
                body: r#"{"error":"serverless function invocation failed","code":"ambient_credential_endpoint_refused"}"#
                    .to_string(),
                headers: HashMap::new(),
            };
        }

        // Terminate + gRPC-Web is unsupported: gRPC-Web framing/trailer encoding
        // is owned by the grpc_web plugin, and RejectBinary normalization cannot
        // synthesize a correct browser-facing response from the unary contract.
        if self.mode == InvocationMode::Terminate && is_grpc_web_terminate_request(headers, ctx) {
            warn_sampled!(
                "serverless_function: terminate mode does not support gRPC-Web requests — \
                 use native application/grpc or HTTP terminate"
            );
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .serverless_pre_invocation_rejection_owners
                    .extend(state.request_deduplication_states.keys().copied());
            }
            return PluginResult::Reject {
                status_code: 500,
                body: r#"{"error":"serverless_function terminate mode does not support gRPC-Web"}"#
                    .to_string(),
                headers: HashMap::new(),
            };
        }

        let native_grpc_terminate =
            self.mode == InvocationMode::Terminate && is_native_grpc_terminate_request(ctx);

        // A native gRPC client needs the framed unary terminate contract; an
        // API Gateway proxy response cannot express it.
        if native_grpc_terminate && self.payload_format == PayloadFormat::AwsApiGatewayV2 {
            return self.pre_invocation_failure_result(
                ctx,
                InvocationFailure::governed_input(
                    "unsupported_grpc_payload_format",
                    "native gRPC terminate requests are not supported with \
                     `payload_format: aws_api_gateway_v2`",
                ),
            );
        }

        let payload = match self.build_invocation_payload(ctx, headers, body) {
            Ok(payload) => payload,
            Err(failure) => return self.pre_invocation_failure_result(ctx, failure),
        };

        if self.mode == InvocationMode::Terminate {
            // The request_deduplication plugin uses this private provenance to
            // distinguish an attempted externally executing terminal response
            // from other synthetic short-circuits that must not be cached.
            // Set it only after all plugin-local fail-closed inspection passes.
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .serverless_external_side_effect_owners
                    .extend(state.request_deduplication_states.keys().copied());
            }
        }

        let (status, response_headers, body) = match self.invoke(payload, ctx).await {
            Ok(result) => result,
            Err(failure) if failure.proven_pre_wire => {
                // The outbound request never reached the function, so no external
                // side effect occurred. Undo the anticipatory terminate-mode
                // side-effect provenance and release the dedup marker like any
                // other pre-invocation rejection, so an identical retry can
                // proceed instead of being blocked/replayed until inflight_ttl.
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    let owners: Vec<u64> =
                        state.request_deduplication_states.keys().copied().collect();
                    for owner in owners {
                        state.serverless_external_side_effect_owners.remove(&owner);
                    }
                }
                return self.pre_invocation_failure_result(ctx, failure);
            }
            Err(mut failure) => {
                // The native gRPC terminate contract forbids falling through
                // to the backend on malformed or oversized function output,
                // including under `on_error: "continue"`. The raw
                // response-size ceiling fires inside `invoke`, before
                // `build_native_grpc_terminate_response` can mark its own
                // refusals mandatory, so promote that class here
                // (`GHSA-4xpr-23qf-v649`). Ordinary transport and provider
                // failures keep the documented `continue` behavior.
                if native_grpc_terminate && failure.describes_function_output {
                    failure.must_reject = true;
                }
                return self.failure_result(ctx, failure);
            }
        };
        ctx.metadata
            .insert(self.metadata_key("status"), status.to_string());

        match self.mode {
            InvocationMode::Terminate => {
                if native_grpc_terminate {
                    match build_native_grpc_terminate_response(
                        status,
                        &body,
                        self.max_response_body_bytes,
                    ) {
                        Ok((status_code, framed_body, grpc_headers)) => {
                            debug!(
                                "serverless_function: terminate mode — returning framed unary gRPC response"
                            );
                            ctx.serverless_terminate_response = true;
                            // Byte-exact provenance for the ONE rejection that
                            // may keep a body on a native gRPC stream, together
                            // with the terminal metadata that is allowed to
                            // reach the client as trailers.
                            //
                            // An empty `framed_body` is the status-only contract
                            // shape: it authors NO frame, so this provenance can
                            // never authorize DATA (`authorized_trailers`
                            // refuses an empty frame). It is still recorded,
                            // because the authored status + terminal metadata
                            // are what let the normalizer tell an *unchanged*
                            // status-only reply (legitimately trailers-only)
                            // apart from one a response-body policy rewrote or
                            // re-statused. Without it, an invalidated
                            // status-only contract falls back to the mutable
                            // reject header map and can ship the contract's
                            // `grpc-status: 0` as an empty Trailers-Only
                            // success.
                            let trailers = grpc_headers
                                .iter()
                                .filter(|(name, _)| !name.eq_ignore_ascii_case("content-type"))
                                .map(|(name, value)| (name.clone(), value.clone()))
                                .collect();
                            let authored = crate::plugins::ServerlessGrpcTerminateFrame {
                                http_status: status_code,
                                frame: framed_body.clone(),
                                trailers,
                            };
                            ctx.serverless_grpc_terminate_frame =
                                Some(std::sync::Arc::new(authored));
                            return PluginResult::RejectBinary {
                                status_code,
                                body: framed_body,
                                headers: grpc_headers,
                            };
                        }
                        Err(mut failure) => {
                            // Malformed/oversized/unsupported function output is
                            // not a faithful client representation; never continue
                            // to the backend with on_error=continue.
                            failure.must_reject = true;
                            return self.failure_result(ctx, failure);
                        }
                    }
                }

                let (status, response_headers, body) = match self.payload_format {
                    PayloadFormat::Ferrum => {
                        if !(200..=599).contains(&status) {
                            return self.failure_result(
                                ctx,
                                InvocationFailure::new(
                                    "invalid_function_status",
                                    format!("function returned non-final status {status}"),
                                ),
                            );
                        }
                        (status, response_headers, body)
                    }
                    // The Invoke API answered 200; the client response is the
                    // proxy-integration result the function returned.
                    PayloadFormat::AwsApiGatewayV2 => {
                        match api_gateway_v2_terminate_response(body, &self.function_destination) {
                            Ok(mapped) => mapped,
                            Err(failure) => return self.failure_result(ctx, failure),
                        }
                    }
                };
                // Return the function's response directly to the client
                debug!(
                    "serverless_function: terminate mode — returning function response (status {})",
                    status
                );
                // Every valid terminate response is application-owned content,
                // including redirects and errors. Mark it for the shared
                // synthetic body lifecycle so configured response transforms
                // and successful-response guardrails are not limited to the
                // ordinary synthetic-2xx gate. Replays are already stored after
                // this lifecycle and deliberately do not set the marker again.
                ctx.serverless_terminate_response = true;
                let mut response_headers = response_headers;
                let omit_body =
                    crate::plugins::utils::synthetic_response::prepare_synthetic_response_wire(
                        &ctx.method,
                        status,
                        &mut response_headers,
                        body.len(),
                    );
                PluginResult::RejectBinary {
                    status_code: status,
                    body: if omit_body { Bytes::new() } else { body },
                    headers: response_headers,
                }
            }
            InvocationMode::PreProxy => {
                // Only a 2xx function response is an affirmative pre-proxy
                // decision. Redirects are deliberately not followed by the
                // shared client and cannot become implicit approval.
                if !(200..=299).contains(&status) {
                    return self.failure_result(
                        ctx,
                        InvocationFailure::new(
                            "function_non_success_status",
                            format!("function returned non-2xx status {status} in pre_proxy mode"),
                        ),
                    );
                }

                // A 2xx pre_proxy response must be a JSON object. Anything else —
                // invalid JSON, an empty body, or a non-object value — is an
                // unusable approval signal and must not silently continue.
                let resp_json = match serde_json::from_slice::<Value>(&body) {
                    Ok(value) => value,
                    Err(_) => {
                        return self.failure_result(
                            ctx,
                            InvocationFailure::new(
                                "invalid_pre_proxy_response",
                                "function response body is not valid JSON",
                            ),
                        );
                    }
                };
                if !resp_json.is_object() {
                    return self.failure_result(
                        ctx,
                        InvocationFailure::new(
                            "invalid_pre_proxy_response",
                            "function response body must be a JSON object",
                        ),
                    );
                }

                // Inject headers from response: { "headers": { "X-Custom": "value" } }
                if let Some(header_map) = resp_json.get("headers").and_then(|h| h.as_object()) {
                    let mut candidates = HashMap::new();
                    for (key, val) in header_map {
                        let Some(value) = val.as_str() else {
                            continue;
                        };
                        let Ok(name) = HeaderName::from_bytes(key.as_bytes()) else {
                            continue;
                        };
                        if crate::util::http_headers::header_value_from_text(value).is_err() {
                            continue;
                        }
                        candidates.insert(name.as_str().to_string(), value.to_string());
                    }
                    let connection_listed: HashSet<String> =
                        crate::proxy::headers::parse_connection_listed_from_str_map(&candidates)
                            .into_iter()
                            .collect();
                    for (key, value) in candidates {
                        // Gateway-owned destinations are refused exactly as
                        // `request_transformer` refuses them as write targets
                        // (issue #7650): `Host`, the regenerated
                        // `X-Forwarded-*` family, the router's
                        // `x-path-param-*` captures, and the consumer
                        // assertion namespace, under backend `_`/`-` folding.
                        if connection_listed.contains(&key)
                            || crate::proxy::headers::is_backend_request_strip_header(&key)
                            || super::request_transformer::is_gateway_owned_header_destination(&key)
                            || crate::proxy::headers::is_path_param_assertion_header(&key)
                            || crate::proxy::headers::is_consumer_assertion_header(&key)
                        {
                            continue;
                        }
                        // Published as an overlay rather than written into
                        // the finalized snapshot: the representation this
                        // function just decided on must stay exactly the one
                        // policy accepted and the backend receives.
                        backend_header_overlay.insert(key, value);
                    }
                }

                // Store metadata from response: { "metadata": { "key": "value" } }
                if let Some(meta_map) = resp_json.get("metadata").and_then(|m| m.as_object()) {
                    for (key, val) in meta_map {
                        if let Some(value) = val.as_str() {
                            let suffix = format!("metadata.{}", encode_metadata_segment(key));
                            ctx.metadata
                                .insert(self.metadata_key(&suffix), value.to_string());
                        }
                    }
                }

                PluginResult::Continue
            }
        }
    }
}
