//! Shared utilities for plugins.
//!
//! This module contains infrastructure that plugins share, keeping plugin
//! implementation files focused on their core logic.

pub mod ai_message_shapes;
pub mod ai_model_glob;
pub mod ai_output_caps;
pub mod ai_pii;
pub mod ai_providers;
pub mod ai_request_schemas;
pub mod ai_response_shapes;
pub mod ai_translation;
pub mod ai_usage_stream;
pub mod ambient_cloud_credentials;
pub mod auth_attempt;
pub mod auth_flow;
pub mod aws_refreshing_credentials;
pub mod aws_sigv4;
pub mod batching_logger;
pub mod body_transform;
pub mod byte_budget;
pub mod cache_headers;
pub mod cert_hash;
pub mod cert_validity;
pub mod claim_header_fanout;
pub mod claim_resolver;
pub mod content_encoding;
pub mod declared_encoding;
pub mod dpop;
pub mod fast_id;
pub mod fault_delay;
pub mod fault_roll;
pub mod grpc_method;
pub mod header_extract;
pub mod http_client;
pub mod introspection_cache;
pub mod json_escape;
pub mod json_member_case;
pub mod json_sniff;
pub mod jwks_cache;
pub mod jwks_store;
pub mod jwt_verifier;
pub mod log_helpers;
pub mod log_sampling;
pub mod log_schema;
pub mod mcp_jsonrpc;
pub mod metadata_redaction;
pub mod multipart_framing;
pub mod oauth_client_auth;
pub mod openai_error;
pub mod plugin_secret_env;
pub mod policy_digest;
pub mod principal;
pub mod query;
pub mod rate_limit;
pub mod redis_rate_limiter;
pub mod replay_authority;
pub mod replay_partition;
pub(crate) mod resource_uri;
pub mod response_body;
pub mod responses_finished;
pub mod route_header_transform;
pub mod runtime_bool_gate;
pub mod scope_role_check;
pub mod session_cookie;
pub mod sink_loss;
pub mod size_limit;
pub mod socket_endpoint;
pub mod socket_host;
pub mod sse;
pub mod structured_fields;
pub mod summary_log_budget;
pub mod synthetic_response;
pub mod token_extract;
pub mod transformer_gate;
pub mod udp_endpoint;
pub mod validation_diagnostics;
pub mod verified_jwt_cache;
pub mod xml_bounds;

pub use batching_logger::{
    BatchConfig, BatchingLogger, BatchingLoggerHandle, BatchingLoggerPermit,
    DeferredBatchingLogger, LoggerHooks, MAX_BATCH_FLUSH_INTERVAL_MS, MAX_BATCH_RETRIES,
    MAX_BATCH_RETRY_DELAY_MS, MAX_BATCH_SIZE, MAX_BUFFER_CAPACITY, RetryPolicy, TrySendOutcome,
    wait_until_committed, wait_until_committed_or_closed,
};
pub use byte_budget::{
    ByteBudget, ByteLease, DEFAULT_BUFFER_MAX_BYTES, HARD_MAX_BUFFER_MAX_BYTES, admit_byte_limits,
};
pub use http_client::PluginHttpClient;
pub use log_helpers::{
    BatchConfigDefaults, HttpBatchDrainOutcome, build_batch_config, drain_http_batch_response_body,
    handle_http_batch_response_redacted, parse_custom_headers, parse_http_endpoint,
    redacted_endpoint_url, redacted_endpoint_url_str, validate_batch_config,
};
pub use summary_log_budget::{
    JSON_ARRAY_FRAMING_BYTES, QueuedSummaryPayload, admit_http_summary, admit_stream_summary,
    assemble_json_array, assemble_ndjson, json_array_len,
};
// Re-exported for external unit tests.
#[allow(unused_imports)]
pub use log_helpers::{HTTP_BATCH_RESPONSE_BODY_LIMIT_BYTES, HTTP_BATCH_RESPONSE_DRAIN_TIMEOUT};
pub use socket_endpoint::resolve_socket_endpoint;
pub use socket_host::{parse_socket_host, socket_addr_lookup_input};
pub use udp_endpoint::{UDP_RE_RESOLVE_INTERVAL, bind_connected_udp_socket};
