use bytes::Bytes;
use ferrum_edge::_test_support::{
    backend_method_override_for_test, build_aggregate_sse_reject_for_test,
    drop_mcp_sse_stream_for_test, enforce_late_final_response_policy_for_test,
    mark_synthetic_short_circuit_for_test, mcp_aggregate_sse_listener_is_staged_for_test,
    mcp_bridge_is_claimed_for_test, mcp_sse_publication_is_staged_for_test,
    mcp_sse_stream_is_open_for_test, record_backend_dispatch_outcome_for_test,
    reject_headers_select_event_stream_for_test, set_backend_method_override_for_test,
    settle_mcp_sse_publication_for_test, settle_mcp_sse_publication_undelivered_for_test,
    take_mcp_aggregate_sse_listener_for_test,
};
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig};
use ferrum_edge::plugins::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, ai_tool_governor::AiToolGovernor,
    create_plugin, mcp_aggregate_sse::AggregateSseBody, mcp_gateway::McpGateway, priority,
    waf::Waf,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::plugin_utils::{create_test_consumer, create_test_context};
use crate::unit::env_lock::EnvGuard;

fn transparent_config(upstream_url: &str) -> Value {
    json!({
        "enabled": true,
        "mode": "transparent_proxy",
        "endpoint": {
            "path": "/mcp",
            "protocol_versions": ["2025-11-25"]
        },
        "servers": {
            "github": {
                "upstream_url": upstream_url,
                "namespace": "github",
                "enabled": true
            }
        }
    })
}

fn aggregate_config(upstream_url: &str) -> Value {
    json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": {
            "path": "/mcp",
            "protocol_versions": ["2025-11-25"]
        },
        "discovery": {
            "aggregate_tools": true,
            "aggregate_resources": true,
            "aggregate_prompts": true,
            "namespace_separator": ".",
            "cache_ttl_seconds": 300,
            "on_new_tool": "hide_until_configured"
        },
        "servers": {
            "github": {
                "upstream_url": upstream_url,
                "namespace": "github",
                "enabled": true,
                "expose_tools": true,
                "expose_resources": true,
                "expose_prompts": true
            }
        },
        "policy": {
            "default_action": "deny",
            // Prompts and resources inherit `default_action` unless their own
            // family default is set; this shared fixture exercises routing for
            // them, so it opens both families explicitly. Policy coverage for
            // them lives in the prompt/resource policy tests.
            "default_prompt_action": "allow",
            "default_resource_action": "allow",
            "hide_denied_tools": true,
            "tools": {
                "github.create_pr": { "action": "allow" },
                "github.merge_pr": { "action": "deny" }
            }
        },
        "validation": {
            "validate_tool_arguments": true
        }
    })
}

fn mcp_ctx(
    body: Value,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/mcp".to_string();
    let body_bytes = serde_json::to_vec(&body).unwrap();
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(body_bytes.clone()).unwrap(),
    );
    ctx.request_body_bytes = Some(Bytes::from(body_bytes));
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    (ctx, headers)
}

/// Context carrying an exact raw request body. Batch admission caps are
/// enforced on these bytes before any JSON parsing, so tests need a body that
/// is not round-tripped through `serde_json`.
fn mcp_ctx_raw(
    body: Vec<u8>,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/mcp".to_string();
    ctx.request_body_bytes = Some(Bytes::from(body));
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    (ctx, headers)
}

fn reject_json(result: PluginResult) -> (u16, Value, HashMap<String, String>) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => (status_code, serde_json::from_str(&body).unwrap(), headers),
        other => panic!("expected reject response, got {other:?}"),
    }
}

fn reject_raw(result: PluginResult) -> (u16, String, HashMap<String, String>) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => (status_code, body, headers),
        other => panic!("expected reject response, got {other:?}"),
    }
}

fn known_json_response_headers(body: &[u8]) -> HashMap<String, String> {
    HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
    ])
}

async fn reverse_mapped_tool_resource_uri(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: u64,
) -> String {
    let request = json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": "github.create_pr", "arguments": {"repo": "payments-api"}}
    });
    let (mut ctx, mut headers) = mcp_ctx(request.clone());
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    plugin
        .transform_request_body_with_context(
            &mut ctx,
            &serde_json::to_vec(&request).unwrap(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool request should be rewritten");
    let response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": id, "result": {"content": [{
            "type": "resource_link", "uri": "file:///project/generated.txt", "name": "Generated"
        }]}
    }))
    .unwrap();
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &response,
            Some("application/json"),
            &known_json_response_headers(&response),
        )
        .await
        .expect("selected-server template should reverse-map the resource link");
    serde_json::from_slice::<Value>(&rewritten).unwrap()["result"]["content"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn route_resource_uri(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: u64,
    public_uri: &str,
) -> PluginResult {
    let request = json!({
        "jsonrpc": "2.0", "id": id, "method": "resources/read",
        "params": {"uri": public_uri}
    });
    let (mut ctx, mut headers) = mcp_ctx(request);
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    plugin.before_proxy(&mut ctx, &mut headers).await
}

async fn start_mcp_catalog_server() -> MockServer {
    start_mcp_catalog_server_with_template("file:///project/{path}").await
}

async fn start_mcp_catalog_server_with_template(uri_template: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "upstream",
                    "result": {
                        "tools": [
                            {
                                "name": "create_pr",
                                "description": "Create a pull request",
                                "inputSchema": {
                                    "type": "object",
                                    "required": ["repo"],
                                    "properties": {
                                        "repo": { "type": "string" }
                                    }
                                }
                            },
                            {
                                "name": "merge_pr",
                                "description": "Merge a pull request",
                                "inputSchema": { "type": "object" }
                            },
                            {
                                "name": "hidden_new",
                                "description": "Should stay hidden",
                                "inputSchema": { "type": "object" }
                            }
                        ],
                        "resources": [
                            {
                                "uri": "file:///project/README.md",
                                "name": "README",
                                "mimeType": "text/markdown"
                            }
                        ],
                        "resourceTemplates": [
                            {
                                "uriTemplate": uri_template,
                                "name": "Project file",
                                "mimeType": "text/plain"
                            }
                        ],
                        "prompts": [
                            {
                                "name": "code_review",
                                "description": "Review code"
                            }
                        ]
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_resource_templates_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "upstream",
            "result": {
                "resourceTemplates": [
                    {
                        "uriTemplate": "file:///project/{path}",
                        "name": "Project file",
                        "mimeType": "text/plain"
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_paginated_tools_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "page-1",
            "result": {
                "tools": [
                    {
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "required": ["repo"],
                            "properties": {
                                "repo": { "type": "string" }
                            }
                        }
                    }
                ],
                "nextCursor": "page-2"
            }
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "page-2",
            "result": {
                "tools": [
                    {
                        "name": "second_tool",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

async fn start_mcp_empty_cursor_tools_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "page-1",
            "result": {
                "tools": [
                    {
                        "name": "first_tool",
                        "inputSchema": { "type": "object" }
                    }
                ],
                "nextCursor": ""
            }
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "tools/list", "params": {"cursor": ""}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "page-2",
            "result": {
                "tools": [
                    {
                        "name": "second_tool",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

async fn start_mcp_oversized_json_tools_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "upstream-init",
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "oversized", "version": "1"}
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"{{"jsonrpc":"2.0","id":"oversized","result":{{"tools":[{{"name":"huge_tool","description":"{}","inputSchema":{{"type":"object"}}}}]}}}}"#,
            "x".repeat(4 * 1024 * 1024)
        )))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_stateless_tools_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "initialize",
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "serverInfo": { "name": "stateless", "version": "1" }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {
                "tools": [
                    {
                        "name": "stateless_tool",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_zero_arg_tool_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {
                "tools": [
                    {
                        "name": "ping_tool",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_negotiated_protocol_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "serverInfo": { "name": "negotiated", "version": "1" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {
                "tools": [
                    {
                        "name": "versioned_tool",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_sse_tools_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(
                    "event: message\n\
                     data: {\"jsonrpc\":\"2.0\",\"id\":\"tools\",\"result\":{\"tools\":[{\"name\":\"sse_tool\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n",
                )
                .insert_header("content-type", "text/event-stream"),
        )
        .mount(&server)
        .await;
    server
}

async fn start_mcp_error_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "upstream-error",
            "error": {
                "code": -32000,
                "message": "catalog unavailable"
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_initialize_error_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "initialize-error",
            "error": {
                "code": -32602,
                "message": "unsupported protocol version"
            }
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "fallback",
            "result": {
                "tools": [
                    {
                        "name": "create_pr",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

async fn start_mcp_tool_collision_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/one"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one",
            "result": {
                "tools": [
                    {
                        "name": "b.c",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/two"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "two",
            "result": {
                "tools": [
                    {
                        "name": "c",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

async fn start_mcp_session_scoped_catalog_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "session-test", "version": "1" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools-1",
            "result": {
                "tools": [
                    {
                        "name": "first",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools-2",
            "result": {
                "tools": [
                    {
                        "name": "second",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }
        })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

async fn start_mcp_schema_change_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools-1",
            "result": {
                "tools": [
                    {
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "repo": { "type": "string" }
                            }
                        }
                    }
                ]
            }
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools-2",
            "result": {
                "tools": [
                    {
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "repo": { "type": "string" },
                                "title": { "type": "string" }
                            }
                        }
                    }
                ]
            }
        })))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

async fn initialize(plugin: &std::sync::Arc<dyn ferrum_edge::plugins::Plugin>) -> String {
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["result"]["serverInfo"]["name"], "ferrum-mcp-gateway");
    response_headers
        .get("mcp-session-id")
        .expect("synthetic initialize must return an MCP session")
        .clone()
}

async fn aggregate_tool_names(
    plugin: &std::sync::Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    request_id: i64,
) -> Vec<String> {
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (_, body, _) = reject_json(result);
    body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list result missing tools array: {body}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn registered_and_exposes_expected_basics() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    assert_eq!(plugin.name(), "mcp_gateway");
    assert_eq!(plugin.priority(), priority::MCP_GATEWAY);
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(plugin.requires_request_body_before_before_proxy());
    assert!(plugin.needs_request_body_bytes());
    assert!(plugin.modifies_request_headers());
    assert!(plugin.modifies_request_destination());
    assert!(ferrum_edge::plugins::available_plugins().contains(&"mcp_gateway"));
}

#[test]
fn invalid_config_shapes_are_rejected() {
    for config in [
        json!("bad"),
        json!({
            "mode": "bad",
            "endpoint": { "path": "/mcp" },
            "servers": { "github": { "upstream_url": "http://x/mcp", "namespace": "github" } }
        }),
        json!({
            "mode": "transparent_proxy",
            "endpoint": { "path": "mcp" },
            "servers": { "github": { "upstream_url": "http://x/mcp", "namespace": "github" } }
        }),
        json!({
            "mode": "transparent_proxy",
            "endpoint": { "path": "/mcp" },
            "servers": {}
        }),
        json!({
            "mode": "aggregate_router",
            "endpoint": { "path": "/mcp" },
            "servers": {
                "github": {
                    "upstream_url": "http://github/mcp",
                    "namespace": "dup",
                    "expose_tools": false,
                    "expose_resources": false,
                    "expose_prompts": false
                }
            }
        }),
        json!({
            "mode": "aggregate_router",
            "endpoint": { "path": "/mcp" },
            "servers": {
                "github": { "upstream_url": "http://github/mcp", "namespace": "dup" },
                "jira": { "upstream_url": "http://jira/mcp", "namespace": "dup" }
            }
        }),
        json!({
            "mode": "aggregate_router",
            "endpoint": { "path": "/mcp" },
            "capabilities": {
                "advertise_completions": true,
                "passthrough_unknown_methods": false
            },
            "servers": {
                "github": { "upstream_url": "http://github/mcp", "namespace": "github" }
            }
        }),
        json!({
            "mode": "transparent_proxy",
            "endpoint": { "path": "/mcp" },
            "servers": { "github": { "upstream_url": "http://x/mcp", "namespace": "github" } },
            "policy": { "tools": { "github.x": { "action": "maybe" } } }
        }),
        // Server id with a URI-reserved '/' would parse back to the wrong id in
        // public mcp:// resource URIs.
        json!({
            "mode": "aggregate_router",
            "endpoint": { "path": "/mcp" },
            "servers": {
                "team/a": {
                    "upstream_url": "http://x/mcp",
                    "namespace": "github",
                    "expose_tools": true
                }
            }
        }),
        // Invalid HTTP header name for a configured session header.
        json!({
            "mode": "transparent_proxy",
            "endpoint": { "path": "/mcp" },
            "sessions": { "downstream_session_header": "bad header" },
            "servers": { "github": { "upstream_url": "http://x/mcp", "namespace": "github" } }
        }),
        // mode is required (no silent default).
        json!({
            "endpoint": { "path": "/mcp" },
            "servers": { "github": { "upstream_url": "http://x/mcp", "namespace": "github" } }
        }),
        // advertise_logging without passthrough advertises an unhandled capability.
        json!({
            "mode": "aggregate_router",
            "endpoint": { "path": "/mcp" },
            "capabilities": { "advertise_logging": true, "passthrough_unknown_methods": false },
            "servers": {
                "github": {
                    "upstream_url": "http://github/mcp",
                    "namespace": "github",
                    "expose_tools": true
                }
            }
        }),
    ] {
        assert!(
            create_plugin("mcp_gateway", &config).is_err(),
            "config should be rejected: {config:?}"
        );
    }
}

#[test]
fn valid_transparent_config_still_constructs() {
    let config = transparent_config("http://127.0.0.1:9/mcp");
    assert!(
        create_plugin("mcp_gateway", &config).is_ok(),
        "valid HTTP mcp_gateway config must still construct"
    );
}

#[test]
fn unknown_root_key_is_rejected() {
    let mut config = transparent_config("http://127.0.0.1:9/mcp");
    config["not_a_real_mcp_key"] = json!(true);
    let error = create_plugin("mcp_gateway", &config)
        .err()
        .expect("unknown root key must fail closed");
    assert!(error.contains("unknown configuration key"), "{error}");
    assert!(error.contains("not_a_real_mcp_key"), "{error}");
}

fn render_mcp_config_diagnostic(config: &Value) -> String {
    let error = create_plugin("mcp_gateway", config)
        .err()
        .expect("invalid configuration must be rejected");
    ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[])
}

/// Issue #7114: the alias spellings `allow_immediately` / `expose` (for
/// `allow`) and `startup` (a lazy alias that only logged a warning) are
/// refused; only the canonical values are accepted.
#[test]
fn alias_spellings_are_rejected() {
    for overrides in [
        json!({"discovery": {"on_new_tool": "allow_immediately"}}),
        json!({"discovery": {"on_new_tool": "expose"}}),
        json!({"discovery": {"on_schema_change": "allow_immediately"}}),
        json!({"discovery": {"on_schema_change": "expose"}}),
        json!({"sessions": {"initialize_upstreams": "startup"}}),
        json!({"servers": {"demo": {
            "upstream_url": "http://127.0.0.1:9/mcp",
            "namespace": "demo",
            "initialize_strategy": "startup"
        }}}),
    ] {
        let config = schema_fixture(overrides.clone());
        assert!(
            create_plugin("mcp_gateway", &config).is_err(),
            "alias must be rejected: {overrides}"
        );
    }
    for overrides in [
        json!({"discovery": {"on_new_tool": "allow", "on_schema_change": "allow"}}),
        json!({"sessions": {"initialize_upstreams": "lazy"}}),
    ] {
        let config = schema_fixture(overrides.clone());
        assert!(
            create_plugin("mcp_gateway", &config).is_ok(),
            "canonical value must be accepted: {overrides}"
        );
    }
}

#[test]
fn configuration_diagnostics_preserve_schema_and_withhold_supplied_data() {
    let hostile = "'MCP_UNREGISTERED_SECRET\"\\\n`field`";
    let cases = [
        (json!({"mode": hostile}), "`mode`", "`aggregate_router`"),
        (
            json!({"sessions": {"initialize_upstreams": hostile}}),
            "`sessions.initialize_upstreams`",
            "`lazy` or `passthrough`",
        ),
        (
            json!({"sessions": {"downstream_session_header": hostile}}),
            "`sessions.downstream_session_header`",
            "valid HTTP header name",
        ),
        (
            json!({"discovery": {"on_new_tool": hostile}}),
            "`discovery.on_new_tool`",
            "`allow` or `hide_until_configured`",
        ),
        (
            json!({"policy": {"tools": {(hostile): false}}}),
            "`policy.tools`",
            "must be an object",
        ),
        (
            json!({"policy": {"tools": {(hostile): {}}}}),
            "`policy.tools.*.action`",
            "is required",
        ),
        (
            json!({"policy": {"tools": {(hostile): {"action": hostile}}}}),
            "`policy.tools.*.action`",
            "`allow`, `deny`, or `hide_from_discovery`",
        ),
        (
            json!({"servers": {"MCP_SERVER_SECRET": {
                "upstream_url": hostile, "namespace": "demo"
            }}}),
            "`upstream_url`",
            "must be a valid URL",
        ),
        (
            json!({"enabled": { (hostile): 987654321 }}),
            "`enabled`",
            "must be a boolean",
        ),
        (json!({"mode": true}), "`mode`", "must be a string"),
        (
            json!({"enabled": 987654321}),
            "`enabled`",
            "must be a boolean",
        ),
        (
            json!({"sessions": {"sse_keepalive_seconds": true}}),
            "`sse_keepalive_seconds`",
            "must be a non-negative integer",
        ),
        (
            json!({"endpoint": {"path": "/mcp", "protocol_versions": ["v1", 987654321]}}),
            "`protocol_versions[1]`",
            "must be a string",
        ),
    ];
    for (overrides, field, reason) in cases {
        let rendered = render_mcp_config_diagnostic(&schema_fixture(overrides));
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for supplied in [
            "MCP_UNREGISTERED_SECRET",
            "MCP_SERVER_SECRET",
            "987654321",
            "true",
            "false",
        ] {
            assert!(!rendered.contains(supplied), "{rendered}");
        }
    }
}

#[test]
fn stdio_diagnostics_omit_supplied_keys_and_keep_schema_paths() {
    let hostile = "'MCP_TOOL_SECRET\"\\\n`path`";
    for (overrides, field) in [
        (
            json!({"servers": {"MCP_SERVER_SECRET": {"command": "MCP_COMMAND_SECRET"}}}),
            "`config.servers.*`",
        ),
        (
            json!({"policy": {"tools": {(hostile): {"command": "MCP_COMMAND_SECRET"}}}}),
            "`config.policy.tools.*`",
        ),
    ] {
        let rendered = render_mcp_config_diagnostic(&schema_fixture(overrides));
        for retained in [field, "`command`", "HTTP-only", "`servers.*.upstream_url`"] {
            assert!(rendered.contains(retained), "{rendered}");
        }
        for supplied in ["MCP_TOOL_SECRET", "MCP_SERVER_SECRET", "MCP_COMMAND_SECRET"] {
            assert!(!rendered.contains(supplied), "{rendered}");
        }
    }
}

#[test]
fn unknown_key_diagnostics_omit_supplied_path_keys_and_keep_schema_context() {
    let hostile = "'MCP_TOOL_SECRET\"\\\n`path`";
    for (overrides, field) in [
        (
            json!({"servers": {"MCP_SERVER_SECRET": {"MCP_UNKNOWN_KEY": true}}}),
            "`config.servers.*`",
        ),
        (
            json!({"policy": {"tools": {(hostile): {"MCP_UNKNOWN_KEY": true}}}}),
            "`config.policy.tools.*`",
        ),
    ] {
        let rendered = render_mcp_config_diagnostic(&schema_fixture(overrides));
        assert!(rendered.contains(field), "{rendered}");
        assert!(
            rendered.contains("unknown configuration key(s)"),
            "{rendered}"
        );
        for supplied in ["MCP_TOOL_SECRET", "MCP_SERVER_SECRET", "MCP_UNKNOWN_KEY"] {
            assert!(!rendered.contains(supplied), "{rendered}");
        }
    }
}

#[test]
fn protocol_managed_session_header_diagnostic_withholds_the_header_value() {
    let config = schema_fixture(json!({
        "sessions": {"downstream_session_header": "Content-Length"}
    }));
    let rendered = render_mcp_config_diagnostic(&config);
    assert!(rendered.contains("`sessions.downstream_session_header`"));
    assert!(rendered.contains("protocol-managed"));
    assert!(!rendered.contains("Content-Length"));
    assert!(!rendered.contains("content-length"));
}

#[test]
fn composition_diagnostic_withholds_apostrophe_leading_resource_ids() {
    use ferrum_edge::config::types::{GatewayConfig, PluginConfig};

    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.id = "'MCP_PROXY_SECRET\"\\\n`id`".to_string();
    proxy.plugins.clear();
    let plugin_configs = [
        "'MCP_FIRST_SECRET\"\\\n`id`",
        "'MCP_SECOND_SECRET\"\\\n`id`",
    ]
    .into_iter()
    .map(|id| {
        serde_json::from_value::<PluginConfig>(json!({
            "id": id,
            "plugin_name": "mcp_gateway",
            "scope": "global",
            "config": {"endpoint": {"path": "/mcp"}}
        }))
        .expect("global MCP plugin fixture must deserialize")
    })
    .collect();
    let config = GatewayConfig {
        proxies: vec![proxy],
        plugin_configs,
        ..GatewayConfig::default()
    };
    let errors = ferrum_edge::plugins::mcp_gateway::validate_composition(&config)
        .expect_err("overlapping MCP endpoints must be rejected");
    assert_eq!(errors.len(), 1);
    let rendered =
        ferrum_edge::startup::render_startup_error(anyhow::anyhow!(errors[0].clone()), &[]);
    assert!(rendered.contains("`endpoint.path` scopes"), "{rendered}");
    assert!(rendered.contains("have nesting"), "{rendered}");
    assert!(
        rendered.contains("disjoint `endpoint.path` values"),
        "{rendered}"
    );
    for supplied in ["MCP_PROXY_SECRET", "MCP_FIRST_SECRET", "MCP_SECOND_SECRET"] {
        assert!(!rendered.contains(supplied), "{rendered}");
    }
}

#[test]
fn servers_command_is_rejected_as_http_only() {
    let mut config = transparent_config("http://127.0.0.1:9/mcp");
    config["servers"]["github"]["command"] = json!("/path/to/mcp_stdio_server.py");
    let error = create_plugin("mcp_gateway", &config)
        .err()
        .expect("stdio command must fail closed");
    assert!(error.contains("HTTP-only"), "{error}");
    assert!(error.contains("command"), "{error}");
    assert!(
        !error.contains("unknown configuration key"),
        "stdio spawn keys must not be a generic unknown-key error: {error}"
    );
}

#[test]
fn validate_tool_results_config_is_accepted() {
    let mut config = aggregate_config("http://127.0.0.1:9/mcp");
    config["validation"] = json!({ "validate_tool_results": true });
    assert!(
        create_plugin("mcp_gateway", &config).is_ok(),
        "validation.validate_tool_results=true must be constructible in aggregate_router mode"
    );
}

#[test]
fn validate_tool_results_rejects_transparent_mode() {
    let mut config = transparent_config("http://127.0.0.1:9/mcp");
    config["validation"] = json!({ "validate_tool_results": true });
    let error = create_plugin("mcp_gateway", &config)
        .err()
        .expect("transparent mode must reject inert tool-result validation");
    assert!(
        error.contains("validate_tool_results") && error.contains("aggregate_router"),
        "error must identify the field and required mode: {error}"
    );
}

#[test]
fn validation_upstream_and_catalog_limits_parse() {
    let mut config = transparent_config("http://127.0.0.1:9/mcp");
    config["validation"] = json!({
        "max_upstream_response_bytes": 1024,
        "max_catalog_items_per_list": 5,
        "max_catalog_bytes_per_list": 2048,
        "max_batch_items": 8,
        "max_batch_bytes": 4096,
        "max_batch_item_bytes": 1024,
        "max_batch_response_bytes": 2048
    });
    assert!(
        create_plugin("mcp_gateway", &config).is_ok(),
        "positive upstream/catalog/batch limit overrides should be accepted"
    );
}

#[test]
fn validation_zero_limits_are_rejected() {
    // Zero would disable a DoS backstop, so each limit must reject 0.
    for field in [
        "max_upstream_response_bytes",
        "max_catalog_items_per_list",
        "max_catalog_bytes_per_list",
        "max_batch_items",
        "max_batch_bytes",
        "max_batch_item_bytes",
        "max_batch_response_bytes",
    ] {
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        let mut validation = serde_json::Map::new();
        validation.insert(field.to_string(), json!(0));
        config["validation"] = Value::Object(validation);

        let err = create_plugin("mcp_gateway", &config)
            .err()
            .unwrap_or_else(|| panic!("{field} = 0 must be rejected"));
        assert!(
            err.contains(field),
            "rejection should name {field}, got: {err}"
        );
    }
}

#[test]
fn protocol_version_2025_03_26_is_admitted_with_batch_support() {
    let mut config = aggregate_config("http://127.0.0.1:9/mcp");
    config["endpoint"]["protocol_versions"] = json!(["2025-03-26"]);
    assert!(
        create_plugin("mcp_gateway", &config).is_ok(),
        "2025-03-26 must be constructible now that JSON-RPC batches are supported"
    );
}

#[tokio::test]
async fn batch_limit_reload_update_and_delete_change_admission() {
    // Simulate config reload/update/delete by reconstructing plugin instances
    // and driving the SAME batch through admission each time: admission bounds
    // come from the published generation, not construction-only sticky state.
    let two_member_batch = json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]);
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = json!({
        "max_batch_items": 2,
        "max_batch_bytes": 4096,
        "max_batch_item_bytes": 2048
    });
    let first = create_plugin("mcp_gateway", &config)
        .expect("initial batch limits must construct")
        .expect("plugin enabled");

    // Original generation: two members are within max_batch_items and both are
    // answered.
    let (mut ctx, mut headers) = mcp_ctx(two_member_batch.clone());
    let (status, body, _) = reject_json(first.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("original limit must admit the two-member batch");
    assert_eq!(responses.len(), 2);
    assert!(responses[0].get("result").is_some());
    assert!(responses[1].get("result").is_some());

    // Update: the new generation rejects the very same batch as a single
    // Invalid Request object, not an array of per-item results.
    config["validation"]["max_batch_items"] = json!(1);
    let updated = create_plugin("mcp_gateway", &config)
        .expect("updated batch limits must construct")
        .expect("plugin enabled");
    let (mut ctx, mut headers) = mcp_ctx(two_member_batch.clone());
    let (status, body, _) = reject_json(updated.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "updated max_batch_items must reject the whole batch: {body}"
    );
    assert_eq!(body["error"]["code"], -32600);
    assert_eq!(body["error"]["message"], "Invalid Request");
    assert!(
        !body.to_string().contains("\"result\""),
        "a rejected batch must not carry any member result: {body}"
    );

    // The original instance still admits it, proving the limit travels with the
    // published generation rather than any process-global state.
    let (mut ctx, mut headers) = mcp_ctx(two_member_batch.clone());
    let (_, body, _) = reject_json(first.before_proxy(&mut ctx, &mut headers).await);
    assert!(body.is_array());

    // Delete: an absent attachment is represented by a disabled instance, which
    // must neither handle nor reject the batch — it Continues so the request is
    // proxied without MCP batch semantics.
    config["enabled"] = json!(false);
    let deleted = create_plugin("mcp_gateway", &config)
        .expect("disabled mcp_gateway must construct")
        .expect("plugin object still returned");
    assert_eq!(deleted.name(), "mcp_gateway");
    let (mut ctx, mut headers) = mcp_ctx(two_member_batch);
    assert!(
        matches!(
            deleted.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ),
        "a deleted/disabled attachment must stop handling and stop rejecting batches"
    );
    assert!(!ctx.metadata.contains_key("mcp.batch"));
}

#[tokio::test]
async fn transparent_post_sets_direct_route_override_and_metadata() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }));

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.route_override_backend_scheme, Some(BackendScheme::Http));
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );
    assert_eq!(ctx.route_override_backend_port, Some(8080));
    assert_eq!(
        ctx.route_override_resolved_tls,
        Some(Arc::new(BackendTlsConfig::default_verify()))
    );
    assert_eq!(ctx.route_override_path.as_deref(), Some("/mcp"));
    assert!(ctx.route_override_path_is_absolute);
    assert_eq!(
        headers.get("host").map(String::as_str),
        Some("github-mcp.example:8080")
    );
    assert_eq!(
        ctx.metadata.get("mcp.method").map(String::as_str),
        Some("tools/list")
    );
    assert_eq!(
        ctx.metadata.get("mcp.server_id").map(String::as_str),
        Some("github")
    );
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("forward")
    );
}

/// The bounded form `mcp_gateway` records for a client identifier longer than
/// 1024 bytes: the prefix, `...sha256:`, and the SHA-256 of the whole value.
fn bounded_identifier(value: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "{}...sha256:{}",
        &value[..1024],
        hex::encode(Sha256::digest(value.as_bytes()))
    )
}

/// GHSA-f5px-j9pq-7cxm: client-supplied identifiers copied into log-allowlisted
/// metadata are bounded, so one request cannot write a multiple of its body
/// size into every log sink.
#[tokio::test]
async fn long_client_identifiers_are_bounded_in_metadata() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let long_method = format!("custom/{}", "m".repeat(5000));
    let long_version = "v".repeat(5000);
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": long_method,
        "params": {}
    }));
    headers.insert("mcp-protocol-version".to_string(), long_version.clone());

    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata.get("mcp.method"),
        Some(&bounded_identifier(&long_method))
    );
    assert_eq!(
        ctx.metadata.get("mcp.protocol_version"),
        Some(&bounded_identifier(&long_version))
    );

    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    // Written before the catalog lookup, so an unknown name is recorded too.
    let long_name = format!("github.{}", "x".repeat(5000));
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": long_name, "arguments": {}}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
    let expected = bounded_identifier(&long_name);
    assert_eq!(ctx.metadata.get("mcp.public_tool_name"), Some(&expected));
    assert_eq!(ctx.metadata.get("mcp.item_name"), Some(&expected));
}

#[tokio::test]
async fn aggregate_initialize_returns_synthetic_session_and_capabilities() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();

    let session_id = initialize(&plugin).await;
    assert!(!session_id.is_empty());
}

#[tokio::test]
async fn aggregate_notifications_return_accepted_without_body() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    assert!(plugin.needs_final_request_body_context());
    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_raw(result);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert!(response_headers.is_empty());
}

#[tokio::test]
async fn aggregate_tools_list_namespaces_and_hides_denied_or_unconfigured_tools() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    let tool_names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names, vec!["github.create_pr"]);
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("synthetic_response")
    );
    assert_eq!(
        ctx.metadata.get("mcp.catalog_version").map(String::as_str),
        Some("1")
    );
}

#[tokio::test]
async fn aggregate_lazy_initialize_sends_initialized_notification_upstream() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, _, _) = reject_json(result);
    assert_eq!(status, 200);

    let requests = server.received_requests().await.unwrap();
    let initialized = requests
        .iter()
        .find(|request| {
            request
                .body_json::<Value>()
                .ok()
                .and_then(|body| {
                    body.get("method")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .as_deref()
                == Some("notifications/initialized")
        })
        .expect("gateway should send initialized notification upstream");
    assert_eq!(
        initialized
            .headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok()),
        Some("upstream-session")
    );
}

#[tokio::test]
async fn aggregate_tools_list_keeps_discovery_hidden_tools_hidden_when_denied_tools_are_visible() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["policy"]["hide_denied_tools"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    let mut tool_names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    tool_names.sort_unstable();
    assert_eq!(tool_names, vec!["github.create_pr", "github.merge_pr"]);
}

#[tokio::test]
async fn aggregate_resource_templates_list_returns_resource_templates() {
    let server = start_mcp_resource_templates_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "resources/templates/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert!(body["result"].get("resources").is_none());
    let templates = body["result"]["resourceTemplates"].as_array().unwrap();
    assert_eq!(templates.len(), 1);
    assert_eq!(templates[0]["name"], "Project file");
    assert!(
        templates[0]["uriTemplate"]
            .as_str()
            .unwrap()
            .starts_with("mcp://github/")
    );
    assert!(
        templates[0]["uriTemplate"]
            .as_str()
            .unwrap()
            .contains("{path}")
    );
}

#[tokio::test]
async fn aggregate_resource_templates_list_honors_resource_aggregation_flag() {
    let server = start_mcp_resource_templates_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["aggregate_resources"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 17,
        "method": "resources/templates/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["result"]["resourceTemplates"], json!([]));
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "disabled resource aggregation must not query upstream templates"
    );
}

#[tokio::test]
async fn aggregate_resource_read_routes_and_rewrites_template_generated_uri() {
    let server = start_mcp_resource_templates_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    assert!(plugin.needs_final_request_body_context());
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "resources/templates/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let result = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;
    let (_, body, _) = reject_json(result);
    let public_template = body["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .unwrap()
        .to_string();
    let public_uri = public_template.replace("{path}", "README.md");
    let read_body = json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "resources/read",
        "params": {
            "uri": public_uri
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(read_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.route_override_backend_scheme, Some(BackendScheme::Http));
    assert_eq!(ctx.route_override_path.as_deref(), Some("/mcp"));
    assert_eq!(
        ctx.metadata
            .get("mcp.upstream_resource_uri")
            .map(String::as_str),
        Some("file:///project/README.md")
    );

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&read_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("resource read should be rewritten");
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(rewritten["params"]["uri"], "file:///project/README.md");
}

#[tokio::test]
async fn aggregate_resource_read_response_echoes_public_uri() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["observability"] = json!({ "emit_metadata": false });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "resources/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (_, list_body, _) =
        reject_json(plugin.before_proxy(&mut list_ctx, &mut list_headers).await);
    let public_uri = list_body["result"]["resources"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "resources/read",
        "params": { "uri": public_uri }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    headers.insert("accept-encoding".to_string(), "gzip".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(!headers.contains_key("accept-encoding"));
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("resource read request should be rewritten");
    assert!(
        ctx.metadata
            .values()
            .all(|value| value != "file:///project/README.md"),
        "internal response rewrite metadata must not retain upstream URIs"
    );

    // A concurrent template refresh changes the shared catalog version while
    // this read is in flight. The exact private request binding remains valid
    // and must still rewrite the upstream echo to the requested public URI.
    let (mut refresh_ctx, mut refresh_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "resources/templates/list",
        "params": {}
    }));
    refresh_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (refresh_status, _, _) = reject_json(
        plugin
            .before_proxy(&mut refresh_ctx, &mut refresh_headers)
            .await,
    );
    assert_eq!(refresh_status, 200);

    // Removing the session also removes its shared catalog, but must not
    // invalidate the exact binding already carried by this in-flight request.
    let (mut delete_ctx, mut delete_headers) = mcp_ctx(json!({}));
    delete_ctx.method = "DELETE".to_string();
    delete_headers.insert("mcp-session-id".to_string(), session_id);
    let (delete_status, _, _) = reject_json(
        plugin
            .before_proxy(&mut delete_ctx, &mut delete_headers)
            .await,
    );
    assert_eq!(delete_status, 200);

    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(plugin.should_release_response_body_under_retries(
        &ctx,
        200,
        &HashMap::from([(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )]),
    ));
    assert!(!plugin.should_release_response_body_under_retries(
        &ctx,
        200,
        &HashMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("content-length".to_string(), "128".to_string()),
        ]),
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &HashMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("content-length".to_string(), "128".to_string()),
        ]),
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new(),
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &HashMap::from([("content-encoding".to_string(), "gzip".to_string(),)]),
    ));
    let oversized_headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        (
            "content-length".to_string(),
            (4 * 1024 * 1024 + 1).to_string(),
        ),
    ]);
    assert!(plugin.should_release_response_body_under_retries(&ctx, 200, &oversized_headers,));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &oversized_headers,
    ));
    let unknown_length_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert!(plugin.should_release_response_body_under_retries(&ctx, 200, &unknown_length_headers,));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &unknown_length_headers,
    ));
    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "result": {
            "contents": [{
                "uri": "file:///project/README.md",
                "mimeType": "text/markdown",
                "text": "read me"
            }]
        }
    }))
    .unwrap();
    let ambiguous_response = br#"{"jsonrpc":"2.0","id":10,"result":{"contents":[{"uri":"file:///project/README.md","text":"read me"}]},"result":{"contents":[]}}"#;
    let ambiguous_headers = known_json_response_headers(ambiguous_response);
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                ambiguous_response,
                Some("application/json"),
                &ambiguous_headers,
            )
            .await
            .is_none()
    );
    let (status, rejected, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &ambiguous_headers, ambiguous_response)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(rejected["error"]["code"], -32603);
    assert_eq!(
        rejected["error"]["message"],
        "Invalid upstream MCP response"
    );
    assert!(!rejected.to_string().contains("file:///project/README.md"));

    let mut response_headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        (
            "content-length".to_string(),
            upstream_response.len().to_string(),
        ),
        ("etag".to_string(), "\"upstream-body\"".to_string()),
        ("content-digest".to_string(), "sha-256=:old:".to_string()),
    ]);
    assert_eq!(
        response_headers.get("etag").map(String::as_str),
        Some("\"upstream-body\"")
    );
    assert!(response_headers.contains_key("content-digest"));

    // Another buffering policy must not let an unknown-length response bypass
    // MCP's rewrite cap at transform time.
    let mut unknown_length_response_headers = response_headers.clone();
    unknown_length_response_headers.remove("content-length");
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                upstream_response.as_slice(),
                Some("application/json"),
                &unknown_length_response_headers,
            )
            .await
            .is_none()
    );

    // Production response paths snapshot the origin headers before
    // `compression.after_proxy` decorates them. Gateway-added encoding must not
    // be mistaken for an encoded origin body, and the original known length
    // remains the MCP cap input after compression removes Content-Length.
    ctx.metadata.insert(
        "ferrum:original_response_metadata_stamped".to_string(),
        "true".to_string(),
    );
    ctx.metadata.insert(
        "ferrum:original_response_content_length".to_string(),
        upstream_response.len().to_string(),
    );
    response_headers.remove("content-length");
    response_headers.insert("content-encoding".to_string(), "gzip".to_string());
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            upstream_response.as_slice(),
            Some("application/json"),
            &response_headers,
        )
        .await
        .expect("resource read response should be reverse-mapped");
    plugin.on_response_body_transformed(&mut ctx, &mut response_headers);
    assert!(!response_headers.contains_key("etag"));
    assert!(!response_headers.contains_key("content-digest"));
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(rewritten["result"]["contents"][0]["uri"], public_uri);
}

#[tokio::test]
async fn aggregate_resource_read_preserves_requested_template_public_uri() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut template_ctx, mut template_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "resources/templates/list",
        "params": {}
    }));
    template_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (_, template_body, _) = reject_json(
        plugin
            .before_proxy(&mut template_ctx, &mut template_headers)
            .await,
    );
    let requested_public_uri = template_body["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .unwrap()
        .replace("{path}", "README.md");

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "resources/read",
        "params": { "uri": requested_public_uri }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let rewritten_request = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("template resource read should be rewritten");
    let rewritten_request: Value = serde_json::from_slice(&rewritten_request).unwrap();
    assert_eq!(
        rewritten_request["params"]["uri"],
        "file:///project/README.md"
    );

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 32,
        "result": {
            "contents": [{
                "uri": "file:///project/README.md",
                "mimeType": "text/markdown",
                "text": "read me"
            }]
        }
    }))
    .unwrap();
    let rewritten_response = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &upstream_response,
            Some("application/json"),
            &known_json_response_headers(&upstream_response),
        )
        .await
        .expect("resource echo should retain the routed public URI");
    let rewritten_response: Value = serde_json::from_slice(&rewritten_response).unwrap();
    assert_eq!(
        rewritten_response["result"]["contents"][0]["uri"],
        requested_public_uri
    );
}

/// A claimed MCP response rewrite that cannot fit the retained ceiling must
/// mark the pending capacity-refusal signal. Ordinary ineligible / unchanged
/// paths must leave that signal clear.
#[tokio::test]
async fn claimed_mcp_rewrite_marks_capacity_refusal_distinct_from_noop() {
    use ferrum_edge::_test_support::take_buffered_response_capacity_refusal_pending_for_test;

    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut template_ctx, mut template_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "resources/templates/list",
        "params": {}
    }));
    template_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (_, template_body, _) = reject_json(
        plugin
            .before_proxy(&mut template_ctx, &mut template_headers)
            .await,
    );
    let requested_public_uri = template_body["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .unwrap()
        .replace("{path}", "README.md");

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "resources/read",
        "params": { "uri": requested_public_uri }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("template resource read should be rewritten");

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "result": {
            "contents": [{
                "uri": "file:///project/README.md",
                "mimeType": "text/markdown",
                "text": "read me"
            }]
        }
    }))
    .unwrap();
    assert!(
        requested_public_uri.len() > "file:///project/README.md".len(),
        "the fixture must amplify the retained response when the public URI is restored"
    );
    // Room for the upstream body but not the public-URI rewrite.
    ctx.max_response_body_size_bytes = upstream_response.len();
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &upstream_response,
                Some("application/json"),
                &known_json_response_headers(&upstream_response),
            )
            .await
            .is_none(),
        "an over-ceiling claimed MCP rewrite must return None"
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "capacity refusal must mark the pending transform signal"
    );

    // Ineligible content-type is an ordinary no-op with no pending signal.
    let mut noop_ctx = create_test_context();
    noop_ctx.max_response_body_size_bytes = 16;
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut noop_ctx,
                b"not-json",
                Some("text/plain"),
                &HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
            )
            .await
            .is_none()
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut noop_ctx),
        "ordinary ineligible None must not mark a capacity refusal"
    );
}

#[tokio::test]
async fn aggregate_response_preserves_validators_when_no_uri_is_rewritten() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call request should be rewritten");

    let mut response_headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("etag".to_string(), "\"upstream-body\"".to_string()),
        (
            "last-modified".to_string(),
            "Thu, 10 Jul 2026 12:00:00 GMT".to_string(),
        ),
    ]);
    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 14,
        "result": { "content": [{ "type": "text", "text": "done" }] }
    }))
    .unwrap();
    response_headers.insert(
        "content-length".to_string(),
        upstream_response.len().to_string(),
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &upstream_response,
                Some("application/json"),
                &response_headers,
            )
            .await
            .is_none()
    );
    assert_eq!(
        response_headers.get("etag").map(String::as_str),
        Some("\"upstream-body\"")
    );
    assert!(response_headers.contains_key("last-modified"));
}

#[tokio::test]
async fn aggregate_tool_call_response_rewrites_embedded_resource_uris() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "resources/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (_, list_body, _) =
        reject_json(plugin.before_proxy(&mut list_ctx, &mut list_headers).await);
    let public_uri = list_body["result"]["resources"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    let (mut template_ctx, mut template_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "resources/templates/list",
        "params": {}
    }));
    template_headers.insert("mcp-session-id".to_string(), session_id);
    let (_, template_body, _) = reject_json(
        plugin
            .before_proxy(&mut template_ctx, &mut template_headers)
            .await,
    );
    let public_template = template_body["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .unwrap();
    let generated_public_uri = public_template.replace("{path}", "generated.txt");
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call request should be rewritten");

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "result": {
            "content": [
                {
                    "type": "resource_link",
                    "uri": "file:///project/README.md",
                    "name": "README"
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///project/generated.txt",
                        "mimeType": "text/plain",
                        "text": "generated"
                    }
                }
            ]
        }
    }))
    .unwrap();
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &upstream_response,
            Some("application/json"),
            &known_json_response_headers(&upstream_response),
        )
        .await
        .expect("tool result resource URIs should be reverse-mapped");
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(rewritten["result"]["content"][0]["uri"], public_uri);
    assert_eq!(
        rewritten["result"]["content"][1]["resource"]["uri"],
        generated_public_uri
    );
}

#[tokio::test]
async fn aggregate_tool_call_reverse_maps_native_mcp_template_uri() {
    let server = start_mcp_catalog_server_with_template("mcp://github/{path}").await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 15,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call request should be rewritten");

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 15,
        "result": {
            "content": [{
                "type": "resource_link",
                "uri": "mcp://github/generated.txt",
                "name": "Generated"
            }]
        }
    }))
    .unwrap();
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &upstream_response,
            Some("application/json"),
            &known_json_response_headers(&upstream_response),
        )
        .await
        .expect("native MCP template URI should be reverse-mapped");
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    let public_uri = rewritten["result"]["content"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        public_uri,
        "mcp://github/mcp%3A%2F%2Fgithub%2Fgenerated.txt"
    );

    let read_body = json!({
        "jsonrpc": "2.0",
        "id": 16,
        "method": "resources/read",
        "params": { "uri": public_uri }
    });
    let (mut read_ctx, mut read_headers) = mcp_ctx(read_body.clone());
    read_headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut read_ctx, &mut read_headers).await,
        PluginResult::Continue
    ));
    let rewritten_read = plugin
        .transform_request_body_with_context(
            &mut read_ctx,
            serde_json::to_vec(&read_body).unwrap().as_slice(),
            Some("application/json"),
            &read_headers,
        )
        .await
        .expect("reverse-mapped template URI should route back upstream");
    let rewritten_read: Value = serde_json::from_slice(&rewritten_read).unwrap();
    assert_eq!(
        rewritten_read["params"]["uri"],
        "mcp://github/generated.txt"
    );
}

#[tokio::test]
async fn aggregate_template_reverse_mapping_preserves_upstream_percent_escapes() {
    let server = start_mcp_catalog_server_with_template("file:///{+path}").await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call request should be rewritten");

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "result": {
            "content": [
                {
                    "type": "resource_link",
                    "uri": "file:///a%2Fb",
                    "name": "Encoded path"
                },
                {
                    "type": "resource_link",
                    "uri": "file:///reports/Q1 draft.md",
                    "name": "Report draft"
                }
            ]
        }
    }))
    .unwrap();
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &upstream_response,
            Some("application/json"),
            &known_json_response_headers(&upstream_response),
        )
        .await
        .expect("reserved template URI should be reverse-mapped");
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    let public_uri = rewritten["result"]["content"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(public_uri, "mcp://github/file%3A%2F%2F%2Fa%252Fb");
    let spaced_public_uri = rewritten["result"]["content"][1]["uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        spaced_public_uri,
        "mcp://github/file%3A%2F%2F%2Freports/Q1%20draft.md"
    );

    let read_body = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "resources/read",
        "params": { "uri": public_uri }
    });
    let (mut read_ctx, mut read_headers) = mcp_ctx(read_body.clone());
    read_headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut read_ctx, &mut read_headers).await,
        PluginResult::Continue
    ));
    let rewritten_read = plugin
        .transform_request_body_with_context(
            &mut read_ctx,
            serde_json::to_vec(&read_body).unwrap().as_slice(),
            Some("application/json"),
            &read_headers,
        )
        .await
        .expect("percent-preserving public URI should route back upstream");
    let rewritten_read: Value = serde_json::from_slice(&rewritten_read).unwrap();
    assert_eq!(rewritten_read["params"]["uri"], "file:///a%2Fb");

    let spaced_read_body = json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "resources/read",
        "params": { "uri": spaced_public_uri }
    });
    let (mut spaced_read_ctx, mut spaced_read_headers) = mcp_ctx(spaced_read_body.clone());
    spaced_read_headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin
            .before_proxy(&mut spaced_read_ctx, &mut spaced_read_headers)
            .await,
        PluginResult::Continue
    ));
    let rewritten_spaced_read = plugin
        .transform_request_body_with_context(
            &mut spaced_read_ctx,
            serde_json::to_vec(&spaced_read_body).unwrap().as_slice(),
            Some("application/json"),
            &spaced_read_headers,
        )
        .await
        .expect("space-encoding public URI should route back upstream");
    let rewritten_spaced_read: Value = serde_json::from_slice(&rewritten_spaced_read).unwrap();
    assert_eq!(
        rewritten_spaced_read["params"]["uri"],
        "file:///reports/Q1 draft.md"
    );
}

#[tokio::test]
async fn aggregate_resource_read_reuses_selected_server_template_cache() {
    let primary = start_mcp_catalog_server().await;
    let unrelated = start_mcp_catalog_server().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(&unrelated)
        .await;

    let mut config = aggregate_config(&format!("{}/mcp", primary.uri()));
    config["servers"]["unrelated"] = json!({
        "upstream_url": format!("{}/mcp", unrelated.uri()),
        "namespace": "unrelated",
        "enabled": true,
        "expose_tools": true,
        "expose_resources": true,
        "expose_prompts": true
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let tool_request = json!({
        "jsonrpc": "2.0",
        "id": 33,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut tool_ctx, mut tool_headers) = mcp_ctx(tool_request.clone());
    tool_headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut tool_ctx, &mut tool_headers).await,
        PluginResult::Continue
    ));
    let _ = plugin
        .transform_request_body_with_context(
            &mut tool_ctx,
            serde_json::to_vec(&tool_request).unwrap().as_slice(),
            Some("application/json"),
            &tool_headers,
        )
        .await
        .expect("tool request should be rewritten");
    let tool_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 33,
        "result": {
            "content": [{
                "type": "resource_link",
                "uri": "file:///project/generated.txt",
                "name": "Generated"
            }]
        }
    }))
    .unwrap();
    let rewritten_response = plugin
        .transform_response_body_with_context(
            &mut tool_ctx,
            &tool_response,
            Some("application/json"),
            &known_json_response_headers(&tool_response),
        )
        .await
        .expect("selected-server template should reverse-map the resource link");
    let rewritten_response: Value = serde_json::from_slice(&rewritten_response).unwrap();
    let public_uri = rewritten_response["result"]["content"][0]["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let read_request = json!({
        "jsonrpc": "2.0",
        "id": 34,
        "method": "resources/read",
        "params": { "uri": public_uri }
    });
    let (mut read_ctx, mut read_headers) = mcp_ctx(read_request);
    read_headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut read_ctx, &mut read_headers).await,
        PluginResult::Continue
    ));

    let unrelated_requests = unrelated.received_requests().await.unwrap();
    assert!(!unrelated_requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .as_deref()
            == Some("resources/templates/list")
    }));
    let primary_requests = primary.received_requests().await.unwrap();
    assert_eq!(
        primary_requests
            .iter()
            .filter(|request| {
                request
                    .body_json::<Value>()
                    .ok()
                    .and_then(|body| {
                        body.get("method")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .as_deref()
                    == Some("resources/templates/list")
            })
            .count(),
        1,
        "a fresh selected-server template must be accepted without another refresh"
    );
}

#[tokio::test]
async fn aggregate_stale_resource_template_is_removed_by_selected_server_refresh() {
    let server = start_mcp_catalog_server().await;
    let unrelated = start_mcp_catalog_server().await;
    let template_requests = Arc::new(AtomicUsize::new(0));
    let response_counter = Arc::clone(&template_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(move |_: &wiremock::Request| {
            let templates = if response_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                json!([{"uriTemplate": "file:///project/{path}", "name": "Project file"}])
            } else {
                json!([])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": "upstream", "result": {"resourceTemplates": templates}
            }))
        })
        .with_priority(1)
        .mount(&server)
        .await;
    let unrelated_template_requests = Arc::new(AtomicUsize::new(0));
    let unrelated_counter = Arc::clone(&unrelated_template_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(move |_: &wiremock::Request| {
            unrelated_counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(500)
        })
        .with_priority(1)
        .mount(&unrelated)
        .await;

    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    config["servers"]["unrelated"] = json!({
        "upstream_url": format!("{}/mcp", unrelated.uri()),
        "namespace": "unrelated",
        "enabled": true,
        "expose_tools": true,
        "expose_resources": true,
        "expose_prompts": true
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let public_uri = reverse_mapped_tool_resource_uri(&plugin, &session_id, 35).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let result = route_resource_uri(&plugin, &session_id, 36, &public_uri).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], -32007);
    assert_eq!(template_requests.load(Ordering::SeqCst), 2);
    assert_eq!(unrelated_template_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn aggregate_stale_resource_template_serves_stale_when_refresh_fails() {
    let server = start_mcp_catalog_server().await;
    let template_requests = Arc::new(AtomicUsize::new(0));
    let response_counter = Arc::clone(&template_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(move |_: &wiremock::Request| {
            if response_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": "upstream", "result": {"resourceTemplates": [
                        {"uriTemplate": "file:///project/{path}", "name": "Project file"}
                    ]}
                }))
            } else {
                ResponseTemplate::new(500)
            }
        })
        .with_priority(1)
        .mount(&server)
        .await;

    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let public_uri = reverse_mapped_tool_resource_uri(&plugin, &session_id, 37).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    assert!(matches!(
        route_resource_uri(&plugin, &session_id, 38, &public_uri).await,
        PluginResult::Continue
    ));
    assert_eq!(template_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn aggregate_tool_only_server_skips_response_rewrite_and_template_refresh() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["servers"]["github"]["expose_resources"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 17,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    headers.insert("accept-encoding".to_string(), "gzip".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        headers.get("accept-encoding").map(String::as_str),
        Some("gzip")
    );
    assert!(!plugin.should_buffer_response_body(&ctx));

    let requests = server.received_requests().await.unwrap();
    assert!(!requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .as_deref()
            == Some("resources/templates/list")
    }));
}

#[tokio::test]
async fn aggregate_disabled_resources_skip_tool_and_prompt_response_rewrite() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["aggregate_resources"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    for (id, method, params) in [
        (
            18,
            "tools/call",
            json!({ "name": "github.create_pr", "arguments": { "repo": "payments-api" } }),
        ),
        (19, "prompts/get", json!({ "name": "github.code_review" })),
    ] {
        let request_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let (mut ctx, mut headers) = mcp_ctx(request_body);
        headers.insert("mcp-session-id".to_string(), session_id.clone());
        headers.insert("accept-encoding".to_string(), "gzip".to_string());
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            headers.get("accept-encoding").map(String::as_str),
            Some("gzip")
        );
        assert!(!plugin.should_buffer_response_body(&ctx));
    }
}

#[tokio::test]
async fn aggregate_tools_list_follows_upstream_pagination() {
    let server = start_mcp_paginated_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"]["tools"]["github.second_tool"] = json!({"action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    let mut tool_names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    tool_names.sort_unstable();
    assert_eq!(tool_names, vec!["github.create_pr", "github.second_tool"]);
}

#[tokio::test]
async fn aggregate_tools_list_rejects_oversized_upstream_json() {
    let server = start_mcp_oversized_json_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32006);
    assert_eq!(body["error"]["message"], "MCP catalog unavailable");
}

#[tokio::test]
async fn aggregate_tools_list_follows_empty_string_pagination_cursor() {
    let server = start_mcp_empty_cursor_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let mut tool_names = aggregate_tool_names(&plugin, &session_id, 25).await;
    tool_names.sort_unstable();
    assert_eq!(tool_names, vec!["github.first_tool", "github.second_tool"]);
}

#[tokio::test]
async fn aggregate_stateless_upstreams_initialize_once_and_send_streamable_accept() {
    let server = start_mcp_stateless_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 26).await,
        vec!["github.stateless_tool"]
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 27).await,
        vec!["github.stateless_tool"]
    );

    let requests = server.received_requests().await.unwrap();
    let initialize_count = requests
        .iter()
        .filter(|request| {
            request
                .body_json::<Value>()
                .ok()
                .and_then(|body| {
                    body.get("method")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .as_deref()
                == Some("initialize")
        })
        .count();
    assert_eq!(initialize_count, 1);
    for request in requests
        .iter()
        .filter(|request| request.method.as_str() == "POST")
    {
        assert_eq!(
            request
                .headers
                .get("accept")
                .and_then(|value| value.to_str().ok()),
            Some("application/json, text/event-stream")
        );
    }
}

#[tokio::test]
async fn aggregate_upstream_requests_use_negotiated_protocol_version() {
    let server = start_mcp_negotiated_protocol_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["endpoint"]["protocol_versions"] = json!(["2025-11-25", "2025-06-18"]);
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 31).await,
        vec!["github.versioned_tool"]
    );

    let requests = server.received_requests().await.unwrap();
    let initialized = requests
        .iter()
        .find(|request| {
            request
                .body_json::<Value>()
                .ok()
                .and_then(|body| {
                    body.get("method")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .as_deref()
                == Some("notifications/initialized")
        })
        .expect("initialized notification should be sent");
    assert_eq!(
        initialized
            .headers
            .get("mcp-protocol-version")
            .and_then(|value| value.to_str().ok()),
        Some("2025-06-18")
    );
    let tools_list = requests
        .iter()
        .find(|request| {
            request
                .body_json::<Value>()
                .ok()
                .and_then(|body| {
                    body.get("method")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .as_deref()
                == Some("tools/list")
        })
        .expect("tools/list should be sent");
    assert_eq!(
        tools_list
            .headers
            .get("mcp-protocol-version")
            .and_then(|value| value.to_str().ok()),
        Some("2025-06-18")
    );
}

#[tokio::test]
async fn aggregate_tools_list_accepts_upstream_sse_response() {
    let server = start_mcp_sse_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 32).await,
        vec!["github.sse_tool"]
    );
}

/// Read one HTTP/1.1 request (head plus `Content-Length` body) and return it
/// as lossy text.
async fn read_one_http_request(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let read = socket.read(&mut buf).await.unwrap_or(0);
        if read == 0 {
            return String::from_utf8_lossy(&request).into_owned();
        }
        request.extend_from_slice(&buf[..read]);
        if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
    let content_length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while request.len() < head_end + content_length {
        let read = socket.read(&mut buf).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buf[..read]);
    }
    String::from_utf8_lossy(&request).into_owned()
}

/// An upstream that answers `tools/list` with an SSE body written three bytes
/// per HTTP chunk, so every event delimiter straddles the chunks the gateway
/// reads. Every other request gets an empty `202`. One request per connection.
async fn start_chunked_sse_tools_server() -> String {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let request = read_one_http_request(&mut socket).await;
                if !request.contains("tools/list") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                    return;
                }
                let body = ": warming up\r\n\r\n\
                            event: message\r\n\
                            data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n\
                            event: message\r\n\
                            data: {\"jsonrpc\":\"2.0\",\"id\":\"tools\",\"result\":{\"tools\":[{\"name\":\"chunked_tool\",\"inputSchema\":{\"type\":\"object\"}}]}}\r\n\r\n";
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                          transfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                    )
                    .await;
                for piece in body.as_bytes().chunks(3) {
                    let mut frame = format!("{:x}\r\n", piece.len()).into_bytes();
                    frame.extend_from_slice(piece);
                    frame.extend_from_slice(b"\r\n");
                    if socket.write_all(&frame).await.is_err() {
                        return;
                    }
                    let _ = socket.flush().await;
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
            });
        }
    });
    format!("http://{address}/mcp")
}

/// Issue #7137: the SSE reader resumes its delimiter search where the previous
/// chunk left off. A response trickled in three-byte chunks, with CRLF
/// delimiters split across chunks and non-response events before it, still
/// yields the JSON-RPC response.
#[tokio::test]
async fn aggregate_tools_list_reads_an_upstream_sse_response_split_across_chunks() {
    let upstream = start_chunked_sse_tools_server().await;
    let mut config = aggregate_config(&upstream);
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 32).await,
        vec!["github.chunked_tool"]
    );
}

/// Issue #8291: complete events are skipped with an offset and the buffer is
/// compacted once per chunk, so the bytes moved do not grow with the number of
/// events in a chunk.
#[test]
fn upstream_sse_reader_compacts_once_per_chunk() {
    let response = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
    for events in [128usize, 256, 512, 1024] {
        let comments = b": ping\n\n".repeat(events);
        let (result, shifted) =
            McpGateway::read_upstream_sse_for_tests(&[comments.as_slice(), response]);
        assert_eq!(result.unwrap().unwrap()["id"], json!(1), "{events} events");
        assert_eq!(shifted, 0, "{events} complete events leave no tail to move");

        // An incomplete tail is moved once, whatever preceded it.
        let mut with_tail = comments.clone();
        with_tail.extend_from_slice(&response[..10]);
        let (result, shifted) =
            McpGateway::read_upstream_sse_for_tests(&[with_tail.as_slice(), &response[10..]]);
        assert_eq!(result.unwrap().unwrap()["id"], json!(1), "{events} events");
        assert_eq!(shifted, 10, "{events} events");
    }
}

/// Issue #8291: every delimiter form, split at every byte, keeps the first
/// response, and malformed input and an unterminated tail read as before.
#[test]
fn upstream_sse_reader_keeps_framing_first_result_and_end_of_stream() {
    let read = |chunks: &[&[u8]]| McpGateway::read_upstream_sse_for_tests(chunks).0;
    for delimiter in ["\n\n", "\r\n\r\n", "\r\r"] {
        let body = format!(
            ": hi{delimiter}data: not json{delimiter}\
             data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}{delimiter}\
             data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}{delimiter}\
             data: {{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{}}}}{delimiter}"
        );
        let body = body.as_bytes();
        for split in 0..=body.len() {
            let value = read(&[&body[..split], &body[split..]]).unwrap().unwrap();
            assert_eq!(value["id"], json!(1), "{delimiter:?} split at {split}");
        }
        let bytes: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(read(&bytes).unwrap().unwrap()["id"], json!(1));
    }

    // The unterminated tail is read at the end of the body.
    let tail = b": hi\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{}}";
    assert_eq!(read(&[tail]).unwrap().unwrap()["id"], json!(3));
    assert_eq!(read(&[b": hi\n\n: bye"]), Ok(None));
    assert_eq!(read(&[]), Ok(None));

    // Invalid UTF-8 fails the event that holds it, terminated or not, but only
    // when no earlier event answered.
    assert_eq!(read(&[b": hi\n\n\xff\n\n"]), Err("not_utf8"));
    assert_eq!(read(&[b": hi\n\n\xff"]), Err("not_utf8"));
    let answered = b"data: {\"id\":4,\"result\":1}\n\n\xff\n\n";
    assert_eq!(read(&[answered]).unwrap().unwrap()["id"], json!(4));

    // The size limit covers the unread tail plus the new chunk, not events
    // already read.
    let half = [b": ".as_slice(), &b"a".repeat(700 * 1024), b"\n\n"].concat();
    let (first, second) = (half.as_slice(), &half[..half.len() - 2]);
    assert_eq!(read(&[first, first, first]), Ok(None));
    assert_eq!(read(&[second, second]), Err("too_large"));
}

#[tokio::test]
async fn aggregate_tools_list_treats_upstream_json_rpc_errors_as_failures() {
    let server = start_mcp_error_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32006);
    assert!(body["result"].is_null());
}

#[tokio::test]
async fn aggregate_initialize_treats_upstream_json_rpc_errors_as_failures() {
    let server = start_mcp_initialize_error_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32006);

    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("initialize")
    }));
    assert!(!requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("notifications/initialized")
    }));
}

#[tokio::test]
async fn aggregate_tools_list_skips_colliding_public_tool_names() {
    let server = start_mcp_tool_collision_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &json!({
            "enabled": true,
            "mode": "aggregate_router",
            "endpoint": {"path": "/mcp"},
            "sessions": {"initialize_upstreams": "passthrough"},
            "discovery": {
                "aggregate_tools": true,
                "aggregate_resources": false,
                "aggregate_prompts": false,
                "namespace_separator": ".",
                "on_new_tool": "allow"
            },
            "servers": {
                "one": {
                    "upstream_url": format!("{}/one", server.uri()),
                    "namespace": "a",
                    "enabled": true,
                    "expose_tools": true,
                    "expose_resources": false,
                    "expose_prompts": false
                },
                "two": {
                    "upstream_url": format!("{}/two", server.uri()),
                    "namespace": "a.b",
                    "enabled": true,
                    "expose_tools": true,
                    "expose_resources": false,
                    "expose_prompts": false
                }
            },
            "policy": {
                "default_action": "allow"
            }
        }),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    // Colliding public names are skipped (exposed by neither upstream, so never
    // routed to the wrong one) rather than failing the whole catalog. Both tools
    // here collide to the same public name, so the tool list is empty and no
    // catalog error is returned.
    assert!(
        body["error"].is_null(),
        "collision must not fail the catalog: {body}"
    );
    assert_eq!(body["result"]["tools"], json!([]));
}

#[tokio::test]
async fn aggregate_sessions_are_bounded() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"max_sessions": 1, "session_ttl_seconds": 3600});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let evicted_session_id = initialize(&plugin).await;
    let live_session_id = initialize(&plugin).await;
    assert_ne!(evicted_session_id, live_session_id);

    let (mut evicted_ctx, mut evicted_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    evicted_headers.insert("mcp-session-id".to_string(), evicted_session_id);
    let result = plugin
        .before_proxy(&mut evicted_ctx, &mut evicted_headers)
        .await;
    let (status, body, _) = reject_raw(result);
    assert_eq!(status, 404);
    assert!(body.is_empty());

    let (mut live_ctx, mut live_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": {}
    }));
    live_headers.insert("mcp-session-id".to_string(), live_session_id);
    let result = plugin.before_proxy(&mut live_ctx, &mut live_headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert!(body["result"]["tools"].as_array().is_some());
}

#[tokio::test]
async fn aggregate_max_session_eviction_deletes_initialized_upstream_session() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"max_sessions": 1, "session_ttl_seconds": 3600});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let evicted_session_id = initialize(&plugin).await;
    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 18,
        "method": "tools/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), evicted_session_id);
    let _ = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;

    let live_session_id = initialize(&plugin).await;
    assert!(!live_session_id.is_empty());

    let requests = server.received_requests().await.unwrap();
    let delete = requests
        .iter()
        .find(|request| request.method.as_str() == "DELETE")
        .expect("max-session eviction should delete initialized upstream session");
    assert_eq!(
        delete
            .headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok()),
        Some("upstream-session")
    );
}

#[tokio::test]
async fn aggregate_catalogs_are_scoped_per_downstream_session() {
    let server = start_mcp_session_scoped_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let first_session_id = initialize(&plugin).await;
    let (mut first_ctx, mut first_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/list",
        "params": {}
    }));
    first_headers.insert("mcp-session-id".to_string(), first_session_id);
    let result = plugin
        .before_proxy(&mut first_ctx, &mut first_headers)
        .await;
    let (_, first_body, _) = reject_json(result);
    assert_eq!(first_body["result"]["tools"][0]["name"], "github.first");

    let second_session_id = initialize(&plugin).await;
    let (mut second_ctx, mut second_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/list",
        "params": {}
    }));
    second_headers.insert("mcp-session-id".to_string(), second_session_id);
    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    let (_, second_body, _) = reject_json(result);
    assert_eq!(second_body["result"]["tools"][0]["name"], "github.second");
}

#[tokio::test]
async fn aggregate_schema_changed_tools_stay_hidden_until_configured() {
    let server = start_mcp_schema_change_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["discovery"]["on_schema_change"] = json!("hide_until_configured");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 22).await,
        vec!["github.create_pr"]
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        aggregate_tool_names(&plugin, &session_id, 23)
            .await
            .is_empty(),
        "schema change should hide the tool"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        aggregate_tool_names(&plugin, &session_id, 24)
            .await
            .is_empty(),
        "schema-changed tool should stay hidden after the new schema becomes the catalog baseline"
    );
}

#[tokio::test]
async fn aggregate_passthrough_unknown_methods_uses_deterministic_primary_server() {
    let plugin = create_plugin(
        "mcp_gateway",
        &json!({
            "enabled": true,
            "mode": "aggregate_router",
            "endpoint": {"path": "/mcp"},
            "capabilities": {"passthrough_unknown_methods": true},
            "sessions": {"initialize_upstreams": "passthrough"},
            "servers": {
                "zeta": {
                    "upstream_url": "http://zeta-mcp.example/mcp",
                    "namespace": "zeta",
                    "enabled": true,
                    "expose_tools": true
                },
                "alpha": {
                    "upstream_url": "http://alpha-mcp.example/mcp",
                    "namespace": "alpha",
                    "enabled": true,
                    "expose_tools": true
                }
            }
        }),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "vendor/custom",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("alpha-mcp.example")
    );
    assert_eq!(
        ctx.metadata.get("mcp.server_id").map(String::as_str),
        Some("alpha")
    );
}

#[tokio::test]
async fn aggregate_passthrough_unknown_methods_initialize_upstream_session() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["capabilities"] = json!({"passthrough_unknown_methods": true});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "completion/complete",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        headers.get("mcp-session-id").map(String::as_str),
        Some("upstream-session")
    );

    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("initialize")
    }));
    assert!(requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("notifications/initialized")
    }));
}

#[tokio::test]
async fn aggregate_unsupported_http_methods_fail_closed() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let mut ctx = create_test_context();
    ctx.method = "PATCH".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 405);
    assert_eq!(body["error"], "unsupported MCP HTTP method");
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn aggregate_unsupported_notifications_return_accepted_without_body() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": "job-1",
            "progress": 1
        }
    }));

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_raw(result);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("synthetic_response")
    );
}

#[tokio::test]
async fn aggregate_rejects_unsupported_protocol_header_after_initialize() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    headers.insert("mcp-protocol-version".to_string(), "2099-01-01".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 400);
    assert_eq!(body["error"]["message"], "Unsupported MCP protocol version");
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn aggregate_tool_call_validates_arguments_routes_and_rewrites_name() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    assert!(plugin.needs_final_request_body_context());
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let _ = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;

    let body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.route_override_backend_scheme, Some(BackendScheme::Http));
    assert_eq!(ctx.route_override_path.as_deref(), Some("/mcp"));
    assert_eq!(
        headers.get("mcp-session-id").map(String::as_str),
        Some("upstream-session")
    );
    assert_eq!(
        ctx.metadata.get("mcp.public_tool_name").map(String::as_str),
        Some("github.create_pr")
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.upstream_tool_name")
            .map(String::as_str),
        Some("create_pr")
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("pass")
    );

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call should be rewritten");
    let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(rewritten["params"]["name"], "create_pr");
    assert_eq!(rewritten["params"]["arguments"]["repo"], "payments-api");
}

#[tokio::test]
async fn aggregate_tool_call_treats_missing_arguments_as_empty_object() {
    let server = start_mcp_zero_arg_tool_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 28).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 29,
        "method": "tools/call",
        "params": {
            "name": "github.ping_tool"
        }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("pass")
    );
}

#[tokio::test]
async fn aggregate_delete_tears_down_upstream_session() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let _ = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;

    let mut ctx = create_test_context();
    ctx.method = "DELETE".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::from([("mcp-session-id".to_string(), session_id)]);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body, json!({}));

    let requests = server.received_requests().await.unwrap();
    let delete = requests
        .iter()
        .find(|request| request.method.as_str() == "DELETE")
        .expect("upstream DELETE should be sent");
    assert_eq!(
        delete
            .headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok()),
        Some("upstream-session")
    );
}

/// How long a gated upstream `DELETE` keeps holding after the rendezvous, so
/// every overlapping call lasts measurably long.
const DELETE_GATE_HOLD: std::time::Duration = std::time::Duration::from_millis(200);
/// How long a gated `DELETE` waits for its peers. Sequential teardown never
/// reaches the target, pays this once, and fails the rendezvous assertion.
const DELETE_GATE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Default)]
struct DeleteGateState {
    in_flight: usize,
    max_in_flight: usize,
    released: bool,
    met: bool,
}

/// Rendezvous for mocked upstream session `DELETE`s.
///
/// wiremock runs every `MockServer` on its own thread and current-thread
/// runtime, so a responder that blocks holds only its own server. Each
/// `DELETE` blocks until `target` of them are in flight at once, which proves
/// overlap by arrival rather than by elapsed time. Once met (or after
/// [`DELETE_GATE_PATIENCE`]) the gate stays open for every later `DELETE`.
/// A call stays counted until its response is about to be sent, so
/// `max_in_flight` never under-reports the client's concurrency.
struct DeleteGate {
    target: usize,
    state: std::sync::Mutex<DeleteGateState>,
    changed: std::sync::Condvar,
}

impl DeleteGate {
    fn new(target: usize) -> Arc<Self> {
        Arc::new(Self {
            target,
            state: std::sync::Mutex::new(DeleteGateState::default()),
            changed: std::sync::Condvar::new(),
        })
    }

    fn pass(&self) {
        let mut state = self.state.lock().expect("delete gate");
        state.in_flight += 1;
        state.max_in_flight = state.max_in_flight.max(state.in_flight);
        if state.in_flight >= self.target && !state.released {
            state.released = true;
            state.met = true;
        }
        self.changed.notify_all();
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, DELETE_GATE_PATIENCE, |state| !state.released)
            .expect("delete gate");
        if !state.released {
            state.released = true;
            self.changed.notify_all();
        }
        drop(state);
        std::thread::sleep(DELETE_GATE_HOLD);
        self.state.lock().expect("delete gate").in_flight -= 1;
    }

    fn met(&self) -> bool {
        self.state.lock().expect("delete gate").met
    }

    fn max_in_flight(&self) -> usize {
        self.state.lock().expect("delete gate").max_in_flight
    }
}

/// A mock upstream that mints `upstream_session` on every POST and answers its
/// session `DELETE` with `delete_status` once `gate` lets it through.
async fn start_gated_session_delete_server(
    upstream_session: &str,
    delete_status: u16,
    gate: &Arc<DeleteGate>,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", upstream_session)
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "upstream",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "gated-session-delete", "version": "1" },
                        "tools": [{ "name": "create_pr", "inputSchema": { "type": "object" } }]
                    }
                })),
        )
        .mount(&server)
        .await;
    let gate = Arc::clone(gate);
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(move |_: &wiremock::Request| {
            gate.pass();
            ResponseTemplate::new(delete_status)
        })
        .mount(&server)
        .await;
    server
}

/// A tools-only aggregate config with one upstream server per mock.
fn gated_servers_tools_config(servers: &[MockServer]) -> Value {
    let mut config = tools_only_aggregate_config(&format!("{}/mcp", servers[0].uri()));
    for (index, server) in servers.iter().enumerate().skip(1) {
        let server_id = format!("server{index}");
        config["servers"][server_id.as_str()] = json!({
            "upstream_url": format!("{}/mcp", server.uri()),
            "namespace": server_id.clone(),
            "enabled": true,
            "expose_tools": true,
            "expose_resources": false,
            "expose_prompts": false
        });
    }
    config
}

/// EDGE-PL-2: a client `DELETE` tears down the session's upstream sessions on
/// every server concurrently, so it waits about one upstream round trip rather
/// than one per server. One upstream's failed `DELETE` neither stops the other
/// teardown nor changes the client's answer, and the overlapping calls are
/// counted once in the request's external-I/O time.
#[tokio::test]
async fn aggregate_delete_tears_down_every_upstream_session_concurrently() {
    let gate = DeleteGate::new(2);
    let sessions = ["upstream-one", "upstream-two"];
    let servers = [
        start_gated_session_delete_server(sessions[0], 200, &gate).await,
        start_gated_session_delete_server(sessions[1], 500, &gate).await,
    ];
    let plugin = create_plugin("mcp_gateway", &gated_servers_tools_config(&servers))
        .unwrap()
        .unwrap();
    let session_id = initialize(&plugin).await;
    // Discovery initializes the session on both upstreams.
    let _ = aggregate_tool_names(&plugin, &session_id, 1130).await;

    let mut ctx = create_test_context();
    ctx.method = "DELETE".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::from([("mcp-session-id".to_string(), session_id)]);
    let started = std::time::Instant::now();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let elapsed = started.elapsed();
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body, json!({}));

    assert!(
        gate.met(),
        "both upstream DELETEs must be in flight at the same time"
    );
    assert_eq!(gate.max_in_flight(), 2);
    for (server, upstream_session) in servers.iter().zip(sessions) {
        assert_eq!(
            deletes_for(server, upstream_session).await,
            1,
            "{upstream_session}: every initialized upstream session is deleted once"
        );
    }
    let recorded = std::time::Duration::from_nanos(ctx.plugin_http_call_ns.load(Ordering::Relaxed));
    assert!(
        recorded >= DELETE_GATE_HOLD,
        "the teardown wait is external I/O, recorded {recorded:?}"
    );
    assert!(
        recorded <= elapsed + std::time::Duration::from_millis(5),
        "overlapping DELETEs must be counted once: {recorded:?} of external I/O in {elapsed:?}"
    );
}

/// EDGE-PL-2: an expired session presented again is refused, and its upstream
/// sessions are torn down concurrently on that request path too.
#[tokio::test]
async fn expired_session_presented_again_tears_down_upstreams_concurrently() {
    let gate = DeleteGate::new(2);
    let sessions = ["expired-one", "expired-two"];
    let servers = [
        start_gated_session_delete_server(sessions[0], 200, &gate).await,
        start_gated_session_delete_server(sessions[1], 200, &gate).await,
    ];
    let mut config = gated_servers_tools_config(&servers);
    config["sessions"] = json!({ "session_ttl_seconds": 1 });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1131).await;
    // No reaper runs (background tasks are never committed), so the session
    // is still in the store when it is presented again.
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        json!({ "jsonrpc": "2.0", "id": 1132, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(reject_raw(result).0, 404, "the expired session is refused");
    assert!(
        gate.met(),
        "both upstream DELETEs must be in flight at the same time"
    );
    for (server, upstream_session) in servers.iter().zip(sessions) {
        assert_eq!(deletes_for(server, upstream_session).await, 1);
    }
}

/// A mock upstream that mints `upstream_session` on every POST and answers its
/// session `DELETE` with 200 after `delete_delay`. wiremock delays are async,
/// so a long one holds only that response, never the mock server.
async fn start_delayed_session_delete_server(
    upstream_session: &str,
    delete_delay: std::time::Duration,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", upstream_session)
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "upstream",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "delayed-session-delete", "version": "1" },
                        "tools": [{ "name": "create_pr", "inputSchema": { "type": "object" } }]
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_delay(delete_delay))
        .mount(&server)
        .await;
    server
}

/// EDGE-PL-2: a client that aborts mid-teardown still has the teardown's
/// wall-clock wait counted as external I/O. One upstream `DELETE` finishes at
/// once while the other is still held when the request future is dropped; the
/// credit must not depend on the whole batch completing.
#[tokio::test]
async fn cancelled_session_delete_still_counts_its_teardown_wait() {
    let sessions = ["prompt-delete", "held-delete"];
    let servers = [
        start_delayed_session_delete_server(sessions[0], std::time::Duration::ZERO).await,
        start_delayed_session_delete_server(sessions[1], std::time::Duration::from_secs(30)).await,
    ];
    let plugin = create_plugin("mcp_gateway", &gated_servers_tools_config(&servers))
        .unwrap()
        .unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1135).await;

    let mut ctx = create_test_context();
    ctx.method = "DELETE".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::from([("mcp-session-id".to_string(), session_id)]);
    let started = std::time::Instant::now();
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        plugin.before_proxy(&mut ctx, &mut headers),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(cancelled.is_err(), "the request is dropped mid-teardown");

    assert_eq!(
        deletes_for(&servers[0], sessions[0]).await,
        1,
        "the prompt upstream DELETE completed before the abort"
    );
    let recorded = std::time::Duration::from_nanos(ctx.plugin_http_call_ns.load(Ordering::Relaxed));
    assert!(
        recorded > std::time::Duration::ZERO,
        "a dropped teardown batch still credits its wait"
    );
    assert!(
        recorded <= elapsed,
        "the credit is the batch's wall-clock wait: {recorded:?} of external I/O in {elapsed:?}"
    );
}

/// EDGE-PL-2: one session's upstream `DELETE`s share a fan-out bounded at 8:
/// with 10 upstreams the bound is reached and never exceeded.
#[tokio::test]
async fn one_sessions_teardown_never_exceeds_eight_in_flight() {
    const SERVERS: usize = 10;
    const BOUND: usize = 8;
    let gate = DeleteGate::new(BOUND);
    let mut servers = Vec::with_capacity(SERVERS);
    for index in 0..SERVERS {
        servers
            .push(start_gated_session_delete_server(&format!("bounded-{index}"), 200, &gate).await);
    }
    let plugin = create_plugin("mcp_gateway", &gated_servers_tools_config(&servers))
        .unwrap()
        .unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1140).await;

    let mut ctx = create_test_context();
    ctx.method = "DELETE".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::from([("mcp-session-id".to_string(), session_id)]);
    let (status, _, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(gate.met(), "the per-session fan-out must reach its bound");
    assert_eq!(
        gate.max_in_flight(),
        BOUND,
        "never more than {BOUND} of one session's upstream DELETEs in flight"
    );
    for (index, server) in servers.iter().enumerate() {
        assert_eq!(
            deletes_for(server, &format!("bounded-{index}")).await,
            1,
            "server {index}: the upstream session is deleted once"
        );
    }
}

#[tokio::test]
async fn aggregate_tool_call_rejects_invalid_arguments_as_json_rpc_error() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    list_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let _ = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": {}
        }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], 4);
    assert_eq!(body["error"]["code"], -32602);
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("fail")
    );
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn aggregate_initialize_notification_is_accepted_without_minting_session() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    // `initialize` without a JSON-RPC id is a notification: it must be accepted
    // with 202/no body and must not mint a synthetic session.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_raw(result);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert!(!response_headers.contains_key("mcp-session-id"));
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("synthetic_response")
    );
}

#[tokio::test]
async fn aggregate_routing_strips_synthetic_downstream_session_id_from_upstream() {
    let server = start_mcp_stateless_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    // Passthrough upstream init => the gateway never holds an upstream session
    // id, so the synthetic downstream id must be stripped rather than forwarded.
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 40).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "github.stateless_tool",
            "arguments": {}
        }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.route_override_backend_scheme, Some(BackendScheme::Http));
    assert_eq!(
        headers.get("mcp-session-id"),
        None,
        "synthetic downstream session id must not leak to a passthrough upstream"
    );
}

#[tokio::test]
async fn aggregate_routing_strips_client_supplied_upstream_session_header() {
    let server = start_mcp_stateless_tools_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    // Distinct downstream/upstream header names so a client can attempt to inject
    // the gateway-owned upstream header directly.
    config["sessions"] = json!({
        "initialize_upstreams": "passthrough",
        "downstream_session_header": "mcp-session-id",
        "upstream_session_header": "mcp-upstream-session"
    });
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 50).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 51,
        "method": "tools/call",
        "params": { "name": "github.stateless_tool", "arguments": {} }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    headers.insert(
        "mcp-upstream-session".to_string(),
        "forged-upstream".to_string(),
    );

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    // The synthetic downstream id and the client-forged upstream id must both be
    // stripped; a passthrough upstream has no mediated session id to re-add.
    assert_eq!(headers.get("mcp-session-id"), None);
    assert_eq!(headers.get("mcp-upstream-session"), None);
}

#[tokio::test]
async fn aggregate_notification_form_request_methods_are_accepted_without_side_effects() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    // A `tools/list` carrying no JSON-RPC id is a notification: it must be
    // accepted with 202/no body and must not require a session or refresh the
    // upstream catalog.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_raw(result);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("synthetic_response")
    );
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "notification-form tools/list must not refresh the upstream catalog"
    );
}

#[tokio::test]
async fn aggregate_notification_form_request_with_unknown_session_is_accepted() {
    // Unreachable upstream: a notification must short-circuit before any session
    // validation or routing, so no network call happens.
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    // tools/list with no id and a session header that was never created. The
    // notification guard must run before session validation, so this is accepted
    // with 202 instead of rejected as session-not-found (404).
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "tools/list",
        "params": {}
    }));
    headers.insert(
        "mcp-session-id".to_string(),
        "never-initialized".to_string(),
    );

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_raw(result);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("synthetic_response")
    );
}

#[tokio::test]
async fn aggregate_missing_session_header_returns_400() {
    // Unreachable upstream is fine: the missing-session check fires before any
    // upstream call.
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    // A request method (has an id) but no Mcp-Session-Id header.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/list",
        "params": {}
    }));

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    // 400 (missing) is distinct from 404 (terminated/unknown) and the message
    // reflects the real cause rather than blaming the upstream.
    assert_eq!(status, 400);
    assert_eq!(body["id"], 5);
    assert_eq!(body["error"]["code"], -32600);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Missing"),
        "message should name the missing session header: {body}"
    );
}

async fn start_mcp_collision_survivor_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/one"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one",
            "result": {
                "tools": [
                    { "name": "b.c", "inputSchema": { "type": "object" } },
                    { "name": "unique", "inputSchema": { "type": "object" } }
                ]
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/two"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "two",
            "result": {
                "tools": [
                    { "name": "c", "inputSchema": { "type": "object" } }
                ]
            }
        })))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn aggregate_tools_list_skips_collision_keeps_other_tools() {
    let server = start_mcp_collision_survivor_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &json!({
            "enabled": true,
            "mode": "aggregate_router",
            "endpoint": {"path": "/mcp"},
            "sessions": {"initialize_upstreams": "passthrough"},
            "discovery": {
                "aggregate_tools": true,
                "aggregate_resources": false,
                "aggregate_prompts": false,
                "namespace_separator": ".",
                "on_new_tool": "allow"
            },
            "servers": {
                "one": {
                    "upstream_url": format!("{}/one", server.uri()),
                    "namespace": "a",
                    "enabled": true,
                    "expose_tools": true,
                    "expose_resources": false,
                    "expose_prompts": false
                },
                "two": {
                    "upstream_url": format!("{}/two", server.uri()),
                    "namespace": "a.b",
                    "enabled": true,
                    "expose_tools": true,
                    "expose_resources": false,
                    "expose_prompts": false
                }
            },
            "policy": {"default_action": "allow"}
        }),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    // "a.b.c" collides (server one's "b.c" vs server two's "c") and is dropped
    // from both; the non-colliding "a.unique" survives — one bad name no longer
    // takes down the whole catalog.
    let names = aggregate_tool_names(&plugin, &session_id, 60).await;
    assert_eq!(names, vec!["a.unique"]);
}

#[tokio::test]
async fn aggregate_schema_changed_configured_tool_stays_hidden_until_reconfigured() {
    let server = start_mcp_schema_change_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["discovery"]["on_schema_change"] = json!("hide_until_configured");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    // Explicit per-tool allow — the case the prior retention check missed (it only
    // preserved the hidden state for tools that were NOT explicitly configured).
    config["policy"] = json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 70).await,
        vec!["github.create_pr"]
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        aggregate_tool_names(&plugin, &session_id, 71)
            .await
            .is_empty(),
        "schema change should hide the explicitly-configured tool"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        aggregate_tool_names(&plugin, &session_id, 72)
            .await
            .is_empty(),
        "explicitly-configured tool must stay hidden after the schema-changed baseline, not re-enable"
    );
}

#[tokio::test]
async fn aggregate_routed_call_forwards_upstream_negotiated_protocol_version() {
    let server = start_mcp_negotiated_protocol_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["endpoint"]["protocol_versions"] = json!(["2025-11-25", "2025-06-18"]);
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({"default_action": "allow"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    // Downstream session negotiates 2025-11-25 (the initialize helper's version).
    let session_id = initialize(&plugin).await;
    // Discovery initializes the upstream, which negotiates 2025-06-18.
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 80).await,
        vec!["github.versioned_tool"]
    );

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 81,
        "method": "tools/call",
        "params": { "name": "github.versioned_tool", "arguments": {} }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    // Client sends the downstream-negotiated version; the gateway must replace it
    // with the upstream-negotiated one on the routed call.
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        headers.get("mcp-protocol-version").map(String::as_str),
        Some("2025-06-18")
    );
}

/// Catch-all upstream serving one tool and empty prompt/resource/template
/// families; the shared body doubles as an initialize/notification response.
async fn start_mcp_single_tool_server(tool_name: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "upstream",
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "serverInfo": { "name": "single-tool", "version": "1" },
                "tools": [
                    { "name": tool_name, "inputSchema": { "type": "object" } }
                ],
                "prompts": [],
                "resources": [],
                "resourceTemplates": []
            }
        })))
        .mount(&server)
        .await;
    server
}

fn multi_server_tools_config(github_url: &str, flaky_url: &str) -> Value {
    json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_tools": true,
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "namespace_separator": ".",
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow"
        },
        "policy": { "default_action": "allow" },
        "servers": {
            "github": {
                "upstream_url": github_url,
                "namespace": "github",
                "enabled": true,
                "expose_tools": true
            },
            "flaky": {
                "upstream_url": flaky_url,
                "namespace": "flaky",
                "enabled": true,
                "expose_tools": true
            }
        }
    })
}

async fn tools_list_with_metadata(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    request_id: i64,
) -> (u16, Value, ferrum_edge::plugins::RequestContext) {
    aggregate_request_with_metadata(plugin, session_id, request_id, "tools/list", json!({})).await
}

async fn aggregate_request_with_metadata(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    request_id: i64,
    method_name: &str,
    params: Value,
) -> (u16, Value, ferrum_edge::plugins::RequestContext) {
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method_name,
        "params": params
    }));
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    (status, body, ctx)
}

fn sorted_tool_names(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list result missing tools array: {body}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

fn sorted_prompt_names(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body["result"]["prompts"]
        .as_array()
        .unwrap_or_else(|| panic!("prompts/list result missing prompts array: {body}"))
        .iter()
        .map(|prompt| prompt["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

fn sorted_resource_uris(body: &Value) -> Vec<String> {
    let mut uris: Vec<String> = body["result"]["resources"]
        .as_array()
        .unwrap_or_else(|| panic!("resources/list result missing resources array: {body}"))
        .iter()
        .map(|resource| resource["uri"].as_str().unwrap().to_string())
        .collect();
    uris.sort();
    uris
}

fn collision_family_config(
    one_url: &str,
    two_url: &str,
    aggregate_tools: bool,
    aggregate_prompts: bool,
    aggregate_resources: bool,
) -> Value {
    json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_tools": aggregate_tools,
            "aggregate_prompts": aggregate_prompts,
            "aggregate_resources": aggregate_resources,
            "namespace_separator": ".",
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow"
        },
        "policy": { "default_action": "allow" },
        "servers": {
            "one": {
                "upstream_url": one_url,
                "namespace": "a",
                "enabled": true,
                "expose_tools": aggregate_tools,
                "expose_prompts": aggregate_prompts,
                "expose_resources": aggregate_resources
            },
            "two": {
                "upstream_url": two_url,
                "namespace": "a.b",
                "enabled": true,
                "expose_tools": aggregate_tools,
                "expose_prompts": aggregate_prompts,
                "expose_resources": aggregate_resources
            }
        }
    })
}

fn single_server_family_config(
    upstream_url: &str,
    aggregate_tools: bool,
    aggregate_prompts: bool,
    aggregate_resources: bool,
) -> Value {
    json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_tools": aggregate_tools,
            "aggregate_prompts": aggregate_prompts,
            "aggregate_resources": aggregate_resources,
            "namespace_separator": ".",
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow"
        },
        "policy": { "default_action": "allow" },
        "servers": {
            "github": {
                "upstream_url": upstream_url,
                "namespace": "github",
                "enabled": true,
                "expose_tools": aggregate_tools,
                "expose_prompts": aggregate_prompts,
                "expose_resources": aggregate_resources
            }
        }
    })
}

#[tokio::test]
async fn aggregate_tools_family_outage_keeps_prompts_healthy_and_recovers_on_ttl() {
    let server = MockServer::start().await;
    let tool_requests = Arc::new(AtomicUsize::new(0));
    let tool_counter = Arc::clone(&tool_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            if tool_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "tools",
                    "result": {"tools": [
                        {"name": "recovered_tool", "inputSchema": {"type": "object"}}
                    ]}
                }))
            }
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "prompts",
            "result": {"prompts": [{"name": "healthy_prompt"}]}
        })))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, true, false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (status, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 101).await;
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32006);
    assert!(body["result"].is_null());
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:tools")
    );

    let (_, body, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 102, "prompts/list", json!({})).await;
    assert_eq!(
        body["result"]["prompts"][0]["name"],
        "github.healthy_prompt"
    );

    // The failed family is cached as unavailable, not healthy-and-empty, and
    // does not hammer the upstream again before the normal refresh window.
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 103).await;
    assert_eq!(body["error"]["code"], -32006);
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        104,
        "tools/call",
        json!({"name": "github.missing", "arguments": {}}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);
    assert_eq!(tool_requests.load(Ordering::SeqCst), 1);

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 105).await;
    assert_eq!(sorted_tool_names(&body), vec!["github.recovered_tool"]);
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));
    assert_eq!(tool_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn aggregate_total_catalog_outage_is_negative_cached() {
    let server = MockServer::start().await;
    let tool_requests = Arc::new(AtomicUsize::new(0));
    let tool_counter = Arc::clone(&tool_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            tool_counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(500)
        })
        .mount(&server)
        .await;
    let mut config =
        single_server_family_config(&format!("{}/mcp", server.uri()), true, false, false);
    // This test proves suppression inside the refresh window. Give the window
    // ample scheduler headroom so a loaded hosted runner cannot accidentally
    // turn an "immediate" second request into an expiry test; the neighboring
    // recovery test owns the separate after-TTL behavior.
    config["discovery"]["cache_ttl_seconds"] = json!(300);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, first, _) = tools_list_with_metadata(&plugin, &session_id, 106).await;
    assert_eq!(first["error"]["code"], -32006);
    for request_id in 107..=109 {
        let (_, cached, _) = tools_list_with_metadata(&plugin, &session_id, request_id).await;
        assert_eq!(cached["error"]["code"], -32006);
    }
    assert_eq!(tool_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn aggregate_prompts_family_outage_keeps_tools_healthy() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {"tools": [
                {"name": "healthy_tool", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, true, false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, body, ctx) =
        aggregate_request_with_metadata(&plugin, &session_id, 105, "prompts/list", json!({})).await;
    assert_eq!(body["error"]["code"], -32006);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:prompts")
    );

    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 106).await;
    assert_eq!(sorted_tool_names(&body), vec!["github.healthy_tool"]);

    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        107,
        "prompts/get",
        json!({"name": "github.missing"}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);
}

#[tokio::test]
async fn aggregate_resources_family_outage_keeps_tools_and_templates_healthy() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {"tools": [
                {"name": "healthy_tool", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "templates",
            "result": {"resourceTemplates": [
                {"uriTemplate": "file:///{path}", "name": "Healthy template"}
            ]}
        })))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, false, true);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, body, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 108, "resources/list", json!({}))
            .await;
    assert_eq!(body["error"]["code"], -32006);

    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 109).await;
    assert_eq!(sorted_tool_names(&body), vec!["github.healthy_tool"]);

    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        110,
        "resources/templates/list",
        json!({}),
    )
    .await;
    let public_uri = body["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .expect("healthy template family must remain listable")
        .replace("{path}", "README.md");
    assert!(matches!(
        route_resource_uri(&plugin, &session_id, 111, &public_uri).await,
        PluginResult::Continue
    ));

    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        112,
        "resources/read",
        json!({"uri": "mcp://github/missing"}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);
}

#[tokio::test]
async fn aggregate_resource_templates_distinguish_never_loaded_from_last_good_empty() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {"tools": [
                {"name": "healthy_tool", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "resources",
            "result": {"resources": []}
        })))
        .mount(&server)
        .await;
    let template_requests = Arc::new(AtomicUsize::new(0));
    let template_counter = Arc::clone(&template_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(move |_: &wiremock::Request| {
            match template_counter.fetch_add(1, Ordering::SeqCst) {
                0 | 2 => ResponseTemplate::new(500),
                1 => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "templates-empty",
                    "result": {"resourceTemplates": []}
                })),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "templates-recovered",
                    "result": {"resourceTemplates": [
                        {"uriTemplate": "file:///{path}", "name": "Recovered"}
                    ]}
                })),
            }
        })
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, false, true);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // No successful template list exists yet, so the initial complete failure
    // is unavailable rather than a successful empty catalog.
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        113,
        "resources/templates/list",
        json!({}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);

    // Another family remains isolated and usable during that outage.
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 114).await;
    assert_eq!(sorted_tool_names(&body), vec!["github.healthy_tool"]);

    // A successful empty list establishes last-good state. A later failure
    // serves that empty result stale instead of reverting to unavailable.
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        115,
        "resources/templates/list",
        json!({}),
    )
    .await;
    assert_eq!(body["result"]["resourceTemplates"], json!([]));
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        116,
        "resources/templates/list",
        json!({}),
    )
    .await;
    assert_eq!(body["result"]["resourceTemplates"], json!([]));
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:resource_templates")
    );

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        117,
        "resources/templates/list",
        json!({}),
    )
    .await;
    assert_eq!(
        body["result"]["resourceTemplates"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));
    assert_eq!(template_requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn aggregate_partial_upstream_transport_failure_keeps_healthy_upstreams_usable() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    // Nothing listens on discard port 9: every list request to this upstream
    // fails at the transport layer (connection refused).
    config["servers"]["jira"] = json!({
        "upstream_url": "http://127.0.0.1:9/mcp",
        "namespace": "jira",
        "enabled": true,
        "expose_tools": true,
        "expose_resources": true,
        "expose_prompts": true
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (status, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 90).await;
    assert_eq!(status, 200);
    assert!(
        body["error"].is_null(),
        "healthy tools must not 32006: {body}"
    );
    assert_eq!(sorted_tool_names(&body), vec!["github.create_pr"]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("jira:prompts,jira:resources,jira:tools")
    );

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "prompts/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(body["result"]["prompts"][0]["name"], "github.code_review");

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 92,
        "method": "resources/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(
        body["result"]["resources"].as_array().map(Vec::len),
        Some(1)
    );

    // The healthy upstream's tool stays callable during the outage.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 93,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn aggregate_partial_upstream_non_2xx_failure_keeps_healthy_upstreams_usable() {
    let server = start_mcp_catalog_server().await;
    let failing = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&failing)
        .await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["servers"]["flaky"] = json!({
        "upstream_url": format!("{}/mcp", failing.uri()),
        "namespace": "flaky",
        "enabled": true,
        "expose_tools": true
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (status, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 94).await;
    assert_eq!(status, 200);
    assert!(
        body["error"].is_null(),
        "healthy tools must not 32006: {body}"
    );
    assert_eq!(sorted_tool_names(&body), vec!["github.create_pr"]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("flaky:tools")
    );
}

#[tokio::test]
async fn aggregate_partial_upstream_json_rpc_list_failure_keeps_healthy_upstreams_usable() {
    let server = start_mcp_catalog_server().await;
    let failing = start_mcp_error_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["servers"]["flaky"] = json!({
        "upstream_url": format!("{}/mcp", failing.uri()),
        "namespace": "flaky",
        "enabled": true,
        "expose_tools": true
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (status, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 95).await;
    assert_eq!(status, 200);
    assert!(
        body["error"].is_null(),
        "healthy tools must not 32006: {body}"
    );
    assert_eq!(sorted_tool_names(&body), vec!["github.create_pr"]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("flaky:tools")
    );
    // The failure was at the JSON-RPC layer: the upstream did answer tools/list.
    let requests = failing.received_requests().await.unwrap();
    assert!(requests.iter().any(|request| {
        request
            .body_json::<Value>()
            .ok()
            .and_then(|body| {
                body.get("method")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("tools/list")
    }));
}

#[tokio::test]
async fn aggregate_failed_upstream_serves_last_good_entries_stale_and_recovers() {
    let github = start_mcp_single_tool_server("steady_tool").await;
    let flaky = MockServer::start().await;
    let list_requests = Arc::new(AtomicUsize::new(0));
    let response_counter = Arc::clone(&list_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            match response_counter.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": "tools", "result": {"tools": [
                        {"name": "flaky_tool", "inputSchema": {"type": "object"}}
                    ]}
                })),
                1 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": "tools", "result": {"tools": [
                        {"name": "replacement_tool", "inputSchema": {"type": "object"}}
                    ]}
                })),
            }
        })
        .mount(&flaky)
        .await;
    let config = multi_server_tools_config(
        &format!("{}/mcp", github.uri()),
        &format!("{}/mcp", flaky.uri()),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 96).await;
    assert_eq!(
        sorted_tool_names(&body),
        vec!["flaky.flaky_tool", "github.steady_tool"]
    );
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));

    // Outage: the failed upstream's last-good tool is served stale alongside
    // the healthy upstream's fresh entries and the degraded state is emitted.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 97).await;
    assert_eq!(
        sorted_tool_names(&body),
        vec!["flaky.flaky_tool", "github.steady_tool"]
    );
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("flaky:tools")
    );

    // Recovery: a successful refresh replaces the stale entries and clears the
    // degraded state.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 98).await;
    assert_eq!(
        sorted_tool_names(&body),
        vec!["flaky.replacement_tool", "github.steady_tool"]
    );
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));
    assert_eq!(list_requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn aggregate_serves_full_catalog_stale_when_all_upstreams_fail() {
    let flaky = MockServer::start().await;
    let list_requests = Arc::new(AtomicUsize::new(0));
    let response_counter = Arc::clone(&list_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            if response_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": "tools", "result": {"tools": [
                        {"name": "only_tool", "inputSchema": {"type": "object"}}
                    ]}
                }))
            } else {
                ResponseTemplate::new(500)
            }
        })
        .mount(&flaky)
        .await;
    let mut config = multi_server_tools_config(
        &format!("{}/mcp", flaky.uri()),
        &format!("{}/mcp", flaky.uri()),
    );
    config["servers"]["flaky"]["enabled"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 99).await;
    assert_eq!(sorted_tool_names(&body), vec!["github.only_tool"]);

    // With last-good entries available, a refresh where every upstream fails
    // serves the previous catalog stale instead of erasing it with -32006.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (status, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 100).await;
    assert_eq!(status, 200);
    assert_eq!(sorted_tool_names(&body), vec!["github.only_tool"]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:tools")
    );
}

#[tokio::test]
async fn aggregate_name_collision_tombstones_survive_partial_failure() {
    let one = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one-tools",
            "result": {"tools": [
                {"name": "b.c", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&one)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one-prompts",
            "result": {"prompts": [{"name": "b.c"}]}
        })))
        .mount(&one)
        .await;

    let two = MockServer::start().await;
    let tool_requests = Arc::new(AtomicUsize::new(0));
    let tool_counter = Arc::clone(&tool_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            match tool_counter.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-tools-collision",
                    "result": {"tools": [
                        {"name": "c", "inputSchema": {"type": "object"}}
                    ]}
                })),
                1 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-tools-cleared",
                    "result": {"tools": []}
                })),
            }
        })
        .mount(&two)
        .await;
    let prompt_requests = Arc::new(AtomicUsize::new(0));
    let prompt_counter = Arc::clone(&prompt_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(move |_: &wiremock::Request| {
            match prompt_counter.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-prompts-collision",
                    "result": {"prompts": [{"name": "c"}]}
                })),
                1 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-prompts-cleared",
                    "result": {"prompts": []}
                })),
            }
        })
        .mount(&two)
        .await;

    let config = collision_family_config(
        &format!("{}/mcp", one.uri()),
        &format!("{}/mcp", two.uri()),
        true,
        true,
        false,
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 118).await;
    assert_eq!(sorted_tool_names(&body), Vec::<String>::new());
    let (_, body, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 119, "prompts/list", json!({})).await;
    assert_eq!(sorted_prompt_names(&body), Vec::<String>::new());

    // Both names were collision-suppressed and therefore absent from the old
    // published maps. When server two fails, its healthy peer must not become
    // the temporary winner for either catalog family.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 120).await;
    assert_eq!(sorted_tool_names(&body), Vec::<String>::new());
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("two:prompts,two:tools")
    );
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        121,
        "tools/call",
        json!({"name": "a.b.c", "arguments": {}}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32003);
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        122,
        "prompts/get",
        json!({"name": "a.b.c"}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32008);

    // Only a fully successful family refresh can clear the tombstones. Server
    // two now authoritatively reports empty lists, so server one's entries are
    // safe to publish and route again.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) =
        aggregate_request_with_metadata(&plugin, &session_id, 123, "prompts/list", json!({})).await;
    assert_eq!(sorted_prompt_names(&body), vec!["a.b.c"]);
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 124).await;
    assert_eq!(sorted_tool_names(&body), vec!["a.b.c"]);
    assert_eq!(tool_requests.load(Ordering::SeqCst), 3);
    assert_eq!(prompt_requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn aggregate_collision_tombstones_use_all_server_list_bound() {
    let generation = Arc::new(AtomicUsize::new(0));

    let one = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one-tools",
            "result": {"tools": [
                {"name": "z.c", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&one)
        .await;

    let two = MockServer::start().await;
    let two_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            if two_generation.load(Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-tools",
                    "result": {"tools": [
                        {"name": "c", "inputSchema": {"type": "object"}}
                    ]}
                }))
            } else {
                ResponseTemplate::new(500)
            }
        })
        .mount(&two)
        .await;

    let three = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "three-tools",
            "result": {"tools": [
                {"name": "a.c", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&three)
        .await;

    let four = MockServer::start().await;
    let four_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            if four_generation.load(Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "four-tools",
                    "result": {"tools": [
                        {"name": "c", "inputSchema": {"type": "object"}}
                    ]}
                }))
            } else {
                ResponseTemplate::new(500)
            }
        })
        .mount(&four)
        .await;

    let config = json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
        "sessions": {"initialize_upstreams": "passthrough"},
        "discovery": {
            "aggregate_tools": true,
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "namespace_separator": ".",
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow"
        },
        "policy": {"default_action": "allow"},
        "validation": {"max_catalog_items_per_list": 1},
        "servers": {
            "one": {
                "upstream_url": format!("{}/mcp", one.uri()),
                "namespace": "root",
                "enabled": true,
                "expose_tools": true
            },
            "two": {
                "upstream_url": format!("{}/mcp", two.uri()),
                "namespace": "root.z",
                "enabled": true,
                "expose_tools": true
            },
            "three": {
                "upstream_url": format!("{}/mcp", three.uri()),
                "namespace": "other",
                "enabled": true,
                "expose_tools": true
            },
            "four": {
                "upstream_url": format!("{}/mcp", four.uri()),
                "namespace": "other.a",
                "enabled": true,
                "expose_tools": true
            }
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // Two current-cycle collisions exceed one server's list limit, but not the
    // four-server aggregate bound. Neither may be selected away by lexical
    // order while all four lists are authoritative.
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 130).await;
    assert_eq!(sorted_tool_names(&body), Vec::<String>::new());

    // The second member of each collision now fails. Both historical keys must
    // remain suppressed; capping at one and retaining the lexical first would
    // incorrectly republish root.z.c from the healthy server. Mock behavior is
    // generation-controlled, so an extra TTL refresh between list and call
    // assertions can only replay this same degraded state.
    generation.store(1, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 131).await;
    assert_eq!(sorted_tool_names(&body), Vec::<String>::new());
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("four:tools,two:tools")
    );
    for (request_id, public_name) in [(132, "other.a.c"), (133, "root.z.c")] {
        let (_, body, _) = aggregate_request_with_metadata(
            &plugin,
            &session_id,
            request_id,
            "tools/call",
            json!({"name": public_name, "arguments": {}}),
        )
        .await;
        assert_eq!(body["error"]["code"], -32003);
    }
}

#[tokio::test]
async fn aggregate_collision_tombstone_overflow_fails_closed_until_authoritative_refresh() {
    let generation = Arc::new(AtomicUsize::new(0));

    let one = MockServer::start().await;
    let one_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            let refresh_generation = one_generation.load(Ordering::SeqCst);
            let name = match refresh_generation {
                0..=3 => format!("b.collision_{refresh_generation}"),
                4 => "b.collision_0".to_string(),
                _ => "safe".to_string(),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "one-tools",
                "result": {"tools": [
                    {"name": name, "inputSchema": {"type": "object"}}
                ]}
            }))
        })
        .mount(&one)
        .await;

    let two = MockServer::start().await;
    let two_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            let refresh_generation = two_generation.load(Ordering::SeqCst);
            let tools = if refresh_generation < 4 {
                json!([{
                    "name": format!("collision_{refresh_generation}"),
                    "inputSchema": {"type": "object"}
                }])
            } else {
                json!([])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "two-tools",
                "result": {"tools": tools}
            }))
        })
        .mount(&two)
        .await;

    let guard = MockServer::start().await;
    let guard_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            if guard_generation.load(Ordering::SeqCst) <= 4 {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "guard-tools",
                    "result": {"tools": []}
                }))
            }
        })
        .mount(&guard)
        .await;

    let config = json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
        "sessions": {"initialize_upstreams": "passthrough"},
        "discovery": {
            "aggregate_tools": true,
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "namespace_separator": ".",
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow"
        },
        "policy": {"default_action": "allow"},
        "validation": {"max_catalog_items_per_list": 1},
        "servers": {
            "one": {
                "upstream_url": format!("{}/mcp", one.uri()),
                "namespace": "a",
                "enabled": true,
                "expose_tools": true
            },
            "two": {
                "upstream_url": format!("{}/mcp", two.uri()),
                "namespace": "a.b",
                "enabled": true,
                "expose_tools": true
            },
            "guard": {
                "upstream_url": format!("{}/mcp", guard.uri()),
                "namespace": "guard",
                "enabled": true,
                "expose_tools": true
            }
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // Three attempted lists with a one-item per-list limit permit exactly
    // three retained collision keys. Repeated degraded refreshes reach that
    // cap without selecting between current and historical collisions. Each
    // mock response depends on the explicit generation rather than request
    // count, so scheduler stalls cannot advance the scenario unexpectedly.
    for (request_id, refresh_generation) in [(134, 0), (135, 1), (136, 2)] {
        if refresh_generation != 0 {
            generation.store(refresh_generation, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        }
        let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, request_id).await;
        assert_eq!(sorted_tool_names(&body), Vec::<String>::new());
        assert_eq!(
            ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
            Some("guard:tools")
        );
    }
    for (request_id, public_name) in [(137, "a.b.collision_0"), (138, "a.b.collision_2")] {
        let (_, body, _) = aggregate_request_with_metadata(
            &plugin,
            &session_id,
            request_id,
            "tools/call",
            json!({"name": public_name, "arguments": {}}),
        )
        .await;
        assert_eq!(body["error"]["code"], -32003);
    }

    // The fourth distinct degraded collision exceeds the aggregate bound. No
    // lexical/current/history subset is retained: the entire tools family is
    // unavailable, so neither list nor route lookup can resurrect a winner.
    generation.store(3, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 139).await;
    assert_eq!(body["error"]["code"], -32006);
    assert_eq!(body["error"]["data"]["gateway"], "mcp_gateway");
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        140,
        "tools/call",
        json!({"name": "a.b.collision_3", "arguments": {}}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);

    // On another degraded refresh, one upstream replays a previously
    // suppressed name while the guard remains unavailable. The sticky
    // overflow bit must keep both discovery and dispatch failed closed.
    generation.store(4, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, _) = tools_list_with_metadata(&plugin, &session_id, 141).await;
    assert_eq!(body["error"]["code"], -32006);
    assert_eq!(body["error"]["data"]["gateway"], "mcp_gateway");
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        142,
        "tools/call",
        json!({"name": "a.b.collision_0", "arguments": {}}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32006);

    // A fully authoritative refresh can discard the uncertain history and
    // publish only the current, non-colliding catalog.
    generation.store(5, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) = tools_list_with_metadata(&plugin, &session_id, 143).await;
    assert_eq!(sorted_tool_names(&body), vec!["a.safe"]);
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 144,
        "method": "tools/call",
        "params": {"name": "a.safe", "arguments": {}}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn aggregate_resource_collision_tombstone_requires_authoritative_refresh() {
    let one = MockServer::start().await;
    let one_resource_requests = Arc::new(AtomicUsize::new(0));
    let one_resource_counter = Arc::clone(&one_resource_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(move |_: &wiremock::Request| {
            match one_resource_counter.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "one-resources-collision",
                    "result": {"resources": [
                        {"uri": "file:///shared", "name": "First"},
                        {"uri": "file:///shared", "name": "Duplicate"}
                    ]}
                })),
                1 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "one-resources-single",
                    "result": {"resources": [
                        {"uri": "file:///shared", "name": "Resolved"}
                    ]}
                })),
            }
        })
        .mount(&one)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "one-templates",
            "result": {"resourceTemplates": []}
        })))
        .mount(&one)
        .await;

    let two = MockServer::start().await;
    let two_resource_requests = Arc::new(AtomicUsize::new(0));
    let two_resource_counter = Arc::clone(&two_resource_requests);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(move |_: &wiremock::Request| {
            match two_resource_counter.fetch_add(1, Ordering::SeqCst) {
                2 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "two-resources",
                    "result": {"resources": [
                        {"uri": "file:///other", "name": "Other"}
                    ]}
                })),
            }
        })
        .mount(&two)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "two-templates",
            "result": {"resourceTemplates": []}
        })))
        .mount(&two)
        .await;

    let config = collision_family_config(
        &format!("{}/mcp", one.uri()),
        &format!("{}/mcp", two.uri()),
        false,
        false,
        true,
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let other_uri = "mcp://two/file%3A%2F%2F%2Fother";
    let shared_uri = "mcp://one/file%3A%2F%2F%2Fshared";

    let (_, body, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 125, "resources/list", json!({}))
            .await;
    assert_eq!(sorted_resource_uris(&body), vec![other_uri]);

    // The colliding server fails while the other server succeeds. The old
    // resource tombstone must survive even though its entries are absent from
    // the published map.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) =
        aggregate_request_with_metadata(&plugin, &session_id, 126, "resources/list", json!({}))
            .await;
    assert_eq!(sorted_resource_uris(&body), vec![other_uri]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("one:resources")
    );

    // On the next pass the former collision source succeeds with one entry,
    // but the peer fails. That partial refresh is still not authoritative, so
    // it cannot clear the prior tombstone or make the shared URI routable.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) =
        aggregate_request_with_metadata(&plugin, &session_id, 127, "resources/list", json!({}))
            .await;
    assert_eq!(sorted_resource_uris(&body), vec![other_uri]);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("two:resources")
    );
    let (_, body, _) = aggregate_request_with_metadata(
        &plugin,
        &session_id,
        128,
        "resources/read",
        json!({"uri": shared_uri}),
    )
    .await;
    assert_eq!(body["error"]["code"], -32007);

    // Both servers now list successfully, authoritatively proving that the
    // duplicate disappeared and allowing the formerly suppressed URI back.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, body, ctx) =
        aggregate_request_with_metadata(&plugin, &session_id, 129, "resources/list", json!({}))
            .await;
    assert_eq!(sorted_resource_uris(&body), vec![shared_uri, other_uri]);
    assert!(!ctx.metadata.contains_key("mcp.catalog_degraded"));
    assert_eq!(one_resource_requests.load(Ordering::SeqCst), 4);
    assert_eq!(two_resource_requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn aggregate_initialize_negotiates_unsupported_newer_version_to_supported() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-03-01",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert!(
        body["error"].is_null(),
        "negotiation must not error: {body}"
    );
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        ctx.metadata
            .get("mcp.protocol_version_negotiated")
            .map(String::as_str),
        Some("2025-11-25")
    );
    let session_id = response_headers
        .get("mcp-session-id")
        .expect("negotiated initialize must mint a session")
        .clone();

    // The session carries the negotiated version: post-initialize requests on
    // it succeed and the lazily initialized upstream receives it.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(sorted_tool_names(&body), vec!["github.create_pr"]);
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().any(|request| {
        request.body_json::<Value>().ok().is_some_and(|body| {
            body.get("method").and_then(Value::as_str) == Some("initialize")
                && body
                    .get("params")
                    .and_then(|params| params.get("protocolVersion"))
                    .and_then(Value::as_str)
                    == Some("2025-11-25")
        })
    }));

    // Post-initialize header validation stays fail-closed for the version the
    // client originally requested.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    headers.insert("mcp-protocol-version".to_string(), "2026-03-01".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 400);
    assert_eq!(body["error"]["message"], "Unsupported MCP protocol version");
}

#[tokio::test]
async fn aggregate_initialize_negotiates_unsupported_older_version_to_supported() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert!(
        body["error"].is_null(),
        "negotiation must not error: {body}"
    );
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
    assert!(response_headers.contains_key("mcp-session-id"));
}

#[tokio::test]
async fn aggregate_initialize_echoes_requested_supported_version() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["endpoint"]["protocol_versions"] = json!(["2025-11-25", "2025-06-18"]);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    // A supported requested version is echoed, not replaced by the preferred one.
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    assert!(!ctx.metadata.contains_key("mcp.protocol_version_negotiated"));
    assert!(response_headers.contains_key("mcp-session-id"));
}

/// Drive production `ai_tool_governor` then `mcp_gateway` in real priority order
/// on the same MCP `tools/call` context (#2260 composition acceptance).
///
/// Covers omitted `params.arguments` and explicit `arguments: {}` through both
/// layers for permissive object schemas and for schemas/required_args that need
/// a missing property. Provider-response non-normalization remains covered by
/// the direct governor unit test.
#[tokio::test]
async fn composed_governor_and_mcp_gateway_normalize_omitted_mcp_arguments() {
    const {
        assert!(
            priority::AI_TOOL_GOVERNOR < priority::MCP_GATEWAY,
            "composition must run ai_tool_governor before mcp_gateway"
        );
    }

    // --- Permissive object schema: omitted and {} accepted by both layers ---
    let server = start_mcp_zero_arg_tool_server().await;
    let mut mcp_config = aggregate_config(&format!("{}/mcp", server.uri()));
    mcp_config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    mcp_config["discovery"]["aggregate_resources"] = json!(false);
    mcp_config["discovery"]["aggregate_prompts"] = json!(false);
    mcp_config["discovery"]["on_new_tool"] = json!("allow");
    mcp_config["servers"]["github"]["expose_resources"] = json!(false);
    mcp_config["servers"]["github"]["expose_prompts"] = json!(false);
    mcp_config["policy"] = json!({"default_action": "allow"});
    let mcp = create_plugin("mcp_gateway", &mcp_config).unwrap().unwrap();
    assert_eq!(mcp.priority(), priority::MCP_GATEWAY);

    let governor = Arc::new(
        AiToolGovernor::new(
            &json!({
                "default_action": "deny",
                "tools": {
                    "github.ping_tool": {
                        "action": "allow",
                        "json_schema": {
                            "type": "object",
                            "additionalProperties": false
                        }
                    }
                },
                "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
            }),
            PluginHttpClient::default(),
        )
        .expect("permissive governor"),
    );
    assert_eq!(governor.priority(), priority::AI_TOOL_GOVERNOR);

    let session_id = initialize(&mcp).await;
    let _ = aggregate_tool_names(&mcp, &session_id, 28).await;

    for (request_id, params) in [
        (29i64, json!({ "name": "github.ping_tool" })),
        (
            30i64,
            json!({ "name": "github.ping_tool", "arguments": {} }),
        ),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": params
        }));
        headers.insert("mcp-session-id".to_string(), session_id.clone());

        let governor_result = governor.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(governor_result, PluginResult::Continue),
            "governor must accept permissive zero-arg form {request_id}: {governor_result:?}"
        );
        let mcp_result = mcp.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(mcp_result, PluginResult::Continue),
            "mcp_gateway must accept permissive zero-arg form {request_id}: {mcp_result:?}"
        );
        assert_eq!(
            ctx.metadata
                .get("mcp.schema_validation")
                .map(String::as_str),
            Some("pass"),
            "composed permissive call {request_id} must pass mcp schema validation"
        );
    }

    // --- Required property: both layers reject omitted and {} ---
    let required_governor = Arc::new(
        AiToolGovernor::new(
            &json!({
                "default_action": "deny",
                "tools": {
                    "github.ping_tool": {
                        "action": "allow",
                        "required_args": ["repo"],
                        "json_schema": {
                            "type": "object",
                            "required": ["repo"],
                            "additionalProperties": false,
                            "properties": { "repo": { "type": "string" } }
                        }
                    }
                },
                "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
            }),
            PluginHttpClient::default(),
        )
        .expect("required-args governor"),
    );

    for (request_id, params) in [
        (31i64, json!({ "name": "github.ping_tool" })),
        (
            32i64,
            json!({ "name": "github.ping_tool", "arguments": {} }),
        ),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": params
        }));
        headers.insert("mcp-session-id".to_string(), session_id.clone());

        let governor_result = required_governor.before_proxy(&mut ctx, &mut headers).await;
        let (status, _, _) = reject_raw(governor_result);
        assert_eq!(
            status, 403,
            "governor must reject missing required property for form {request_id}"
        );
        // Enforce-mode composition stops before mcp_gateway once the earlier
        // priority plugin rejects; parity for the gateway's required-schema
        // path is covered below with an allowlisted governor.
    }

    // Governor allows; mcp_gateway required inputSchema rejects both forms.
    let catalog = start_mcp_catalog_server().await;
    let mcp_required = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", catalog.uri())),
    )
    .unwrap()
    .unwrap();
    let allow_governor = Arc::new(
        AiToolGovernor::new(
            &json!({
                "default_action": "deny",
                "tools": {
                    "github.create_pr": { "action": "allow" }
                },
                "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
            }),
            PluginHttpClient::default(),
        )
        .expect("allow governor"),
    );
    let required_session = initialize(&mcp_required).await;
    let _ = aggregate_tool_names(&mcp_required, &required_session, 2).await;

    for (request_id, params) in [
        (4i64, json!({ "name": "github.create_pr" })),
        (5i64, json!({ "name": "github.create_pr", "arguments": {} })),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": params
        }));
        headers.insert("mcp-session-id".to_string(), required_session.clone());

        assert!(
            matches!(
                allow_governor.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ),
            "allowlisted governor must continue for form {request_id}"
        );
        let mcp_result = mcp_required.before_proxy(&mut ctx, &mut headers).await;
        let (status, body, _) = reject_json(mcp_result);
        assert_eq!(status, 200);
        assert_eq!(body["id"], request_id);
        assert_eq!(body["error"]["code"], -32602);
        assert_eq!(
            ctx.metadata
                .get("mcp.schema_validation")
                .map(String::as_str),
            Some("fail"),
            "composed required-schema call {request_id} must fail mcp validation"
        );
    }
}

/// Cross-plugin aggregate-router regression for #2259: governor policy keys stay
/// on the public namespaced tool identity across `mcp_gateway`'s trusted
/// public→upstream rewrite.
///
/// Drives real `ai_tool_governor` then `mcp_gateway` in priority order with
/// `default_action: deny`, only `github.create_pr` allowed, upstream name
/// `create_pr`, through before_proxy → transform → final-body recheck. Covers
/// both metadata-observability settings and fail-closed cases (unrelated name
/// change; argument policy still enforced on the rewritten body).
#[tokio::test]
async fn composed_governor_keeps_public_policy_name_across_aggregate_tool_rewrite() {
    const {
        assert!(
            priority::AI_TOOL_GOVERNOR < priority::MCP_GATEWAY,
            "composition must run ai_tool_governor before mcp_gateway"
        );
    }

    for emit_metadata in [true, false] {
        let server = start_mcp_catalog_server().await;
        let mut mcp_config = aggregate_config(&format!("{}/mcp", server.uri()));
        mcp_config["observability"] = json!({ "emit_metadata": emit_metadata });
        let mcp = create_plugin("mcp_gateway", &mcp_config).unwrap().unwrap();
        assert_eq!(mcp.priority(), priority::MCP_GATEWAY);

        let governor = Arc::new(
            AiToolGovernor::new(
                &json!({
                    "default_action": "deny",
                    "tools": {
                        "github.create_pr": {
                            "action": "allow",
                            "required_args": ["repo"]
                        }
                    },
                    "inspect": { "mcp_tool_calls": true, "response_tool_calls": false },
                    "observability": { "emit_metadata": emit_metadata }
                }),
                PluginHttpClient::default(),
            )
            .expect("governor with public-name allowlist"),
        );
        assert_eq!(governor.priority(), priority::AI_TOOL_GOVERNOR);

        let session_id = initialize(&mcp).await;
        let (mut list_ctx, mut list_headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }));
        list_headers.insert("mcp-session-id".to_string(), session_id.clone());
        let _ = mcp.before_proxy(&mut list_ctx, &mut list_headers).await;

        let public_body = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "github.create_pr",
                "arguments": { "repo": "payments-api" }
            }
        });
        let (mut ctx, mut headers) = mcp_ctx(public_body.clone());
        headers.insert("mcp-session-id".to_string(), session_id.clone());

        assert!(
            matches!(
                governor.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ),
            "initial governor pass must allow public name (emit_metadata={emit_metadata})"
        );
        assert!(
            matches!(
                mcp.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ),
            "mcp_gateway must route the allowlisted public tool (emit_metadata={emit_metadata})"
        );
        if emit_metadata {
            assert_eq!(
                ctx.metadata.get("mcp.public_tool_name").map(String::as_str),
                Some("github.create_pr")
            );
            assert_eq!(
                ctx.metadata
                    .get("mcp.upstream_tool_name")
                    .map(String::as_str),
                Some("create_pr")
            );
        } else {
            assert!(
                !ctx.metadata.contains_key("mcp.public_tool_name"),
                "observability.emit_metadata=false must not publish public tool metadata"
            );
            assert!(
                !ctx.metadata.contains_key("mcp.upstream_tool_name"),
                "observability.emit_metadata=false must not publish upstream tool metadata"
            );
        }

        let rewritten = mcp
            .transform_request_body_with_context(
                &mut ctx,
                serde_json::to_vec(&public_body).unwrap().as_slice(),
                Some("application/json"),
                &headers,
            )
            .await
            .expect("aggregate router must rewrite the public tool name");
        let rewritten_json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            rewritten_json["params"]["name"], "create_pr",
            "backend-visible name must be the upstream alias"
        );
        // Rewrite staging metadata is consumed by the transform; trust for the
        // governor recheck lives on the private request-context mapping.
        assert!(!ctx.metadata.contains_key("mcp.needs_request_rewrite"));
        assert!(!ctx.metadata.contains_key("mcp.rewrite.public_value"));
        assert!(!ctx.metadata.contains_key("mcp.rewrite.upstream_value"));

        assert!(
            matches!(
                governor
                    .on_final_request_body_with_context(&mut ctx, &headers, &rewritten)
                    .await,
                PluginResult::Continue
            ),
            "final governor recheck must allow under the public policy name after trusted rewrite (emit_metadata={emit_metadata})"
        );

        // Unrelated name change after the trusted rewrite must fail closed.
        let mut hijacked = rewritten_json.clone();
        hijacked["params"]["name"] = json!("create_pr_hijacked");
        let hijacked_bytes = serde_json::to_vec(&hijacked).unwrap();
        let (status, body, _) = reject_raw(
            governor
                .on_final_request_body_with_context(&mut ctx, &headers, &hijacked_bytes)
                .await,
        );
        assert_eq!(
            status, 403,
            "unrelated final name must deny under default_action=deny (emit_metadata={emit_metadata})"
        );
        assert!(
            body.contains("deny") || body.contains("ai_tool_governor"),
            "denial body should identify the governor decision: {body}"
        );

        // Final arguments are still re-evaluated under the public policy.
        let mut missing_repo = rewritten_json.clone();
        missing_repo["params"]["arguments"] = json!({});
        let missing_bytes = serde_json::to_vec(&missing_repo).unwrap();
        // Fresh request context so the prior denial metadata does not mask the
        // argument recheck: re-stage the same trusted mapping the gateway would
        // leave after a successful rewrite.
        let (mut arg_ctx, mut arg_headers) = mcp_ctx(public_body.clone());
        arg_headers.insert("mcp-session-id".to_string(), session_id.clone());
        assert!(matches!(
            governor.before_proxy(&mut arg_ctx, &mut arg_headers).await,
            PluginResult::Continue
        ));
        assert!(matches!(
            mcp.before_proxy(&mut arg_ctx, &mut arg_headers).await,
            PluginResult::Continue
        ));
        let _ = mcp
            .transform_request_body_with_context(
                &mut arg_ctx,
                serde_json::to_vec(&public_body).unwrap().as_slice(),
                Some("application/json"),
                &arg_headers,
            )
            .await
            .expect("rewrite for argument recheck");
        let (arg_status, _, _) = reject_raw(
            governor
                .on_final_request_body_with_context(&mut arg_ctx, &arg_headers, &missing_bytes)
                .await,
        );
        assert_eq!(
            arg_status, 403,
            "final arguments must still be governed under the public policy (emit_metadata={emit_metadata})"
        );
    }
}

/// Some servers read `Method` as `method`, so an envelope that spells a member
/// name in another letter case is an invalid request. Tool arguments keep their
/// own names.
#[tokio::test]
async fn envelopes_with_member_names_in_another_letter_case_are_invalid_requests() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    for envelope in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "Method": "tools/call"}),
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "Params": {}}),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "github.a", "Name": "github.b", "arguments": {}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {"uri": "file:///a", "URI": "file:///b"}
        }),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(envelope.clone());
        let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(body["error"]["code"], -32600, "{envelope}: {body}");

        let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}});
        let (mut ctx, mut headers) = mcp_ctx(json!([envelope, ping]));
        let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(body[0]["error"]["code"], -32600, "{body}");
        assert!(body[1].get("result").is_some(), "{body}");
    }

    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"Name": "a"}});
    let (mut ctx, mut headers) = mcp_ctx(ping);
    let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(body.get("result").is_some(), "{body}");
}

#[tokio::test]
async fn aggregate_batch_empty_is_invalid_request() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "empty batch must yield a single Response object"
    );
    assert_eq!(body["error"]["code"], -32600);
    assert_eq!(body["error"]["message"], "Invalid Request");
}

#[tokio::test]
async fn aggregate_batch_oversized_item_count_is_rejected() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = json!({ "max_batch_items": 1 });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(body.is_object());
    assert_eq!(body["error"]["code"], -32600);
    assert_eq!(body["error"]["message"], "Invalid Request");
    let rendered = body.to_string();
    assert!(
        !rendered.contains("ping"),
        "admission errors must not reflect attacker method names: {rendered}"
    );
}

#[tokio::test]
async fn aggregate_batch_oversized_member_is_rejected_without_dropping_valid_sibling() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = json!({
        "max_batch_items": 4,
        "max_batch_bytes": 4096,
        "max_batch_item_bytes": 128
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": "too-large",
            "method": "ping",
            "params": { "padding": "x".repeat(512) }
        },
        { "jsonrpc": "2.0", "id": "valid", "method": "ping", "params": {} }
    ]));

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("per-item admission must preserve valid siblings");
    assert_eq!(responses.len(), 2);
    // The oversized member is refused on its raw wire slice, before it is
    // materialized, so its id is never read and never echoed.
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(
        !body.to_string().contains("too-large"),
        "an oversized member's id must not be reflected: {body}"
    );
    assert_eq!(responses[1]["id"], "valid");
    assert!(responses[1].get("result").is_some());
}

// --- Raw wire-byte per-member admission -----------------------------------
//
// `validation.max_batch_item_bytes` is a *wire*-byte cap: it is measured on the
// member's exact raw JSON slice before that member is deserialized. The helpers
// below build members whose raw representation is far larger than the
// normalized reserialization a parse-then-measure implementation would compare
// against, so each test fails closed only if the cap really is a wire cap.

/// Exact batch framing: `[` + members joined by a single `,` + `]`. No
/// whitespace or padding between members, so a byte-exact per-member assertion
/// can never be satisfied (or defeated) by array separators.
fn raw_batch(members: &[&str]) -> Vec<u8> {
    format!("[{}]", members.join(",")).into_bytes()
}

fn canonical_member(id: &str) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "ping",
        "params": {}
    }))
    .unwrap()
}

/// A `ping` member whose only excess is internal whitespace after the opening
/// brace. Normalized reserialization drops every one of those bytes.
fn whitespace_inflated_member(id: &str, padding: usize) -> String {
    let canonical = canonical_member(id);
    format!("{{{}{}", " ".repeat(padding), &canonical[1..])
}

/// A `ping` member padded with `\/` escapes: two wire bytes each that
/// serde_json renders back as a single `/`.
fn escape_inflated_member(id: &str, escapes: usize) -> String {
    let mut member = String::new();
    member.push_str("{\"jsonrpc\":\"2.0\",\"id\":\"");
    member.push_str(id);
    member.push_str("\",\"method\":\"ping\",\"params\":{\"p\":\"");
    member.push_str(&"\\/".repeat(escapes));
    member.push_str("\"}}");
    member
}

/// A `ping` member carrying an attacker-sized id.
fn oversized_id_member(id_bytes: usize) -> String {
    let mut member = String::new();
    member.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",");
    member.push_str("\"id\":\"");
    member.push_str(&"A".repeat(id_bytes));
    member.push_str("\"}");
    member
}

/// Bytes a parse-then-measure implementation would have compared against.
fn normalized_len(raw: &str) -> usize {
    let value: Value = serde_json::from_str(raw).unwrap();
    serde_json::to_vec(&value).unwrap().len()
}

fn batch_validation(item_bytes: usize) -> Value {
    json!({
        "max_batch_items": 8,
        "max_batch_bytes": 65536,
        "max_batch_item_bytes": item_bytes
    })
}

const NOTIFICATION_MEMBER: &str =
    r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#;

#[tokio::test]
async fn aggregate_batch_item_cap_counts_raw_whitespace_bytes() {
    let oversized = whitespace_inflated_member("padded", 512);
    let sibling = canonical_member("valid");
    let item_cap = normalized_len(&oversized) + 32;
    assert!(
        oversized.len() > item_cap,
        "the raw member must exceed the cap on the wire"
    );
    assert!(
        normalized_len(&oversized) <= item_cap,
        "a normalized reserialization of the same member must fit under the cap"
    );

    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), NOTIFICATION_MEMBER, sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("per-item admission must preserve valid siblings");
    assert_eq!(
        responses.len(),
        2,
        "the notification member must not gain a response: {body}"
    );
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(
        !body.to_string().contains("padded"),
        "an unadmitted member's id must not be reflected: {body}"
    );
    assert_eq!(responses[1]["id"], "valid");
    assert!(responses[1].get("result").is_some());
}

#[tokio::test]
async fn transparent_batch_item_cap_counts_raw_whitespace_bytes() {
    let oversized = whitespace_inflated_member("padded", 512);
    let sibling = canonical_member("valid");
    let item_cap = normalized_len(&oversized) + 32;
    assert!(oversized.len() > item_cap);
    assert!(normalized_len(&oversized) <= item_cap);

    let mut config = transparent_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), NOTIFICATION_MEMBER, sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("an inadmissible member must fail the batch closed");
    assert_eq!(
        responses.len(),
        2,
        "the notification member must not gain a response: {body}"
    );
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(!body.to_string().contains("padded"));
    assert_eq!(responses[1]["id"], "valid");
    assert_eq!(responses[1]["error"]["code"], -32600);
    assert!(
        ctx.route_override_backend_host.is_none(),
        "an inadmissible member must not be forwarded upstream"
    );
}

#[tokio::test]
async fn aggregate_batch_item_cap_counts_raw_escape_bytes() {
    let oversized = escape_inflated_member("escaped", 400);
    let sibling = canonical_member("valid");
    let item_cap = normalized_len(&oversized) + 32;
    assert!(
        oversized.len() > item_cap,
        "escape sequences must be measured as written on the wire"
    );
    assert!(normalized_len(&oversized) <= item_cap);

    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("valid siblings must survive");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(!body.to_string().contains("escaped"));
    assert_eq!(responses[1]["id"], "valid");
    assert!(responses[1].get("result").is_some());
}

#[tokio::test]
async fn transparent_batch_item_cap_counts_raw_escape_bytes() {
    let oversized = escape_inflated_member("escaped", 400);
    let sibling = canonical_member("valid");
    let item_cap = normalized_len(&oversized) + 32;
    assert!(oversized.len() > item_cap);
    assert!(normalized_len(&oversized) <= item_cap);

    let mut config = transparent_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("per-item error array");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(!body.to_string().contains("escaped"));
    assert_eq!(responses[1]["id"], "valid");
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn aggregate_batch_oversized_member_id_is_never_echoed() {
    let oversized = oversized_id_member(4096);
    let sibling = canonical_member("valid");
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(256);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let rendered = body.to_string();
    let responses = body.as_array().expect("valid siblings must survive");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(
        !rendered.contains("AAAA"),
        "an oversized id must never be materialized into the response"
    );
    assert!(
        rendered.len() < oversized.len(),
        "the bounded per-item error must be smaller than the refused member"
    );
    assert_eq!(responses[1]["id"], "valid");
    assert!(responses[1].get("result").is_some());
}

#[tokio::test]
async fn transparent_batch_oversized_member_id_is_never_echoed() {
    let oversized = oversized_id_member(4096);
    let sibling = canonical_member("valid");
    let mut config = transparent_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(256);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let batch = raw_batch(&[oversized.as_str(), sibling.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let rendered = body.to_string();
    let responses = body.as_array().expect("per-item error array");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(!rendered.contains("AAAA"));
    assert_eq!(responses[1]["id"], "valid");
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn aggregate_batch_item_cap_boundary_is_exact_on_raw_bytes() {
    let member = canonical_member("boundary");
    // Single-member batches: the only framing bytes are the outer brackets, so
    // the assertion cannot be blurred by separators or inter-member padding.
    let item_cap = member.len();

    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let batch = raw_batch(&[member.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("at-limit member is admitted");
    assert_eq!(responses[0]["id"], "boundary");
    assert!(
        responses[0].get("result").is_some(),
        "a member exactly at max_batch_item_bytes must be admitted: {body}"
    );

    // Exactly one more raw byte, with no other change.
    let over_limit = whitespace_inflated_member("boundary", 1);
    assert_eq!(over_limit.len(), item_cap + 1);
    let batch = raw_batch(&[over_limit.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("per-item error array");
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
}

#[tokio::test]
async fn transparent_batch_item_cap_boundary_is_exact_on_raw_bytes() {
    let member = canonical_member("boundary");
    let item_cap = member.len();

    let mut config = transparent_config("http://github-mcp.example:8080/mcp");
    config["validation"] = batch_validation(item_cap);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let batch = raw_batch(&[member.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a member exactly at max_batch_item_bytes must be forwarded: {result:?}"
    );
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );

    let over_limit = whitespace_inflated_member("boundary", 1);
    assert_eq!(over_limit.len(), item_cap + 1);
    let batch = raw_batch(&[over_limit.as_str()]);
    let (mut ctx, mut headers) = mcp_ctx_raw(batch);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("per-item error array");
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn aggregate_batch_nested_array_is_per_item_invalid() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        [{ "jsonrpc": "2.0", "id": 1, "method": "ping" }],
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("non-object members must not reject the whole batch");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(
        responses[1].get("result").is_some(),
        "valid sibling must continue"
    );
}

#[tokio::test]
async fn aggregate_batch_all_notifications_returns_no_content() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} },
        { "jsonrpc": "2.0", "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 202);
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata.get("mcp.batch").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("mcp.batch_size").map(String::as_str),
        Some("2")
    );
}

#[tokio::test]
async fn aggregate_batch_mixed_notifications_and_requests_preserves_order_and_ids() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} },
        { "jsonrpc": "2.0", "id": "req-a", "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 7, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("mixed batch must return a response array");
    assert_eq!(
        responses.len(),
        2,
        "notifications must be omitted from the response array"
    );
    assert_eq!(responses[0]["id"], "req-a");
    assert!(responses[0].get("result").is_some());
    assert_eq!(responses[1]["id"], 7);
    assert!(responses[1].get("result").is_some());
}

#[tokio::test]
async fn aggregate_batch_partial_invalidity_keeps_valid_siblings() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "1.0", "id": 2, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 3, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("partial invalidity must still return an array");
    assert_eq!(responses.len(), 3);
    assert!(responses[0].get("result").is_some());
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["error"]["code"], -32600);
    assert!(responses[2].get("result").is_some());
    let rendered = body.to_string();
    assert!(
        !rendered.contains("attacker"),
        "per-item errors must stay bounded: {rendered}"
    );
}

#[tokio::test]
async fn aggregate_batch_duplicate_ids_preserve_both_responses() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[1]["id"], 1);
}

#[tokio::test]
async fn aggregate_batch_routed_requests_reject_before_policy_or_catalog_work() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({
        "default_action": "deny",
        "tools": {
            "github.create_pr": { "action": "allow" },
            "github.merge_pr": { "action": "deny" }
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 10).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "github.merge_pr", "arguments": {} }
        },
        { "jsonrpc": "2.0", "id": 3, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);

    // Allowed or denied tools/call must both fail closed as singleton-only
    // before policy/catalog work. Mount a trap that fails if the gateway
    // regresses into upstream dialing from before_proxy.
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({
            "method": "tools/call",
            "params": { "name": "create_pr" }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [{ "type": "text", "text": "ok" }] }
        })))
        .expect(0)
        .mount(&server)
        .await;

    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("routed batch must return an array");
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["error"]["code"], -32009,
        "allowed tools/call must fail closed before policy/catalog work: {}",
        responses[0]
    );
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(
        responses[1]["error"]["code"], -32009,
        "denied tools/call must also fail closed before policy evaluation: {}",
        responses[1]
    );
    assert_eq!(responses[2]["id"], 3);
    assert!(responses[2].get("result").is_some());
}

#[tokio::test]
async fn transparent_batch_is_forwarded_after_admission() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("mcp.batch").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );
}

/// A `tools/call` member whose `params.arguments` nests `depth` objects deep.
fn deep_tools_call_member(depth: usize) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"github.create_pr","arguments":{}"x"{}}}}}"#,
        r#"{"k":"#.repeat(depth),
        "}".repeat(depth)
    )
}

#[tokio::test]
async fn transparent_batch_admits_member_past_whole_document_recursion_limit() {
    // Raw batch admission reads the array framing as borrowed `RawValue`s and
    // parses each member with its own serde_json recursion budget, so a member
    // the whole-document parse cannot reach is still admitted and forwarded.
    // This is the gateway half of GHSA-f2jp-59r9-fp64: `ai_prompt_shield`
    // (`mcp_arguments`) and `ai_transcript_audit` must never read a
    // whole-document parse failure as "no tools/call".
    let batch = (1..=256)
        .map(|depth| format!("[{}]", deep_tools_call_member(depth)))
        .find(|batch| {
            let member = &batch[1..batch.len() - 1];
            serde_json::from_str::<Value>(member).is_ok()
                && serde_json::from_str::<Value>(batch).is_err()
        })
        .expect("serde_json exposed no standalone-member/batch recursion boundary");
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx_raw(batch.into_bytes());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    // A refused member would fail the transparent batch closed with a
    // synthetic JSON-RPC error array instead of forwarding it.
    assert!(
        matches!(result, PluginResult::Continue),
        "the deep member must be admitted and the batch forwarded: {result:?}"
    );
    assert_eq!(
        ctx.metadata.get("mcp.batch").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );
}

#[tokio::test]
async fn non_utf8_request_charsets_are_refused_before_routing() {
    // GHSA-4f9m-cfqg-fhx9: the gateway and every governance plugin read the
    // body as UTF-8, so a request declared in another charset would be
    // governed as one text and decoded as another by a charset-aware upstream.
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    for content_type in [
        "application/json; charset=utf-7",
        "application/json; charset=\"UTF-16\"",
    ] {
        let (mut ctx, mut headers) = mcp_ctx(request.clone());
        headers.insert("content-type".to_string(), content_type.to_string());
        let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200, "{content_type}");
        assert_eq!(body["error"]["code"], -32600, "{content_type}: {body}");
        assert!(ctx.route_override_backend_host.is_none(), "{content_type}");
    }
    for content_type in [
        "application/json; charset=UTF-8",
        "application/json; charset=\"utf8\"",
    ] {
        let (mut ctx, mut headers) = mcp_ctx(request.clone());
        headers.insert("content-type".to_string(), content_type.to_string());
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{content_type}: {result:?}"
        );
    }
}

#[tokio::test]
async fn aggregate_batch_tools_list_live_path() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["endpoint"]["protocol_versions"] = json!(["2025-03-26", "2025-11-25"]);
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": "list-1", "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": "ping-1", "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], "list-1");
    assert!(responses[0]["result"]["tools"].as_array().is_some());
    assert_eq!(responses[1]["id"], "ping-1");
    assert!(responses[1].get("result").is_some());
}

#[tokio::test]
async fn aggregate_batch_non_object_mixed_keeps_valid_siblings() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        "not-an-object",
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} },
        42
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("mixed non-object batch must return an array");
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert!(responses[1].get("result").is_some());
    assert_eq!(responses[2]["id"], Value::Null);
    assert_eq!(responses[2]["error"]["code"], -32600);
}

#[tokio::test]
async fn aggregate_batch_passthrough_notification_omits_response_and_fails_closed() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["capabilities"] = json!({ "passthrough_unknown_methods": true });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // Trap any attempt to execute the notification's upstream side effect from
    // before_proxy after session init (initialize may already have contacted
    // upstream under lazy strategy).
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "custom/notify" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "result": "should-not-run"
        })))
        .expect(0)
        .mount(&server)
        .await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "custom/notify", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "upstream-bound notification-only batches must not return empty 202 or append a response element"
    );
    assert_eq!(body["error"]["code"], -32009);
    assert!(
        ctx.route_override_backend_host.is_none(),
        "fail-closed path must clear routing state"
    );
}

#[tokio::test]
async fn aggregate_batch_passthrough_notification_mixed_with_ping_omits_notify() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["capabilities"] = json!({ "passthrough_unknown_methods": true });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "custom/notify" })))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "custom/notify", "params": {} },
        { "jsonrpc": "2.0", "id": 9, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("mixed batch keeps response-bearing members");
    assert_eq!(
        responses.len(),
        1,
        "notifications must never append a response element"
    );
    assert_eq!(responses[0]["id"], 9);
    assert!(responses[0].get("result").is_some());
}

#[tokio::test]
async fn aggregate_batch_initialize_member_is_rejected_with_custom_session_header_configured() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({
        "downstream_session_header": "X-MCP-Session",
        "upstream_session_header": "X-Upstream-Session",
        "session_ttl_seconds": 3600,
        "max_sessions": 64
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "unit-test", "version": "1" }
            }
        },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    let (status, body, response_headers) =
        reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(
        responses[0]["error"]["code"], -32010,
        "initialize must be a singleton request, not a batch member: {}",
        responses[0]
    );
    assert!(
        responses[1].get("result").is_some(),
        "the gateway-handled sibling still answers"
    );
    assert!(
        !response_headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("x-mcp-session")),
        "no batch may stamp a session header, custom or not: {response_headers:?}"
    );
    assert!(
        !response_headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("mcp-session-id")),
        "default session header must not leak either: {response_headers:?}"
    );
}

#[tokio::test]
async fn aggregate_batch_initialize_members_mint_no_session_and_evict_none() {
    // max_sessions = 1 is the sharpest case: if a batch initialize ran, the
    // first member would evict the live singleton session and the second would
    // evict the first, leaving a hidden session and a dead response header.
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({
        "session_ttl_seconds": 3600,
        "max_sessions": 1
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let live_session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "a", "version": "1" }
            }
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "b", "version": "1" }
            }
        }
    ]));
    let (status, body, response_headers) =
        reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], -32010);
    assert_eq!(responses[1]["error"]["code"], -32010);
    assert!(
        !responses
            .iter()
            .any(|response| response.get("result").is_some()),
        "no initialize member may produce a session result: {body}"
    );
    assert!(
        !response_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id")),
        "a rejected lifecycle batch must not return any session header: {response_headers:?}"
    );

    // The pre-existing live session survived: it was neither evicted by a
    // hidden mint nor replaced by an undisclosed one. A single-slot store that
    // still honors this session proves no second session was ever created.
    // `ping` touches the session without any upstream I/O; a dead session
    // answers 404 with an empty body instead.
    let (mut ping_ctx, mut ping_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "ping",
        "params": {}
    }));
    ping_headers.insert("mcp-session-id".to_string(), live_session_id);
    let (status, body, _) = reject_raw(plugin.before_proxy(&mut ping_ctx, &mut ping_headers).await);
    assert_eq!(
        status, 200,
        "the live session must not have been evicted by a batch initialize: {body}"
    );
}

#[tokio::test]
async fn aggregate_batch_notification_initialize_fails_closed_at_batch_level() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({
        "session_ttl_seconds": 3600,
        "max_sessions": 1
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let live_session_id = initialize(&plugin).await;

    // Notification-form initialize carries no id, so it can never receive a
    // per-item response element. The batch reports the lifecycle restriction
    // once instead of claiming success with an empty 202.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "silent", "version": "1" }
            }
        }
    ]));
    let (status, body, response_headers) =
        reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "notification-only batches never return a response array: {body}"
    );
    assert_eq!(body["error"]["code"], -32010);
    assert!(
        !response_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id")),
        "no session header may be minted by a notification initialize: {response_headers:?}"
    );

    // The single session slot still belongs to the pre-existing session.
    let (mut ping_ctx, mut ping_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "ping",
        "params": {}
    }));
    ping_headers.insert("mcp-session-id".to_string(), live_session_id);
    let (status, body, _) = reject_raw(plugin.before_proxy(&mut ping_ctx, &mut ping_headers).await);
    assert_eq!(
        status, 200,
        "a notification initialize must not evict the live session: {body}"
    );
}

#[tokio::test]
async fn aggregate_batch_same_host_different_path_does_not_host_dispatch() {
    let server = MockServer::start().await;
    // Same host:port, different paths — the old before_proxy dispatcher matched
    // only backend host when emit_metadata=false and could cross-route.
    for path_suffix in ["/mcp-a", "/mcp-b"] {
        Mock::given(method("POST"))
            .and(path(path_suffix))
            .and(body_partial_json(json!({"method": "tools/list"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "tools",
                "result": {
                    "tools": [{
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "required": ["repo"],
                            "properties": { "repo": { "type": "string" } }
                        }
                    }]
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(path_suffix))
            .and(body_partial_json(json!({"method": "initialize"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("mcp-session-id", "upstream-session")
                    .set_body_json(json!({
                        "jsonrpc": "2.0",
                        "id": "initialize",
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "serverInfo": { "name": "upstream", "version": "1" }
                        }
                    })),
            )
            .mount(&server)
            .await;
        // Lazy upstream initialization completes with notifications/initialized;
        // without this mock the catalog refresh fails closed with -32006 and the
        // batch member would never reach the routing decision under test.
        Mock::given(method("POST"))
            .and(path(path_suffix))
            .and(body_partial_json(
                json!({"method": "notifications/initialized"}),
            ))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(path_suffix))
            .and(body_partial_json(json!({"method": "tools/call"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "content": [{ "type": "text", "text": "leaked" }] }
            })))
            .expect(0)
            .mount(&server)
            .await;
    }

    let mut config = aggregate_config(&format!("{}/mcp-a", server.uri()));
    config["servers"] = json!({
        "alpha": {
            "upstream_url": format!("{}/mcp-a", server.uri()),
            "namespace": "alpha",
            "enabled": true,
            "expose_tools": true,
            "expose_resources": false,
            "expose_prompts": false
        },
        "beta": {
            "upstream_url": format!("{}/mcp-b", server.uri()),
            "namespace": "beta",
            "enabled": true,
            "expose_tools": true,
            "expose_resources": false,
            "expose_prompts": false
        }
    });
    config["observability"] = json!({ "emit_metadata": false });
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 42).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([{
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "alpha.create_pr", "arguments": { "repo": "payments-api" } }
    }]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(
        responses[0]["error"]["code"], -32009,
        "must fail closed without host-only upstream dispatch: {}",
        responses[0]
    );
    assert!(ctx.route_override_backend_host.is_none());
    assert!(!ctx.metadata.contains_key("mcp.server_id"));
}

#[tokio::test]
async fn aggregate_batch_response_cap_fails_closed_without_partial_body() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = json!({
        "max_batch_items": 8,
        "max_batch_bytes": 65536,
        "max_batch_item_bytes": 4096,
        "max_batch_response_bytes": 120
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 3, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 4, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "oversized aggregate response must fail closed as a single error, got {body}"
    );
    assert_eq!(body["error"]["code"], -32600);
    let rendered = body.to_string();
    assert!(
        !rendered.contains("\"result\""),
        "must not return a partially oversized batch body: {rendered}"
    );
}

#[tokio::test]
async fn aggregate_batch_clears_per_item_routing_state_between_members() {
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    ctx.route_override_backend_host = Some("leak.example".to_string());
    ctx.metadata
        .insert("mcp.server_id".to_string(), "forged".to_string());
    ctx.metadata
        .insert("mcp.protocol_version".to_string(), "forged".to_string());
    ctx.metadata.insert(
        "mcp.catalog_degraded".to_string(),
        "forged:tools".to_string(),
    );
    let _ = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        ctx.route_override_backend_host.is_none(),
        "batch completion must clear sibling routing overrides"
    );
    assert!(!ctx.metadata.contains_key("mcp.server_id"));
    assert!(
        ferrum_edge::_test_support::mcp_trusted_tool_name_rewrite_is_none_for_test(&ctx),
        "batch completion must clear private trusted tool-name rewrites"
    );
    assert!(
        !ferrum_edge::_test_support::mcp_batch_forbids_upstream_for_test(&ctx),
        "batch completion must release the private upstream-dispatch guard"
    );
    // Item-scoped observability must not survive the batch either: only the
    // request-level summary and the terminal route decision remain.
    for stale_key in [
        "mcp.method",
        "mcp.message.kind",
        "mcp.jsonrpc",
        "mcp.tool_name",
        "mcp.public_tool_name",
        "mcp.upstream_tool_name",
        "mcp.session.downstream",
        "mcp.catalog_version",
        "mcp.item_name",
        "mcp.arguments_hash",
        // Both of these end up describing the *request*, but either can be
        // written by a single member (`params.protocolVersion`, one member's
        // catalog refresh). They must be republished from request-level inputs,
        // never carried over from a member or from pre-seeded scratch space.
        "mcp.protocol_version",
        "mcp.catalog_degraded",
    ] {
        assert!(
            !ctx.metadata.contains_key(stale_key),
            "stale per-item key {stale_key} must not survive a batch"
        );
    }
    // Per-item verdict fields fall back to their neutral request-start
    // baselines rather than carrying a sibling member's verdict.
    assert_eq!(
        ctx.metadata.get("mcp.policy_decision").map(String::as_str),
        Some("not_applicable")
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("skipped")
    );
    assert_eq!(
        ctx.metadata.get("mcp.batch").map(String::as_str),
        Some("true"),
        "request-level batch summary is still allowed"
    );
}

#[tokio::test]
async fn aggregate_batch_preserves_degraded_catalog_summary_across_clean_sibling() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "prompts",
            "result": {"prompts": []}
        })))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, true, false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // The first member degrades the tools catalog; the second is a clean,
    // gateway-local response that writes no catalog metadata. The request-level
    // summary must retain the first member's bounded degraded pair even though
    // per-item state is cleared before the clean sibling runs.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);

    assert_eq!(status, 200);
    let responses = body.as_array().expect("batch response array");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], -32006);
    assert!(responses[1]["result"].is_object());
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:tools"),
        "a later clean member must not erase the request's degraded-catalog union"
    );
}

#[tokio::test]
async fn aggregate_batch_preserves_degraded_catalog_summary_when_degraded_member_is_last() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "prompts",
            "result": {"prompts": []}
        })))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, true, false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);

    assert_eq!(status, 200);
    let responses = body.as_array().expect("batch response array");
    assert_eq!(responses.len(), 2);
    assert!(responses[0]["result"].is_object());
    assert_eq!(responses[1]["error"]["code"], -32006);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:tools"),
        "degraded state from the last member must still be unioned at request scope"
    );
}

#[tokio::test]
async fn aggregate_batch_unions_degraded_catalog_summary_across_multiple_members() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "resources",
            "result": {"resources": []}
        })))
        .mount(&server)
        .await;
    let config = single_server_family_config(&format!("{}/mcp", server.uri()), true, true, true);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "prompts/list", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);

    assert_eq!(status, 200);
    let responses = body.as_array().expect("batch response array");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], -32006);
    assert_eq!(responses[1]["error"]["code"], -32006);
    assert_eq!(
        ctx.metadata.get("mcp.catalog_degraded").map(String::as_str),
        Some("github:prompts,github:tools"),
        "multiple degraded members must publish a bounded sorted union"
    );
}

#[tokio::test]
async fn aggregate_batch_oversized_body_is_rejected_before_json_parsing() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["validation"] = json!({
        "max_batch_items": 8,
        "max_batch_bytes": 256,
        "max_batch_item_bytes": 128
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    // Array-shaped and oversized, but *not* parseable JSON: the unterminated
    // array can only be refused by the byte cap if that cap runs before
    // serde_json. A parse-first implementation answers with the envelope
    // message ("Invalid MCP JSON-RPC request") instead.
    let mut oversized = Vec::with_capacity(1024);
    oversized.extend_from_slice(b"   [");
    oversized.extend(std::iter::repeat_n(b'a', 1024));
    assert!(oversized.len() > 256);
    let (mut ctx, mut headers) = mcp_ctx_raw(oversized.clone());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32600);
    assert_eq!(
        body["error"]["message"], "Invalid Request",
        "the raw-byte batch cap must reject before JSON parsing: {body}"
    );
    assert!(
        ctx.route_override_backend_host.is_none(),
        "malformed array-shaped input must stay fail closed"
    );

    // Under the cap, the same malformed array still fails closed — through the
    // ordinary parse path this time.
    let (mut ctx, mut headers) = mcp_ctx_raw(b"  [ {".to_vec());
    let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(body["error"]["code"], -32600);
    assert_eq!(body["error"]["message"], "Invalid MCP JSON-RPC request");

    // Singleton (object-shaped) bodies are untouched by the batch cap even when
    // they exceed max_batch_bytes.
    let large_singleton = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping",
        "params": { "padding": "x".repeat(1024) }
    });
    let raw_singleton = serde_json::to_vec(&large_singleton).unwrap();
    assert!(raw_singleton.len() > 256);
    let (mut ctx, mut headers) = mcp_ctx_raw(raw_singleton);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.get("result").is_some(),
        "the batch byte cap must not apply to singleton bodies: {body}"
    );
}

#[tokio::test]
async fn transparent_batch_unsupported_protocol_version_matches_singleton() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    // Singleton baseline: a post-initialize request under an unsupported
    // MCP-Protocol-Version is rejected with HTTP 400 and never routed.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-protocol-version".to_string(), "1999-01-01".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 400);
    assert_eq!(body["error"]["message"], "Unsupported MCP protocol version");
    assert!(ctx.route_override_backend_host.is_none());

    // The batch form of the same request must not be forwarded under a version
    // the singleton rejects, and must not be partially forwarded either.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-protocol-version".to_string(), "1999-01-01".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        status, 400,
        "transparent batches must enforce the singleton protocol-version gate: {body}"
    );
    assert_eq!(body["error"]["message"], "Unsupported MCP protocol version");
    assert!(
        ctx.route_override_backend_host.is_none(),
        "an unsupported-version batch must never be forwarded"
    );
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );

    // A supported version still forwards the whole batch as before.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );
}

#[tokio::test]
async fn aggregate_batch_upstream_guard_is_private_and_unforgeable() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 21).await;

    let tool_call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    });

    // Public metadata cannot *set* the guard: a singleton still routes upstream
    // even with the old public key forged onto the request.
    let (mut ctx, mut headers) = mcp_ctx(tool_call.clone());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    ctx.metadata
        .insert("mcp.batch_forbid_upstream".to_string(), "true".to_string());
    assert!(
        matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ),
        "forged public metadata must not seize the private dispatch boundary"
    );
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("127.0.0.1"),
        "the singleton must still route through the normal plugin chain"
    );

    // Public metadata cannot *clear* the guard either: the batch form still
    // fails closed with -32009 and never stages an upstream route.
    let (mut ctx, mut headers) = mcp_ctx(json!([tool_call]));
    headers.insert("mcp-session-id".to_string(), session_id);
    ctx.metadata
        .insert("mcp.batch_forbid_upstream".to_string(), "false".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(
        body.as_array().unwrap()[0]["error"]["code"],
        -32009,
        "a forged public key must not authorize upstream dispatch: {body}"
    );
    assert!(ctx.route_override_backend_host.is_none());
    assert!(
        !ferrum_edge::_test_support::mcp_batch_forbids_upstream_for_test(&ctx),
        "the private guard must be released when the batch completes"
    );
}

#[tokio::test]
async fn aggregate_batch_routed_notification_only_fails_closed_without_upstream_io() {
    for routed_method in ["tools/call", "prompts/get", "resources/read"] {
        let server = start_mcp_catalog_server().await;
        let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
        config["discovery"]["on_new_tool"] = json!("allow");
        config["policy"] = json!({ "default_action": "allow" });
        let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
        let session_id = initialize(&plugin).await;

        // Trap any upstream execution of the routed notification.
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .and(body_partial_json(json!({ "method": routed_method })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "result": "should-not-run"
            })))
            .expect(0)
            .mount(&server)
            .await;

        // Notification form: no `id`, so it can never receive a per-item
        // response element. Previously this took the singleton no-op path and
        // the batch claimed success with an empty 202.
        let (mut ctx, mut headers) = mcp_ctx(json!([
            { "jsonrpc": "2.0", "method": routed_method, "params": {} }
        ]));
        headers.insert("mcp-session-id".to_string(), session_id);
        let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200);
        assert!(
            body.is_object(),
            "{routed_method}: notifications must not append a response element: {body}"
        );
        assert_eq!(
            body["error"]["code"], -32009,
            "{routed_method}: routed notification-only batches must fail closed: {body}"
        );
        assert!(
            ctx.route_override_backend_host.is_none(),
            "{routed_method}: no upstream route may be staged"
        );
    }
}

#[tokio::test]
async fn aggregate_batch_routed_requests_reject_before_catalog_io_when_cache_missing() {
    // Unreachable upstream: if the gateway still called ensure_catalog before
    // the -32009 boundary, the member would surface a catalog/transport error
    // instead of the deterministic singleton-routing code.
    let mut config = aggregate_config("http://127.0.0.1:1/mcp");
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": "call",
            "method": "tools/call",
            "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
        },
        {
            "jsonrpc": "2.0",
            "id": "prompt",
            "method": "prompts/get",
            "params": { "name": "github.code_review" }
        },
        {
            "jsonrpc": "2.0",
            "id": "resource",
            "method": "resources/read",
            "params": { "uri": "mcp://github/file:///project/README.md" }
        },
        { "jsonrpc": "2.0", "id": "ping", "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("mixed batch must return an array");
    assert_eq!(responses.len(), 4);
    for (idx, expected_id) in ["call", "prompt", "resource"].into_iter().enumerate() {
        assert_eq!(responses[idx]["id"], expected_id);
        assert_eq!(
            responses[idx]["error"]["code"], -32009,
            "{expected_id} must reject before catalog I/O on a cold cache: {}",
            responses[idx]
        );
    }
    assert_eq!(responses[3]["id"], "ping");
    assert!(responses[3].get("result").is_some());
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn aggregate_batch_routed_requests_reject_before_catalog_io_when_cache_warm() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 21).await;

    // Warm catalog still must not dial discovery, templates, or the routed
    // methods themselves — the early boundary is independent of cache state.
    let baseline = server.received_requests().await.unwrap().len();
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "tools/call" })))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "prompts/get" })))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "resources/read" })))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": "call",
            "method": "tools/call",
            "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
        },
        {
            "jsonrpc": "2.0",
            "id": "prompt",
            "method": "prompts/get",
            "params": { "name": "github.code_review" }
        },
        {
            "jsonrpc": "2.0",
            "id": "resource",
            "method": "resources/read",
            "params": { "uri": "mcp://github/file:///project/README.md" }
        }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 3);
    for response in responses {
        assert_eq!(
            response["error"]["code"], -32009,
            "warm-cache routed member must still be deterministic -32009: {response}"
        );
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        baseline,
        "warm-cache routed batch members must not trigger any upstream I/O"
    );
    assert!(ctx.route_override_backend_host.is_none());

    // Same members as notifications (mixed order) omit response elements while
    // a sibling request still gets -32009 — proving the early classification
    // covers both forms without catalog work.
    let baseline = server.received_requests().await.unwrap().len();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "prompts/get", "params": { "name": "github.code_review" } },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
        },
        {
            "jsonrpc": "2.0",
            "method": "resources/read",
            "params": { "uri": "mcp://github/file:///project/README.md" }
        }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("mixed notification/request keeps response-bearing members");
    assert_eq!(
        responses.len(),
        1,
        "routed notifications must omit response elements: {body}"
    );
    assert_eq!(responses[0]["id"], 7);
    assert_eq!(responses[0]["error"]["code"], -32009);
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        baseline,
        "mixed routed notification/request ordering must not dial upstream"
    );
}

#[tokio::test]
async fn aggregate_batch_failed_notification_is_reported_once_at_batch_level() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["capabilities"] = json!({ "passthrough_unknown_methods": true });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "custom/notify" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    // No session header: the passthrough notification cannot be dispatched. It
    // must not gain a per-item response element, and the batch must not claim
    // success with an empty 202 either.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "custom/notify", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(
        body.is_object(),
        "a failed notification must not become a response element: {body}"
    );
    assert_eq!(body["error"]["code"], -32011);
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn aggregate_batch_routed_notification_mixed_with_request_omits_notification() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "tools/call" })))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "github.create_pr" } },
        { "jsonrpc": "2.0", "id": 9, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("mixed batch keeps response-bearing members");
    assert_eq!(
        responses.len(),
        1,
        "a blocked routed notification must never append a response element: {body}"
    );
    assert_eq!(responses[0]["id"], 9);
    assert!(responses[0].get("result").is_some());
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn transparent_batch_invalid_sibling_fails_closed_without_forward() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        "bad-member",
        { "jsonrpc": "2.0", "id": 3, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("transparent invalid sibling must be synthetic array");
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert_eq!(responses[1]["id"], Value::Null);
    assert_eq!(responses[2]["error"]["code"], -32600);
    assert!(
        ctx.route_override_backend_host.is_none(),
        "invalid transparent batch must not Continue to upstream"
    );
}

#[test]
fn transparent_invalid_batch_response_is_budgeted_while_assembled() {
    // The client-visible overflow shape was already a bounded single error, so
    // the regression is allocation ordering: the transparent invalid-sibling
    // path must not serialize a potentially much larger complete array before
    // enforcing max_batch_response_bytes.
    let source = include_str!("../../../src/plugins/mcp_gateway.rs");
    let handler = source
        .split("fn handle_transparent_jsonrpc_batch(")
        .nth(1)
        .expect("transparent batch handler")
        .split("/// Aggregate batches assemble")
        .next()
        .expect("bounded transparent batch handler");
    let invalid_path = handler
        .split("if invalid {")
        .nth(1)
        .expect("transparent invalid-sibling path");
    assert!(
        invalid_path.contains("self.push_bounded_batch_response("),
        "transparent invalid responses must enforce the aggregate budget item by item"
    );
    let incremental_check = invalid_path
        .find("self.push_bounded_batch_response(")
        .expect("incremental response-budget check");
    let final_serialize = invalid_path
        .find("self.bounded_batch_json_response(")
        .expect("final bounded response serialization");
    assert!(
        incremental_check < final_serialize,
        "the response cap must run before final array serialization"
    );
}

#[tokio::test]
async fn transparent_batch_invalid_sibling_does_not_respond_to_valid_notification() {
    let plugin = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} },
        "bad-member",
        { "jsonrpc": "2.0", "id": 3, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let responses = body
        .as_array()
        .expect("invalid sibling must produce a synthetic response array");
    assert_eq!(
        responses.len(),
        2,
        "the valid notification must not gain a synthetic response"
    );
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[1]["id"], 3);
    assert!(
        ctx.route_override_backend_host.is_none(),
        "invalid transparent batch must not Continue to upstream"
    );
}

#[tokio::test]
async fn transparent_batch_and_singleton_both_continue_for_request_transformer() {
    use ferrum_edge::plugins::request_transformer::RequestTransformer;

    let mcp = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let transformer = create_plugin(
        "request_transformer",
        &json!({
            "rules": [
                {
                    "target": "header",
                    "operation": "add",
                    "key": "x-batch-parity",
                    "value": "seen"
                }
            ]
        }),
    )
    .unwrap()
    .unwrap();
    assert!(transformer.priority() > mcp.priority());

    let singleton = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let batch = json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]);

    for body in [singleton, batch] {
        let (mut ctx, mut headers) = mcp_ctx(body);
        let mcp_result = mcp.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(mcp_result, PluginResult::Continue),
            "transparent MCP path must Continue so later plugins run"
        );
        let transformer_result = transformer.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(transformer_result, PluginResult::Continue));
        assert_eq!(
            headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("x-batch-parity"))
                .map(|(_, value)| value.as_str()),
            Some("seen"),
            "request_transformer must still run after mcp_gateway for batch and singleton"
        );
    }
    // Keep the concrete type referenced so refactors that drop the import fail.
    let _ = std::any::type_name::<RequestTransformer>();
}

#[tokio::test]
async fn aggregate_batch_upstream_routed_member_does_not_bypass_later_plugins() {
    use ferrum_edge::plugins::request_transformer::RequestTransformer;

    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["on_new_tool"] = json!("allow");
    config["policy"] = json!({ "default_action": "allow" });
    let mcp = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let transformer = create_plugin(
        "request_transformer",
        &json!({
            "rules": [
                {
                    "target": "header",
                    "operation": "add",
                    "key": "x-should-not-matter",
                    "value": "batch"
                }
            ]
        }),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&mcp).await;
    let _ = aggregate_tool_names(&mcp, &session_id, 11).await;

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({ "method": "tools/call" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [] }
        })))
        .expect(0)
        .mount(&server)
        .await;

    let (mut ctx, mut headers) = mcp_ctx(json!([{
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    }]));
    headers.insert("mcp-session-id".to_string(), session_id);

    let batch_result = mcp.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(batch_result);
    assert_eq!(status, 200);
    assert_eq!(body.as_array().unwrap()[0]["error"]["code"], -32009);

    // Because the batch terminated inside mcp_gateway, later before_proxy plugins
    // never see a Continue that already completed upstream I/O under weaker policy.
    let after = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(after, PluginResult::Continue));
    let _ = std::any::type_name::<RequestTransformer>();
}

/// A batch is not describable by any one of its members. `mcp.protocol_version`
/// must come from the request's `MCP-Protocol-Version` header rather than from
/// whichever member last declared a `params.protocolVersion`, and a transparent
/// batch — whose forwarded body is the whole array — must not be labelled with
/// the last member's envelope fields while it was routed from the first.
#[tokio::test]
async fn batch_request_metadata_is_not_described_by_a_single_member() {
    let aggregate = create_plugin(
        "mcp_gateway",
        &aggregate_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();

    // No request header, but a member declares a (supported, so non-gating)
    // protocolVersion in params. That is a member property, not the request's.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping",
            "params": { "protocolVersion": "2025-11-25" }
        },
        { "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} }
    ]));
    let (status, body, _) = reject_json(aggregate.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(body.as_array().map(Vec::len), Some(2));
    assert!(
        !ctx.metadata.contains_key("mcp.protocol_version"),
        "a member's params.protocolVersion must not label the whole batch: {:?}",
        ctx.metadata.get("mcp.protocol_version")
    );

    // With the shared request header present it is republished verbatim.
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {} }
    ]));
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    let (status, _, _) = reject_json(aggregate.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(
        ctx.metadata.get("mcp.protocol_version").map(String::as_str),
        Some("2025-11-25"),
        "the shared request header is the batch's protocol version"
    );

    let transparent = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    let (mut ctx, mut headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping",
            "params": { "protocolVersion": "2025-11-25" }
        }
    ]));
    assert!(matches!(
        transparent.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("github-mcp.example")
    );
    assert!(
        !ctx.metadata.contains_key("mcp.protocol_version"),
        "a transparent batch member's params must not label the request"
    );
    for member_scoped in ["mcp.method", "mcp.message.kind", "mcp.jsonrpc"] {
        assert!(
            !ctx.metadata.contains_key(member_scoped),
            "{member_scoped} describes one member, but the forwarded body is the whole batch"
        );
    }
    assert_eq!(
        ctx.metadata.get("mcp.batch").map(String::as_str),
        Some("true"),
        "the request-level batch summary is what describes a forwarded batch"
    );
    assert_eq!(
        ctx.metadata.get("mcp.batch_size").map(String::as_str),
        Some("2")
    );
}

/// `sessions.downstream_session_header` is stamped onto the CLIENT response
/// (`json_response` and the batch re-stamp both insert it into a `Reject` header
/// map), so it is an arbitrary response-header destination. Protocol-managed
/// framing / connection-control names belong to the gateway's final wire
/// boundary and are refused at construction, case-insensitively.
///
/// `sessions.upstream_session_header` is a backend REQUEST field and keeps its
/// own contract, so it is deliberately not covered by this rejection.
#[test]
fn downstream_session_header_refuses_protocol_managed_destinations() {
    for name in [
        "connection",
        "content-length",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        for spelling in [name.to_string(), name.to_ascii_uppercase()] {
            let mut config = transparent_config("http://127.0.0.1:9/mcp");
            config["sessions"] = json!({ "downstream_session_header": spelling.clone() });
            assert!(
                create_plugin("mcp_gateway", &config).is_err(),
                "sessions.downstream_session_header = {spelling:?} must be rejected"
            );
        }
    }

    // The default and other ordinary header names stay accepted.
    for spelling in ["mcp-session-id", "X-MCP-Session", "x-session"] {
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        config["sessions"] = json!({ "downstream_session_header": spelling });
        assert!(
            create_plugin("mcp_gateway", &config).is_ok(),
            "sessions.downstream_session_header = {spelling:?} must stay allowed"
        );
    }
}

/// Both session headers cross the gateway-owned `x-consumer-*` request
/// namespace: the downstream one is read from client requests (stripped at
/// ingress) and the upstream one is written onto backend requests (scrubbed
/// before dispatch), so either would silently break session correlation. Both
/// spellings (`-` and `_`) are refused at construction.
#[test]
fn session_headers_refuse_the_consumer_assertion_namespace() {
    for field in ["downstream_session_header", "upstream_session_header"] {
        for spelling in [
            "x-consumer-session",
            "X-Consumer-Session-Id",
            "X_Consumer_Session",
            "x_consumer-session",
        ] {
            let mut config = transparent_config("http://127.0.0.1:9/mcp");
            config["sessions"] = json!({ field: spelling });
            let rendered = render_mcp_config_diagnostic(&config);
            assert!(
                rendered.contains(&format!("`sessions.{field}`"))
                    && rendered.contains("`x-consumer-*`"),
                "sessions.{field} = {spelling:?}: {rendered}"
            );
        }
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        config["sessions"] = json!({ field: "x-consumers-session" });
        assert!(
            create_plugin("mcp_gateway", &config).is_ok(),
            "sessions.{field} = \"x-consumers-session\" must stay allowed"
        );
    }
}

async fn start_mcp_output_schema_tool_server(output_schema: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "init",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "github", "version": "1.0.0" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {
                "tools": [{
                    "name": "create_pr",
                    "description": "Create a pull request",
                    "inputSchema": {
                        "type": "object",
                        "required": ["repo"],
                        "properties": { "repo": { "type": "string" } }
                    },
                    "outputSchema": output_schema
                }]
            }
        })))
        .mount(&server)
        .await;
    server
}

fn aggregate_output_validation_config(upstream_url: &str) -> Value {
    let mut config = aggregate_config(upstream_url);
    config["validation"] = json!({
        "validate_tool_arguments": true,
        "validate_tool_results": true
    });
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config
}

fn weather_output_schema() -> Value {
    json!({
        "type": "object",
        "required": ["temperature", "conditions"],
        "properties": {
            "temperature": { "type": "number" },
            "conditions": { "type": "string" }
        }
    })
}

async fn route_validated_tool_call(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: i64,
) -> ferrum_edge::plugins::RequestContext {
    let _ = aggregate_tool_names(plugin, session_id, id).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": id + 1,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        ctx.metadata
            .get("mcp.needs_response_rewrite")
            .is_some_and(|value| value == "true"),
        "validate_tool_results must stage response buffering for tools/call"
    );
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("tool call request should be rewritten");
    ctx
}

#[tokio::test]
async fn validate_tool_results_accepts_valid_structured_content() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 100).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 101,
        "result": {
            "content": [{
                "type": "text",
                "text": "{\"temperature\":22.5,\"conditions\":\"Partly cloudy\"}"
            }],
            "structuredContent": {
                "temperature": 22.5,
                "conditions": "Partly cloudy"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("pass")
    );
}

#[tokio::test]
async fn validate_tool_results_rejects_invalid_structured_content() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 110).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 111,
        "result": {
            "structuredContent": {
                "temperature": "hot",
                "conditions": "sunny"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    assert_eq!(body["error"]["message"], "Invalid MCP tool result");
    assert_eq!(body["id"], 111);
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("fail")
    );
    // Audit metadata must never carry the result body.
    assert!(!ctx.metadata.keys().any(|key| key.contains("result_body")));
    assert!(!ctx.metadata.contains_key("mcp.results"));
}

#[tokio::test]
async fn validate_tool_results_accepts_content_only_json_text() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 120).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 121,
        "result": {
            "content": [{
                "type": "text",
                "text": "{\"temperature\":18.0,\"conditions\":\"Clear\"}"
            }]
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn validate_tool_results_rejects_mixed_structured_and_content_disagreement() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 130).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 131,
        "result": {
            "content": [{
                "type": "text",
                "text": "{\"temperature\":1.0,\"conditions\":\"A\"}"
            }],
            "structuredContent": {
                "temperature": 2.0,
                "conditions": "B"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
}

#[tokio::test]
async fn validate_tool_results_preserves_tool_execution_errors() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 140).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 141,
        "result": {
            "content": [{ "type": "text", "text": "API rate limit exceeded" }],
            "isError": true
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn validate_tool_results_preserves_json_rpc_protocol_errors() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    for (offset, response_id) in [Value::Null, json!("upstream"), json!(151)]
        .into_iter()
        .enumerate()
    {
        let mut ctx =
            route_validated_tool_call(&plugin, &session_id, 150 + offset as i64 * 2).await;
        let upstream_response = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": response_id,
            "error": {
                "code": -32603,
                "message": "Internal error",
                "data": {"retryable": false}
            }
        }))
        .unwrap();
        let headers = known_json_response_headers(&upstream_response);
        let result = plugin
            .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "null, string, and numeric JSON-RPC ids must be preserved"
        );
    }
}

#[tokio::test]
async fn validate_tool_results_rejects_malformed_json_rpc_protocol_errors() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    // An output-validation refusal names the ADMITTED REQUEST id (JSON-RPC 2.0
    // section 5): the gateway knows exactly which call is still pending, and the
    // id a malformed upstream envelope claims is untrusted — reflecting it would
    // answer an id the client never sent. Only a request that admitted no
    // singleton id is eligible for `id: null`.
    let malformed = [
        (
            "non-object envelope",
            json!(["not", "a", "response"]),
            json!(161),
        ),
        (
            "missing jsonrpc",
            json!({"id": 1, "error": {"code": -32603, "message": "bad"}}),
            json!(163),
        ),
        (
            "wrong jsonrpc",
            json!({"jsonrpc": "1.0", "id": 2, "error": {"code": -32603, "message": "bad"}}),
            json!(165),
        ),
        (
            "missing id",
            json!({"jsonrpc": "2.0", "error": {"code": -32603, "message": "bad"}}),
            json!(167),
        ),
        (
            "object id",
            json!({"jsonrpc": "2.0", "id": {}, "error": {"code": -32603, "message": "bad"}}),
            json!(169),
        ),
        (
            "array id",
            json!({"jsonrpc": "2.0", "id": [], "error": {"code": -32603, "message": "bad"}}),
            json!(171),
        ),
        (
            "boolean id",
            json!({"jsonrpc": "2.0", "id": true, "error": {"code": -32603, "message": "bad"}}),
            json!(173),
        ),
        (
            "non-integer error code",
            json!({"jsonrpc": "2.0", "id": 3, "error": {"code": 1.5, "message": "bad"}}),
            json!(175),
        ),
        (
            "non-string error message",
            json!({"jsonrpc": "2.0", "id": 4, "error": {"code": -32603, "message": 4}}),
            json!(177),
        ),
    ];

    for (offset, (case, upstream_value, expected_id)) in malformed.into_iter().enumerate() {
        // The table names the id of the request THIS iteration dispatches:
        // `route_validated_tool_call` sends its tools/call under `base + 1`.
        let base = 160 + offset as i64 * 2;
        assert_eq!(expected_id, json!(base + 1), "{case}");
        let mut ctx = route_validated_tool_call(&plugin, &session_id, base).await;
        let upstream_response = serde_json::to_vec(&upstream_value).unwrap();
        let headers = known_json_response_headers(&upstream_response);
        let (status, body, _) = reject_json(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
                .await,
        );
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], -32012, "{case}");
        assert_eq!(body["id"], expected_id, "{case}");
    }
}

#[tokio::test]
async fn validate_tool_results_rejects_result_and_error_bypass() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 155).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 156,
        "result": {
            "structuredContent": {
                "temperature": "not-a-number",
                "conditions": "sunny"
            }
        },
        "error": { "code": -32603, "message": "mask the invalid result" }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    assert_eq!(body["id"], 156);
}

#[tokio::test]
async fn validate_tool_results_rejects_malformed_json_rpc_result_envelopes() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let valid_result = json!({
        "structuredContent": {
            "temperature": 22.5,
            "conditions": "Clear"
        }
    });
    // The same contract as the protocol-error corpus above: the refusal carries
    // the admitted REQUEST id, never the id the malformed envelope claimed.
    let malformed = [
        (
            "missing jsonrpc",
            json!({"id": 157, "result": valid_result}),
            json!(221),
        ),
        (
            "wrong jsonrpc",
            json!({"jsonrpc": "1.0", "id": 158, "result": valid_result}),
            json!(223),
        ),
        (
            "missing id",
            json!({"jsonrpc": "2.0", "result": valid_result}),
            json!(225),
        ),
        (
            "object id",
            json!({"jsonrpc": "2.0", "id": {}, "result": valid_result}),
            json!(227),
        ),
        (
            "array id",
            json!({"jsonrpc": "2.0", "id": [], "result": valid_result}),
            json!(229),
        ),
        (
            "boolean id",
            json!({"jsonrpc": "2.0", "id": false, "result": valid_result}),
            json!(231),
        ),
    ];

    for (offset, (case, upstream_value, expected_id)) in malformed.into_iter().enumerate() {
        // The table names the id of the request THIS iteration dispatches:
        // `route_validated_tool_call` sends its tools/call under `base + 1`.
        let base = 220 + offset as i64 * 2;
        assert_eq!(expected_id, json!(base + 1), "{case}");
        let mut ctx = route_validated_tool_call(&plugin, &session_id, base).await;
        let upstream_response = serde_json::to_vec(&upstream_value).unwrap();
        let headers = known_json_response_headers(&upstream_response);
        let (status, body, _) = reject_json(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
                .await,
        );
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], -32012, "{case}");
        assert_eq!(body["id"], expected_id, "{case}");
    }
}

#[tokio::test]
async fn validate_tool_results_rejects_malformed_and_oversized_results() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["validation"]["max_upstream_response_bytes"] = json!(4 * 1024);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 160).await;

    let malformed = br#"{"jsonrpc":"2.0","id":161,"result":"#;
    let headers = known_json_response_headers(malformed);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, malformed)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    assert_eq!(body["id"], json!(161));

    let oversized = vec![b'x'; 8 * 1024];
    let oversized_headers = known_json_response_headers(&oversized);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &oversized_headers, &oversized)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    // The oversized body carries no readable id at all; the retained request id
    // is what keeps the client's pending call correlated.
    assert_eq!(body["id"], json!(161));
}

#[tokio::test]
async fn validate_tool_results_rejects_uninspectable_response_headers() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let valid_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 171,
        "result": {
            "structuredContent": {
                "temperature": 22.5,
                "conditions": "Clear"
            }
        }
    }))
    .unwrap();
    let mut valid_ctx = route_validated_tool_call(&plugin, &session_id, 170).await;
    let mut valid_headers = known_json_response_headers(&valid_body);
    assert!(matches!(
        plugin
            .after_proxy(&mut valid_ctx, 200, &mut valid_headers)
            .await,
        PluginResult::Continue
    ));

    let cases = [
        (
            "event stream",
            HashMap::from([
                ("content-type".to_string(), "text/event-stream".to_string()),
                ("content-length".to_string(), "128".to_string()),
            ]),
        ),
        (
            "non-JSON",
            HashMap::from([
                ("content-type".to_string(), "text/plain".to_string()),
                ("content-length".to_string(), "128".to_string()),
            ]),
        ),
        (
            "encoded",
            HashMap::from([
                ("content-type".to_string(), "application/json".to_string()),
                ("content-length".to_string(), "128".to_string()),
                ("content-encoding".to_string(), "gzip".to_string()),
            ]),
        ),
        (
            "missing content-length",
            HashMap::from([("content-type".to_string(), "application/json".to_string())]),
        ),
        (
            "malformed content-length",
            HashMap::from([
                ("content-type".to_string(), "application/json".to_string()),
                ("content-length".to_string(), "not-a-size".to_string()),
            ]),
        ),
        (
            "oversized content-length",
            HashMap::from([
                ("content-type".to_string(), "application/json".to_string()),
                (
                    "content-length".to_string(),
                    (4 * 1024 * 1024 + 1).to_string(),
                ),
            ]),
        ),
    ];
    for (offset, (case, mut headers)) in cases.into_iter().enumerate() {
        let request_id = 172 + offset as i64 * 2;
        let mut ctx = route_validated_tool_call(&plugin, &session_id, request_id).await;
        let (status, body, _) = reject_json(plugin.after_proxy(&mut ctx, 200, &mut headers).await);
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], -32012, "{case}");
        // A header-time refusal is authored with no response body to read an id
        // from, so it must name the admitted request the client is waiting on.
        assert_eq!(body["id"], json!(request_id + 1), "{case}");
    }
}

#[tokio::test]
async fn validate_tool_results_skips_tools_with_invalid_output_schema() {
    let server = start_mcp_output_schema_tool_server(json!({
        "$ref": "https://example.invalid/schemas/weather.json"
    }))
    .await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let tools = aggregate_tool_names(&plugin, &session_id, 180).await;
    assert!(
        tools.is_empty(),
        "tools with non-local outputSchema $ref must be refused at catalog admission: {tools:?}"
    );
}

#[tokio::test]
async fn disabled_tool_result_validation_keeps_tools_with_unusable_output_schema() {
    let server = start_mcp_output_schema_tool_server(json!({
        "$ref": "https://example.invalid/schemas/weather.json"
    }))
    .await;
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["validation"]["validate_tool_results"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let tools = aggregate_tool_names(&plugin, &session_id, 185).await;
    assert_eq!(
        tools,
        vec!["github.create_pr"],
        "default-off result validation must preserve the legacy catalog even when an upstream advertises an unusable outputSchema"
    );
}

#[tokio::test]
async fn validate_tool_results_reload_update_and_delete_change_enforcement() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let upstream = format!("{}/mcp", server.uri());

    let enabled = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&upstream),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&enabled).await;
    let mut ctx = route_validated_tool_call(&enabled, &session_id, 190).await;
    let invalid = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 191,
        "result": { "structuredContent": { "temperature": "nope" } }
    }))
    .unwrap();
    let headers = known_json_response_headers(&invalid);
    assert!(matches!(
        enabled
            .on_final_response_body(&mut ctx, 200, &headers, &invalid)
            .await,
        PluginResult::Reject { .. }
    ));

    // Reload/update: reconstruct without validation — same invalid body passes.
    let mut disabled_config = aggregate_output_validation_config(&upstream);
    disabled_config["validation"]["validate_tool_results"] = json!(false);
    let disabled = create_plugin("mcp_gateway", &disabled_config)
        .unwrap()
        .unwrap();
    let session_id = initialize(&disabled).await;
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 192,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let _ = aggregate_tool_names(&disabled, &session_id, 193).await;
    let (mut ctx, mut headers_map) = mcp_ctx(request_body.clone());
    headers_map.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        disabled.before_proxy(&mut ctx, &mut headers_map).await,
        PluginResult::Continue
    ));
    assert!(
        !disabled.may_enforce_response_body_policy(&ctx),
        "disabled validation must not claim tool-result enforcement"
    );
    let result = disabled
        .on_final_response_body(&mut ctx, 200, &headers, &invalid)
        .await;
    assert!(matches!(result, PluginResult::Continue));

    // Delete: dropping the plugin removes enforcement entirely.
    drop(enabled);
    drop(disabled);
}

#[tokio::test]
async fn validate_tool_results_output_schema_change_hides_until_configured() {
    let list_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&list_hits);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "init",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "github", "version": "1.0.0" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_req: &wiremock::Request| {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            let output_schema = if n == 0 {
                weather_output_schema()
            } else {
                json!({
                    "type": "object",
                    "required": ["temperature", "conditions", "humidity"],
                    "properties": {
                        "temperature": { "type": "number" },
                        "conditions": { "type": "string" },
                        "humidity": { "type": "number" }
                    }
                })
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "tools",
                "result": {
                    "tools": [{
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "required": ["repo"],
                            "properties": { "repo": { "type": "string" } }
                        },
                        "outputSchema": output_schema
                    }]
                }
            }))
        })
        .mount(&server)
        .await;

    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    config["discovery"]["on_schema_change"] = json!("hide_until_configured");
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 200).await,
        vec!["github.create_pr"]
    );
    // Force refresh so the changed outputSchema is observed.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        aggregate_tool_names(&plugin, &session_id, 201)
            .await
            .is_empty(),
        "outputSchema drift under hide_until_configured must hide the tool"
    );
}

#[tokio::test]
async fn validate_tool_results_batch_tools_call_still_singleton_only() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let batch = json!([
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "github.create_pr",
                "arguments": { "repo": "payments-api" }
            }
        }
    ]);
    let (mut ctx, mut headers) = mcp_ctx(batch);
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(body.is_array());
    assert_eq!(body[0]["error"]["code"], -32009);
}

async fn start_mcp_tool_server_without_output_schema() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "init",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "github", "version": "1.0.0" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": {
                "tools": [{
                    "name": "create_pr",
                    "description": "Create a pull request",
                    "inputSchema": {
                        "type": "object",
                        "required": ["repo"],
                        "properties": { "repo": { "type": "string" } }
                    }
                }]
            }
        })))
        .mount(&server)
        .await;
    server
}

fn deeply_nested_output_schema(depth: usize) -> Value {
    let mut node = json!({"type": "string"});
    for _ in 0..depth {
        node = json!({ "properties": { "n": node } });
    }
    node
}

fn node_budget_output_schema(property_count: usize) -> Value {
    let mut properties = serde_json::Map::new();
    for index in 0..property_count {
        properties.insert(format!("f{index}"), json!({ "type": "string" }));
    }
    json!({
        "type": "object",
        "properties": Value::Object(properties)
    })
}

/// A schema whose `$defs` form a chain of local `$ref`s, each pointing at the
/// next. The document stays flat — three levels and two nodes per link — so it
/// sits far inside the nesting and node budgets, and only the schema-walk depth
/// budget can refuse it. Without that budget the audit recurses one stack frame
/// per link while building the catalog on the request path.
fn ref_chain_output_schema(links: usize) -> Value {
    let mut defs = serde_json::Map::new();
    for index in 0..links {
        defs.insert(
            format!("d{index}"),
            json!({ "$ref": format!("#/$defs/d{}", index + 1) }),
        );
    }
    defs.insert(format!("d{links}"), json!({ "type": "object" }));
    json!({
        "$ref": "#/$defs/d0",
        "$defs": Value::Object(defs)
    })
}

/// A flat local-reference chain whose definitions are traversed from the leaf
/// toward the root before the longest path is reached. A single global
/// `visited` set would incorrectly skip each already-seen target and admit the
/// long path; depth-aware memoization must audit it again at the deeper depth.
fn previsited_ref_chain_output_schema(links: usize) -> Value {
    let mut defs = serde_json::Map::new();
    defs.insert("d0000".to_string(), json!({ "type": "object" }));
    for index in 1..=links {
        defs.insert(
            format!("d{index:04}"),
            json!({ "$ref": format!("#/$defs/d{:04}", index - 1) }),
        );
    }
    json!({
        "$defs": Value::Object(defs),
        "allOf": [{ "$ref": format!("#/$defs/d{links:04}") }]
    })
}

fn recursive_local_ref_output_schema() -> Value {
    json!({
        "$defs": {
            "node": {
                "type": "object",
                "properties": {
                    "child": { "$ref": "#/$defs/node" }
                }
            },
            "encoded target": {
                "type": "string",
                "const": "decoded"
            }
        },
        "type": "object",
        "required": ["temperature", "conditions", "encoded"],
        "properties": {
            "temperature": { "type": "number" },
            "conditions": { "type": "string" },
            "tree": { "$ref": "#/$defs/node" },
            "echo": { "$ref": "#" },
            "encoded": { "$ref": "#/$defs/encoded%20target" },
            "tags": {
                "type": "array",
                "items": { "type": "string" },
                "prefixItems": [{ "type": "string" }],
                "contains": { "type": "string" }
            },
            "meta": {
                "type": "object",
                "additionalProperties": { "type": "string" },
                "propertyNames": { "type": "string" },
                "unevaluatedProperties": false
            }
        },
        "allOf": [{ "type": "object" }],
        "anyOf": [{ "type": "object" }],
        "oneOf": [{ "type": "object" }],
        "not": { "type": "array" }
    })
}

#[tokio::test]
async fn validate_tool_results_skips_tools_for_output_schema_security_boundaries() {
    let cases = [
        ("non-object schema", json!("not-a-schema")),
        ("null schema", Value::Null),
        ("array schema", json!([])),
        ("non-string $ref", json!({ "$ref": ["#/$defs/x"] })),
        ("non-string $dynamicRef", json!({ "$dynamicRef": 12 })),
        (
            "non-local $id",
            json!({
                "type": "object",
                "$id": "https://example.invalid/schemas/weather.json"
            }),
        ),
        ("non-string $id", json!({ "type": "object", "$id": 7 })),
        (
            "non-local id",
            json!({
                "type": "object",
                "id": "https://example.invalid/legacy-id"
            }),
        ),
        ("non-string id", json!({ "type": "object", "id": false })),
        (
            "$vocabulary refused",
            json!({
                "type": "object",
                "$vocabulary": { "https://json-schema.org/draft/2020-12/vocab/core": true }
            }),
        ),
        ("non-pointer local $ref", json!({ "$ref": "#foo" })),
        (
            "non-UTF-8 local $ref fragment",
            json!({ "$ref": "#/$defs/%FF" }),
        ),
        (
            "missing local $ref target",
            json!({ "$ref": "#/$defs/missing" }),
        ),
        (
            "properties keyword not an object",
            json!({ "type": "object", "properties": true }),
        ),
        (
            "allOf keyword not an array",
            json!({ "type": "object", "allOf": true }),
        ),
        (
            "tuple-form items keyword",
            json!({
                "type": "array",
                "items": [{ "type": "string" }, { "type": "number" }]
            }),
        ),
        ("schema deeper than budget", deeply_nested_output_schema(40)),
        (
            "schema wider than node budget",
            node_budget_output_schema(10_100),
        ),
        (
            "local $ref chain longer than the schema-walk budget",
            ref_chain_output_schema(512),
        ),
        (
            "previsited local $ref chain longer than the schema-walk budget",
            previsited_ref_chain_output_schema(512),
        ),
    ];

    for (offset, (case, schema)) in cases.into_iter().enumerate() {
        let server = start_mcp_output_schema_tool_server(schema).await;
        let plugin = create_plugin(
            "mcp_gateway",
            &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
        )
        .unwrap()
        .unwrap();
        let session_id = initialize(&plugin).await;
        let tools = aggregate_tool_names(&plugin, &session_id, 900 + offset as i64).await;
        assert!(
            tools.is_empty(),
            "{case}: hostile or unusable outputSchema must be refused at catalog admission, got {tools:?}"
        );
    }
}

#[tokio::test]
async fn validate_tool_results_accepts_local_ref_and_combinator_output_schema() {
    let server = start_mcp_output_schema_tool_server(recursive_local_ref_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 930).await,
        vec!["github.create_pr"],
        "local $ref / combinator outputSchema must compile at catalog admission"
    );

    let mut ctx = route_validated_tool_call(&plugin, &session_id, 931).await;
    assert!(
        plugin.may_replace_rejection_response(),
        "SSE/uninspectable tool-result rejects must be replaceable under enforcement"
    );
    assert!(
        plugin.rejection_replacement_is_final_body_policy_terminal(),
        "the fixed JSON-RPC rejection envelope is the final gateway terminal"
    );
    assert!(
        plugin.may_enforce_response_body_policy(&ctx),
        "routed tools/call with a compiled outputSchema must stage private enforcement"
    );
    assert!(
        plugin.enforces_response_body_policy(&ctx, Some("application/json"), &[]),
        "enforces_response_body_policy must mirror may_enforce once private state is set"
    );

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 932,
        "result": {
            "structuredContent": {
                "temperature": 19.5,
                "conditions": "Overcast",
                "encoded": "decoded",
                "tree": { "child": { "child": {} } },
                "tags": ["a"],
                "meta": { "source": "unit" }
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("pass")
    );
}

#[tokio::test]
async fn validate_tool_results_without_output_schema_does_not_stage_enforcement() {
    let server = start_mcp_tool_server_without_output_schema().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 940).await,
        vec!["github.create_pr"],
        "tools that omit outputSchema must remain in the catalog when validation is enabled"
    );

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": 941,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        !plugin.may_enforce_response_body_policy(&ctx),
        "omitted outputSchema must not set private mcp_validate_tool_result enforcement"
    );
    assert!(!plugin.enforces_response_body_policy(&ctx, None, &[]));

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 941,
        "result": {
            "content": [{ "type": "text", "text": "created" }]
        }
    }))
    .unwrap();
    let response_headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn validate_tool_results_rejects_unusable_caller_visible_representations() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let cases = [
        (
            "missing structuredContent and JSON text",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{ "type": "text", "text": "plain prose only" }]
                }
            }),
        ),
        (
            "content is not an array",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": { "type": "text", "text": "{\"temperature\":1,\"conditions\":\"x\"}" }
                }
            }),
        ),
        (
            "text content missing text field",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "content": [{ "type": "text" }]
                }
            }),
        ),
        (
            "multiple JSON text content blocks",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "content": [
                        { "type": "text", "text": "{\"temperature\":1,\"conditions\":\"a\"}" },
                        { "type": "image", "data": "ignored" },
                        { "text": "no-type-ignored" },
                        { "type": "text", "text": "{\"temperature\":2,\"conditions\":\"b\"}" }
                    ]
                }
            }),
        ),
        (
            "empty result object",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "result": {}
            }),
        ),
    ];

    for (offset, (case, upstream_value)) in cases.into_iter().enumerate() {
        let mut ctx =
            route_validated_tool_call(&plugin, &session_id, 950 + offset as i64 * 2).await;
        let upstream_response = serde_json::to_vec(&upstream_value).unwrap();
        let headers = known_json_response_headers(&upstream_response);
        let (status, body, _) = reject_json(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
                .await,
        );
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], -32012, "{case}");
        assert_eq!(
            ctx.metadata
                .get("mcp.result_schema_validation")
                .map(String::as_str),
            Some("fail"),
            "{case}"
        );
        assert!(
            !ctx.metadata.keys().any(|key| key.contains("result_body")),
            "{case}: rejection metadata must never carry result bodies"
        );
    }
}

#[tokio::test]
async fn validate_tool_results_accepts_structured_with_non_json_companion_text() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 970).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 971,
        "result": {
            "content": [
                { "type": "text", "text": "human summary, not JSON" },
                {
                    "type": "text",
                    "text": "{\"temperature\":11.0,\"conditions\":\"Fog\"}"
                }
            ],
            "structuredContent": {
                "temperature": 11.0,
                "conditions": "Fog"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&upstream_response);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("pass")
    );
}

#[tokio::test]
async fn validate_tool_results_rejects_duplicate_json_keys() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    // Raw bytes: serde_json keeps last-wins while other MCP clients may keep
    // first-wins. Ambiguous documents must fail closed before materialization.
    let cases: &[(&str, &[u8])] = &[
        (
            "top-level duplicate result",
            br#"{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"temperature":22.5,"conditions":"ok"}},"result":{"isError":true,"content":[{"type":"text","text":"bypass"}]}}"#,
        ),
        (
            "nested duplicate structuredContent member",
            br#"{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"temperature":22.5,"conditions":"ok","nested":{"a":1,"a":2}}}}"#,
        ),
        (
            "escaped-equivalent structuredContent key",
            br#"{"jsonrpc":"2.0","id":3,"result":{"structuredContent":{"temperature":22.5,"conditions":"ok"},"\u0073tructuredContent":{"temperature":"bad","conditions":"x"}}}"#,
        ),
        (
            "duplicate member inside JSON text content",
            br#"{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"{\"temperature\":\"bad\",\"temperature\":22.5,\"conditions\":\"ok\"}"},{"type":"text","text":"human summary"}]}}"#,
        ),
    ];

    for (offset, (case, body)) in cases.iter().enumerate() {
        let mut ctx =
            route_validated_tool_call(&plugin, &session_id, 980 + offset as i64 * 2).await;
        let headers = known_json_response_headers(body);
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    body,
                    Some("application/json"),
                    &headers,
                )
                .await
                .is_none(),
            "{case}: response rewrite must not materialize ambiguous raw JSON"
        );
        let (status, response, _) = reject_json(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, body)
                .await,
        );
        assert_eq!(status, 200, "{case}");
        assert_eq!(response["error"]["code"], -32012, "{case}");
        assert_eq!(
            response["error"]["message"], "Invalid MCP tool result",
            "{case}"
        );
        assert_eq!(
            ctx.metadata
                .get("mcp.result_schema_validation")
                .map(String::as_str),
            Some("fail"),
            "{case}"
        );
        assert!(
            !ctx.metadata.keys().any(|key| key.contains("result_body")),
            "{case}: rejection metadata must never carry result bodies"
        );
        assert!(
            !format!("{response:?}").contains("bypass")
                && !format!("{response:?}").contains("temperature"),
            "{case}: client error must never echo ambiguous body content"
        );
    }
}

#[tokio::test]
async fn validate_tool_results_rejects_malformed_is_error_escape() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let rejected = [
        (
            "non-boolean string isError",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "isError": "true",
                    "structuredContent": {
                        "temperature": "hot",
                        "conditions": "sunny"
                    }
                }
            }),
        ),
        (
            "non-boolean numeric isError",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "isError": 1,
                    "structuredContent": {
                        "temperature": "hot",
                        "conditions": "sunny"
                    }
                }
            }),
        ),
        (
            "isError true without content",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "isError": true,
                    "structuredContent": {
                        "temperature": "hot",
                        "conditions": "sunny"
                    }
                }
            }),
        ),
        (
            "isError true with non-array content",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "isError": true,
                    "content": { "type": "text", "text": "not an array" }
                }
            }),
        ),
    ];

    for (offset, (case, upstream_value)) in rejected.into_iter().enumerate() {
        let mut ctx =
            route_validated_tool_call(&plugin, &session_id, 1000 + offset as i64 * 2).await;
        let upstream_response = serde_json::to_vec(&upstream_value).unwrap();
        let headers = known_json_response_headers(&upstream_response);
        let (status, body, _) = reject_json(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, &upstream_response)
                .await,
        );
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], -32012, "{case}");
        assert_eq!(
            ctx.metadata
                .get("mcp.result_schema_validation")
                .map(String::as_str),
            Some("fail"),
            "{case}"
        );
    }

    // isError:false still runs ordinary outputSchema validation.
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 1020).await;
    let invalid_with_false = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1021,
        "result": {
            "isError": false,
            "structuredContent": {
                "temperature": "hot",
                "conditions": "sunny"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&invalid_with_false);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &invalid_with_false)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
}

#[tokio::test]
async fn validate_tool_results_pinned_validator_ignores_public_rewrite_metadata() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut ctx = route_validated_tool_call(&plugin, &session_id, 1030).await;
    assert!(
        ferrum_edge::_test_support::mcp_validate_tool_result_is_some_for_test(&ctx),
        "dispatch must pin a private outputSchema validator"
    );

    // Sibling-writable public rewrite metadata must not disable or rebind
    // the pinned validator. Old code re-resolved through these keys.
    ctx.metadata.remove("mcp.needs_response_rewrite");
    ctx.metadata.remove("mcp.response_rewrite.method");
    ctx.metadata.remove("mcp.response_rewrite.server_id");
    ctx.metadata.remove("mcp.response_rewrite.session");
    ctx.metadata.insert(
        "mcp.response_rewrite.catalog_version".to_string(),
        "999999".to_string(),
    );
    ctx.metadata.insert(
        "mcp.response_rewrite.session".to_string(),
        "forged-session".to_string(),
    );
    assert!(
        plugin.should_buffer_response_body(&ctx),
        "clearing public rewrite metadata must not release a privately governed tool result"
    );

    let valid = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1031,
        "result": {
            "structuredContent": {
                "temperature": 21.0,
                "conditions": "Clear"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&valid);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &valid)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "pinned validator must still accept a valid payload after public rewrite metadata is forged"
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("pass")
    );

    let mut ctx = route_validated_tool_call(&plugin, &session_id, 1032).await;
    ctx.metadata.remove("mcp.response_rewrite.session");
    ctx.metadata.remove("mcp.response_rewrite.catalog_version");
    let invalid = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1033,
        "result": {
            "structuredContent": {
                "temperature": "hot",
                "conditions": "sunny"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&invalid);
    let (status, body, _) = reject_json(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &invalid)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    assert!(
        plugin.may_enforce_response_body_policy(&ctx),
        "clearing public rewrite metadata must not disable private enforcement"
    );
}

#[tokio::test]
async fn validate_tool_results_pinned_validator_survives_catalog_refresh_and_clone() {
    let list_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&list_hits);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "init",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "github", "version": "1.0.0" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_req: &wiremock::Request| {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            // First catalog: weather schema (temperature + conditions).
            // Later catalogs: stricter schema that also requires humidity.
            let output_schema = if n == 0 {
                weather_output_schema()
            } else {
                json!({
                    "type": "object",
                    "required": ["temperature", "conditions", "humidity"],
                    "properties": {
                        "temperature": { "type": "number" },
                        "conditions": { "type": "string" },
                        "humidity": { "type": "number" }
                    }
                })
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "tools",
                "result": {
                    "tools": [{
                        "name": "create_pr",
                        "inputSchema": {
                            "type": "object",
                            "required": ["repo"],
                            "properties": { "repo": { "type": "string" } }
                        },
                        "outputSchema": output_schema
                    }]
                }
            }))
        })
        .mount(&server)
        .await;

    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["discovery"]["cache_ttl_seconds"] = json!(1);
    // Keep the tool published under the refreshed (stricter) schema so this
    // proves the in-flight pin is not replaced by a catalog re-lookup.
    config["discovery"]["on_schema_change"] = json!("allow");
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 1040).await,
        vec!["github.create_pr"]
    );

    let mut ctx = route_validated_tool_call(&plugin, &session_id, 1041).await;
    assert!(ferrum_edge::_test_support::mcp_validate_tool_result_is_some_for_test(&ctx));

    let clone = ferrum_edge::_test_support::clone_for_final_request_body_hooks_for_test(&mut ctx);
    assert!(
        ferrum_edge::_test_support::mcp_validate_tool_result_ptr_eq_for_test(&ctx, &clone),
        "compatibility clone must carry the same pinned validator Arc"
    );
    assert!(plugin.may_enforce_response_body_policy(&clone));

    // Expire the catalog and refresh so a new schema is published while this
    // request is still in flight with its dispatch-time pin.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1043).await;
    assert!(
        list_hits.load(Ordering::SeqCst) >= 2,
        "catalog refresh must observe the stricter schema"
    );

    // Payload valid under the pinned weather schema but missing humidity
    // required by the refreshed catalog. In-flight pin must still accept it.
    let weather_only = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1042,
        "result": {
            "structuredContent": {
                "temperature": 16.0,
                "conditions": "Windy"
            }
        }
    }))
    .unwrap();
    let headers = known_json_response_headers(&weather_only);
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, &weather_only)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "catalog refresh must not replace an in-flight request's pinned validator"
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.result_schema_validation")
            .map(String::as_str),
        Some("pass")
    );
}

/// Build the GET context and headers for an aggregate SSE attach.
fn sse_get_ctx(
    session_id: Option<&str>,
    accept: Option<&str>,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let mut ctx = create_test_context();
    ctx.method = "GET".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::new();
    if let Some(accept) = accept {
        headers.insert("accept".to_string(), accept.to_string());
    }
    if let Some(session_id) = session_id {
        headers.insert("mcp-session-id".to_string(), session_id.to_string());
    }
    (ctx, headers)
}

/// The ordinary well-formed aggregate SSE attach.
fn sse_get(
    session_id: &str,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    sse_get_ctx(Some(session_id), Some("text/event-stream"))
}

fn sse_body(ctx: &mut ferrum_edge::plugins::RequestContext) -> AggregateSseBody {
    let listener = take_mcp_aggregate_sse_listener_for_test(ctx)
        .expect("SSE listener staged on the request context");
    listener.take_body().expect("body claimed exactly once")
}

async fn sse_drain_until(body: &mut AggregateSseBody, wanted: &[&str], max: usize) -> String {
    let mut seen = String::new();
    let window = std::time::Duration::from_secs(2);
    for _ in 0..max {
        if wanted.iter().all(|needle| seen.contains(needle)) {
            break;
        }
        let Ok(frame) = tokio::time::timeout(window, body.next()).await else {
            break;
        };
        let Some(frame) = frame else {
            break;
        };
        let data = frame.unwrap().into_data().unwrap();
        seen.push_str(&String::from_utf8_lossy(&data));
    }
    seen
}

/// Drive the final client-visible response-body hook over the response the
/// proxy selected.
///
/// Aggregate delivery is decided entirely in this one phase: a request that was
/// routed upstream is answered with its own POST-attached event stream, and
/// everything else keeps the governed representation it arrived with.
async fn final_response_body(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    ctx: &mut ferrum_edge::plugins::RequestContext,
    status_code: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> PluginResult {
    plugin
        .on_final_response_body(ctx, status_code, headers, body)
        .await
}

/// The final client-visible response-body phase of Ferrum's synthetic rejection
/// lifecycle, driven over the exact representation `before_proxy` produced.
///
/// A gateway-authored answer is already complete at dispatch, so it normally
/// passes through unchanged; driving the phase anyway is what proves the hook
/// leaves it alone rather than reshaping it.
async fn finalize_synthetic_response(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    ctx: &mut ferrum_edge::plugins::RequestContext,
    dispatched: PluginResult,
) -> PluginResult {
    let (status_code, body, headers) = match dispatched {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => (status_code, body, headers),
        other => return other,
    };
    match final_response_body(plugin, ctx, status_code, &headers, body.as_bytes()).await {
        PluginResult::Continue => PluginResult::Reject {
            status_code,
            body,
            headers,
        },
        replacement => replacement,
    }
}

/// The POST-attached `text/event-stream` representation: status, exact body,
/// and the headers that select it.
fn post_stream(result: PluginResult) -> (u16, String, HashMap<String, String>) {
    match result {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => (
            status_code,
            String::from_utf8(body.to_vec()).expect("a POST-attached SSE body is UTF-8"),
            headers,
        ),
        other => panic!("expected a POST-attached SSE response, got {other:?}"),
    }
}

/// The single JSON-RPC message a POST-attached event stream carried.
fn post_stream_message(body: &str) -> Value {
    let data = body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .expect("the POST stream must carry exactly one data line");
    serde_json::from_str(data).expect("the event payload is JSON")
}

/// The `Last-Event-ID` cursor a POST-attached stream published, so a test can
/// resume it exactly as a client whose connection broke would.
fn post_stream_event_id(body: &str) -> String {
    body.lines()
        .find_map(|line| line.strip_prefix("id: "))
        .expect("a POST-attached event must publish its resumption cursor")
        .to_string()
}

/// The proxy pipeline's RETENTION boundary for a POST-attached SSE response.
///
/// `mcp_gateway` only STAGES the response: the framed bytes go back on the POST
/// immediately, but nothing becomes `Last-Event-ID` replay history until the
/// proxy (or the native-H3 writer) commits the staged reservation, which it does
/// only after the authoritative final response-header/body policy and the
/// pre-commit authorization gate have accepted exactly those bytes. These tests
/// drive the plugin without the proxy, so they have to run that step themselves
/// — through the same predicate and settle call the pipeline uses. Returns
/// `true` when the response was retained.
///
/// How much of the PRODUCTION placement these tests reach, and what they cannot:
///
/// * The late final body/header policy re-close runs for real, through the
///   pipeline's own entry point (`enforce_late_final_response_policy_for_test`),
///   in both directions — an accepted representation and a refused one.
/// * An authorization terminal, a committed-hook replacement, and a rewritten
///   body are modelled by settling against the response those phases would
///   produce. The gate itself lives in `handle_proxy_request_inner` and needs a
///   full proxy request to run; what is provable here is that the shared
///   predicate refuses anything but the exact staged representation.
/// * A partial or failed native-H3 body write cannot be produced without a live
///   QUIC transport, so the H3-specific term is driven straight into the shared
///   settle call (`settle_mcp_sse_publication_undelivered_for_test`).
/// * The SYNTHETIC short-circuit lifecycle is driven by the marker the proxy
///   sets around that phase, which the H1/H2 and native-H3 reject writers share,
///   so one test covers both transports' writers.
fn commit_post_stream(
    ctx: &mut ferrum_edge::plugins::RequestContext,
    status: u16,
    body: &str,
    headers: &HashMap<String, String>,
) -> bool {
    settle_mcp_sse_publication_for_test(ctx, status, headers, body.as_bytes())
}

/// Assert the response really is an established event stream on the POST, with
/// no representation length invented for a body the client streams.
fn assert_post_attached_stream(status: u16, body: &str, headers: &HashMap<String, String>) {
    assert_eq!(status, 200, "a POST-attached stream is an ordinary 200");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/event-stream"),
        "the POST must answer with the event-stream representation"
    );
    assert!(
        body.starts_with(": mcp-sse\n\n"),
        "the stream must open with the established-stream comment: {body:?}"
    );
    assert!(
        body.ends_with("\n\n"),
        "the stream must end on a complete record: {body:?}"
    );
}

/// The `Accept` a conforming MCP client sends on a POST: it offers both
/// representations and lets the server choose (2025-11-25 transports).
const CLIENT_ACCEPTS_BOTH: &str = "application/json, text/event-stream";

fn accept_both_representations(headers: &mut HashMap<String, String>) {
    headers.insert("accept".to_string(), CLIENT_ACCEPTS_BOTH.to_string());
}

async fn ping(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: Value,
) -> PluginResult {
    ping_with_context(plugin, session_id, id).await.0
}

/// A `ping` driven through the complete gateway-authored lifecycle, returning
/// the request context so a test can assert the delivery outcome metadata.
async fn ping_with_context(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: Value,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "ping",
        "params": {}
    }));
    accept_both_representations(&mut headers);
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let dispatched = plugin.before_proxy(&mut ctx, &mut headers).await;
    let delivered = finalize_synthetic_response(plugin, &mut ctx, dispatched).await;
    (delivered, ctx)
}

async fn cancel_notification(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    request_id: Value,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": request_id }
    }));
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

/// Aggregate plugin with the SSE surfaces explicitly enabled.
///
/// `sessions.sse_multiplexing` defaults to `false` because the session `GET`
/// listener is optional: with it off the gateway answers `405` on `GET` and
/// `application/json` on every POST, which is equally conforming. Every test
/// that exercises the event-stream surfaces opts in exactly as an operator must.
fn mcp_plugin() -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({ "sse_multiplexing": true });
    create_plugin("mcp_gateway", &config).unwrap().unwrap()
}

/// The session `GET` stream is the server-to-client channel. A request that
/// arrived on a POST is answered on that POST and never appears here.
#[tokio::test]
async fn aggregate_sse_get_listener_never_carries_a_post_response() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_raw(result);
    assert_eq!(status, 200);
    assert!(body.is_empty());
    let content_type = response_headers.get("content-type");
    assert_eq!(content_type.map(String::as_str), Some("text/event-stream"));
    // A long-lived event stream never advertises a representation length.
    assert!(!response_headers.contains_key("content-length"));
    let decision = ctx.metadata.get("mcp.route_decision");
    assert_eq!(decision.map(String::as_str), Some("sse_listener"));

    let mut stream = sse_body(&mut ctx);

    // Two request identities of DIFFERENT JSON-RPC types. Both are answered by
    // the gateway itself, so both stay plain JSON on their own POST.
    for id in [json!("stream-a"), json!(7)] {
        let (delivered, post_ctx) = ping_with_context(&plugin, &session_id, id.clone()).await;
        let (status, body, response_headers) = reject_json(delivered);
        assert_eq!(status, 200, "a ready result answers on its own POST");
        assert_eq!(body["id"], id);
        assert_eq!(
            response_headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "a result the gateway already holds needs no event stream"
        );
        assert_eq!(
            post_ctx
                .metadata
                .get("mcp.sse.delivery")
                .map(String::as_str),
            Some("inline")
        );
        assert!(!mcp_sse_stream_is_open_for_test(&post_ctx));
    }

    // The listener is established and idle: the greeting is all it ever saw.
    let seen = sse_drain_until(&mut stream, &["stream-a"], 2).await;
    assert!(seen.contains(": mcp-sse"));
    assert!(
        !seen.contains("stream-a") && !seen.contains("\"id\":7"),
        "a POST request's response must never reach the GET listener: {seen:?}"
    );
}

#[tokio::test]
async fn aggregate_sse_transport_construction_is_streaming_without_length() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (_, _, response_headers) = reject_raw(result);
    // The gateway-authored representation is what the transport adoption gate
    // checks on both the H1/H2 and the native H3 ladder.
    assert!(reject_headers_select_event_stream_for_test(
        &response_headers
    ));
    // A later plugin that replaced the representation loses adoption on both
    // ladders, so the lease is dropped and the session slot freed instead of a
    // JSON body being streamed as an event stream. A charset parameter still
    // matches; a lookalike type does not.
    let mut replaced = response_headers.clone();
    replaced.insert("content-type".to_string(), "application/json".to_string());
    assert!(!reject_headers_select_event_stream_for_test(&replaced));
    let mut parameterized = response_headers.clone();
    parameterized.insert(
        "content-type".to_string(),
        "text/event-stream; charset=utf-8".to_string(),
    );
    assert!(reject_headers_select_event_stream_for_test(&parameterized));
    let mut lookalike = response_headers.clone();
    lookalike.insert(
        "content-type".to_string(),
        "text/event-stream-x".to_string(),
    );
    assert!(!reject_headers_select_event_stream_for_test(&lookalike));

    let listener = take_mcp_aggregate_sse_listener_for_test(&mut ctx).unwrap();
    let built = build_aggregate_sse_reject_for_test(response_headers, listener);
    let (parts, mut response_body) = built;
    assert_eq!(parts.status.as_u16(), 200);
    // `ClientResponseFraming::Streaming` removes the field rather than
    // publishing an unverifiable length for bytes not yet written.
    assert!(!parts.headers.contains_key("content-length"));
    let content_type = parts.headers.get("content-type");
    assert_eq!(
        content_type.map(|value| value.as_bytes()),
        Some(b"text/event-stream".as_slice())
    );

    // The stream really is live: it opens with the established-stream comment
    // fed by the broker rather than by a copy of it.
    let window = std::time::Duration::from_secs(2);
    let first = tokio::time::timeout(window, response_body.frame()).await;
    let Ok(Some(Ok(frame))) = first else {
        panic!("the attached listener must produce its greeting");
    };
    let Ok(greeting) = frame.into_data() else {
        panic!("the greeting must be a DATA frame");
    };
    assert_eq!(greeting.as_ref(), b": mcp-sse\n\n");
}

#[tokio::test]
async fn aggregate_sse_replaced_rejection_releases_the_listener_slot() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(mcp_aggregate_sse_listener_is_staged_for_test(&ctx));

    // Dropping the request context is what happens when a later plugin
    // replaces the rejection: the lease must free the single-listener slot
    // instead of locking the session out.
    drop(ctx);
    let (mut retry_ctx, mut retry_headers) = sse_get(&session_id);
    let retried = plugin
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert_eq!(reject_raw(retried).0, 200);
}

#[tokio::test]
async fn aggregate_sse_get_fails_closed_on_accept_session_and_duplicate() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get_ctx(Some(&session_id), None);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 400);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("text/event-stream")
    );
    let reason = ctx.metadata.get("mcp.sse.error").map(String::as_str);
    assert_eq!(reason, Some("invalid_accept"));

    let (mut ctx, mut headers) = sse_get_ctx(None, Some("text/event-stream"));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_json(result).0, 400);
    let reason = ctx.metadata.get("mcp.sse.error").map(String::as_str);
    assert_eq!(reason, Some("missing_session"));

    let (mut ctx, mut headers) = sse_get("no-such-session");
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(result).0, 404);

    let (mut ctx, mut headers) = sse_get(&session_id);
    let first = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(first).0, 200);
    let _stream = sse_body(&mut ctx);

    let (mut dup_ctx, mut dup_headers) = sse_get(&session_id);
    let duplicate = plugin.before_proxy(&mut dup_ctx, &mut dup_headers).await;
    let (status, body, _) = reject_json(duplicate);
    assert_eq!(status, 409);
    assert!(body["error"].as_str().unwrap().contains("already attached"));
    let reason = dup_ctx.metadata.get("mcp.sse.error").map(String::as_str);
    assert_eq!(reason, Some("duplicate_listener"));
}

#[tokio::test]
async fn aggregate_sse_last_event_id_diagnostics_never_echo_the_value() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), "not-a-cursor".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 400);
    assert!(!body["error"].as_str().unwrap().contains("not-a-cursor"));
    let reason = ctx.metadata.get("mcp.sse.error").map(String::as_str);
    assert_eq!(reason, Some("last_event_id_invalid"));
    let resume = ctx.metadata.get("mcp.sse.resume_requested");
    assert_eq!(resume.map(String::as_str), Some("true"));
    // The raw header value never reaches metadata, whole or by length.
    for value in ctx.metadata.values() {
        assert!(!value.contains("not-a-cursor"));
    }
}

#[tokio::test]
async fn aggregate_sse_cancel_is_a_side_effect_with_fixed_tokens() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    // A completed identity: the ping opened it before dispatch and settled it
    // when the gateway answered on the POST.
    let (answered, ping_ctx) = ping_with_context(&plugin, &session_id, json!("to-cancel")).await;
    assert_eq!(reject_json(answered).0, 200);
    assert_eq!(
        ping_ctx.metadata.get("mcp.sse.stream").map(String::as_str),
        Some("open")
    );

    // A JSON-RPC notification is acknowledged either way; cancelling a
    // COMPLETED stream records a fixed token instead of changing the outcome.
    let id = json!("to-cancel");
    let (result, cancel_ctx) = cancel_notification(&plugin, &session_id, id).await;
    assert_eq!(reject_raw(result).0, 202);
    let outcome = cancel_ctx.metadata.get("mcp.sse.cancel");
    assert_eq!(outcome.map(String::as_str), Some("stream_completed"));

    // An unknown request id is likewise recorded, never fabricated.
    let id = json!("never-opened");
    let (result, unknown_ctx) = cancel_notification(&plugin, &session_id, id).await;
    assert_eq!(reject_raw(result).0, 202);
    let outcome = unknown_ctx.metadata.get("mcp.sse.cancel");
    assert_eq!(outcome.map(String::as_str), Some("unknown_stream"));
    // No gateway-authored diagnostic may echo the client-controlled request id.
    // Scoped to `mcp.*` on purpose: `request_body` is the caller-supplied body
    // text view this fixture seeds itself (see `mcp_ctx`), not something the
    // plugin wrote, so asserting over every metadata entry would only be
    // re-asserting the test's own input.
    for (key, value) in &unknown_ctx.metadata {
        if key.starts_with("mcp.") {
            assert!(
                !value.contains("never-opened"),
                "mcp metadata key {key} echoed the request id"
            );
        }
    }

    // An unrepresentable request id is refused as an identity, not coerced.
    let id = json!({ "not": "representable" });
    let (result, bad_ctx) = cancel_notification(&plugin, &session_id, id).await;
    assert_eq!(reject_raw(result).0, 202);
    let outcome = bad_ctx.metadata.get("mcp.sse.cancel");
    assert_eq!(outcome.map(String::as_str), Some("stream_id_invalid"));
}

#[tokio::test]
async fn aggregate_sse_delete_and_reload_end_the_listener() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
    let mut stream = sse_body(&mut ctx);

    let mut del_ctx = create_test_context();
    del_ctx.method = "DELETE".to_string();
    del_ctx.path = "/mcp".to_string();
    let mut del_headers = HashMap::new();
    del_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let deleted = plugin.before_proxy(&mut del_ctx, &mut del_headers).await;
    assert_eq!(reject_raw(deleted).0, 200);

    // Session DELETE must end the attached body, not leave it hanging.
    let window = std::time::Duration::from_secs(2);
    let mut ended = false;
    for _ in 0..4 {
        match tokio::time::timeout(window, stream.next()).await {
            Ok(None) => {
                ended = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(ended, "DELETE must end the attached SSE body");

    // A replacement generation starts empty: a prior session id is unknown.
    drop(plugin);
    let replacement = mcp_plugin();
    let (mut ctx, mut headers) = sse_get(&session_id);
    let stale = replacement.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(stale).0, 404);
}

#[tokio::test]
async fn aggregate_sse_disabled_keeps_the_405_and_transparent_forwards() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({ "sse_multiplexing": false });
    let disabled = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = sse_get_ctx(None, Some("text/event-stream"));
    let result = disabled.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 405);
    assert!(body["error"].as_str().unwrap().contains("disabled"));

    // Ordinary JSON responses are preserved when the SSE surfaces are off.
    let session_id = initialize(&disabled).await;
    let (pinged, ctx) = ping_with_context(&disabled, &session_id, json!("plain")).await;
    let (status, body, _) = reject_json(pinged);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("plain"));
    assert!(
        !ctx.metadata.contains_key("mcp.sse.stream"),
        "no stream identity may be opened while the SSE surfaces are off"
    );

    let transparent = transparent_config("http://github-mcp.example:8080/mcp");
    let plugin = create_plugin("mcp_gateway", &transparent).unwrap().unwrap();
    let (mut ctx, mut headers) = sse_get_ctx(None, Some("text/event-stream"));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.route_override_backend_scheme, Some(BackendScheme::Http));
}

/// A result the gateway already holds needs no stream, with or without a
/// listener attached: the POST gets `application/json`.
#[tokio::test]
async fn aggregate_sse_ready_result_answers_json_without_a_listener() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;
    let (pinged, ctx) = ping_with_context(&plugin, &session_id, json!("no-listener")).await;
    let (status, body, response_headers) = reject_json(pinged);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("no-listener"));
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    // The identity is still opened before dispatch — that is what bounds
    // per-session concurrency and makes a duplicate id refusable — and settled
    // as soon as the gateway answers.
    assert_eq!(
        ctx.metadata.get("mcp.sse.stream").map(String::as_str),
        Some("open")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&ctx));
    assert_eq!(
        ctx.metadata.get("mcp.sse.delivery").map(String::as_str),
        Some("inline")
    );
}

#[tokio::test]
async fn aggregate_sse_unrepresentable_id_falls_back_to_inline_json() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;

    // An object id is not a representable stream identity. The response is
    // still delivered — inline, on the POST — never silently dropped.
    let id = json!({ "not": "representable" });
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "ping",
        "params": {}
    }));
    accept_both_representations(&mut headers);
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!({ "not": "representable" }));
    let reason = ctx.metadata.get("mcp.sse.error").map(String::as_str);
    assert_eq!(reason, Some("stream_id_invalid"));
}

#[tokio::test]
async fn aggregate_sse_config_bounds_fail_closed_without_echoing_values() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({
        "sse_max_event_bytes": 100,
        "sse_max_retained_bytes": 50
    });
    let err = create_plugin("mcp_gateway", &config)
        .err()
        .expect("invalid SSE retention bounds must be rejected");
    assert!(err.contains("sessions.sse_max_event_bytes"));
    assert!(!err.contains("100"));

    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({ "sse_max_streams_per_session": 0 });
    let err = create_plugin("mcp_gateway", &config)
        .err()
        .expect("zero SSE stream capacity must be rejected");
    assert!(err.contains("sessions.sse_max_streams_per_session"));

    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({ "sse_keepalive_seconds": 4000 });
    let err = create_plugin("mcp_gateway", &config)
        .err()
        .expect("excessive SSE keepalive interval must be rejected");
    assert!(err.contains("sessions.sse_keepalive_seconds"));
}

/// Attach the session's one SSE listener and claim its body, the way the
/// transport does after `before_proxy` stages the lease.
async fn attach_sse_body(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
) -> AggregateSseBody {
    let (mut ctx, mut headers) = sse_get(session_id);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(result).0, 200, "SSE attach must succeed");
    sse_body(&mut ctx)
}

fn mcp_request(
    session_id: &str,
    id: Value,
    method: &str,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let (ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": {}
    }));
    accept_both_representations(&mut headers);
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    (ctx, headers)
}

fn weather_tool_result(id: i64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "structuredContent": { "temperature": 22.5, "conditions": "Partly cloudy" }
        }
    }))
    .unwrap()
}

/// An aggregate plugin with the SSE surfaces on, in front of a real tool server.
fn sse_tool_plugin(server: &MockServer) -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "sse_multiplexing": true });
    create_plugin("mcp_gateway", &config).unwrap().unwrap()
}

/// Route a real `tools/call` upstream, and prove the stream identity is open
/// BEFORE that dispatch happens.
///
/// `accept` is the client's own `Accept` header: a conforming MCP client offers
/// both representations and lets the server choose, and a client that offers
/// only JSON must be answered with JSON.
async fn route_tool_call_with_accept(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: i64,
    accept: &str,
) -> ferrum_edge::plugins::RequestContext {
    let request_body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "arguments": { "repo": "payments-api" }
        }
    });
    let (mut ctx, mut headers) = mcp_ctx(request_body.clone());
    headers.insert("accept".to_string(), accept.to_string());
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let routed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(routed, PluginResult::Continue),
        "tools/call must keep routing upstream"
    );
    let _ = plugin
        .transform_request_body_with_context(
            &mut ctx,
            serde_json::to_vec(&request_body).unwrap().as_slice(),
            Some("application/json"),
            &headers,
        )
        .await;
    ctx
}

/// The ordinary conforming client: it accepts both representations.
async fn route_tool_call(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    id: i64,
) -> ferrum_edge::plugins::RequestContext {
    let ctx = route_tool_call_with_accept(plugin, session_id, id, CLIENT_ACCEPTS_BOTH).await;
    // The identity is open while the request is still in flight: this is what a
    // concurrent notifications/cancelled has to be able to mark.
    assert!(mcp_sse_stream_is_open_for_test(&ctx));
    assert_eq!(
        ctx.metadata.get("mcp.sse.stream").map(String::as_str),
        Some("open")
    );
    assert!(
        plugin.should_buffer_response_body(&ctx),
        "an open request stream must pull the response through buffering"
    );
    ctx
}

/// Issue #5410: a POST whose result had to be fetched is answered with its OWN
/// `text/event-stream` on that POST, and a result the gateway already holds
/// stays a plain JSON reply. Neither ever reaches the session `GET` listener.
#[tokio::test]
async fn aggregate_sse_deferred_call_answers_its_own_post_event_stream() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let names = aggregate_tool_names(&plugin, &session_id, 1).await;
    assert!(names.iter().any(|name| name == "github.create_pr"));

    let mut stream = attach_sse_body(&plugin, &session_id).await;

    // 1) READY: a gateway-authored method under a STRING identity. The answer
    //    exists the moment `before_proxy` returns it, so the POST carries the
    //    ordinary JSON representation and no stream is opened for it.
    let (mut list_ctx, mut list_headers) = mcp_request(&session_id, json!("list-1"), "tools/list");
    let dispatched = plugin.before_proxy(&mut list_ctx, &mut list_headers).await;
    let (status, body, response_headers) = reject_raw(dispatched);
    assert_eq!(status, 200);
    assert!(body.contains("github.create_pr"));
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&list_ctx));
    assert_eq!(
        list_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("inline")
    );
    // The response lifecycle leaves that governed representation alone.
    let unchanged = final_response_body(
        &plugin,
        &mut list_ctx,
        status,
        &response_headers,
        body.as_bytes(),
    )
    .await;
    assert!(matches!(unchanged, PluginResult::Continue));

    // 2) DEFERRED: an upstream-routed method under a NUMBER identity. Its
    //    result does not exist at dispatch, so the POST answers with its own
    //    event stream carrying exactly the governed JSON-RPC bytes.
    let mut call_ctx = route_tool_call(&plugin, &session_id, 501).await;
    let upstream = weather_tool_result(501);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    let (status, stream_body, stream_headers) = post_stream(delivered);
    assert_post_attached_stream(status, &stream_body, &stream_headers);
    assert!(
        mcp_sse_publication_is_staged_for_test(&call_ctx),
        "the POST-attached response is staged, not retained, until the pipeline commits it"
    );
    let retained = commit_post_stream(&mut call_ctx, status, &stream_body, &stream_headers);
    assert!(retained, "the pipeline commits the staged response");
    // Streaming, not a buffered JSON document: the client must not be told the
    // stream is cacheable or proxy-buffered.
    assert_eq!(
        stream_headers.get("cache-control").map(String::as_str),
        Some("no-cache")
    );
    let message = post_stream_message(&stream_body);
    assert_eq!(message["id"], json!(501));
    assert_eq!(
        message["result"]["structuredContent"]["conditions"],
        "Partly cloudy"
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("post_stream")
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.route_decision")
            .map(String::as_str),
        Some("sse_post_stream")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&call_ctx));

    // Neither answer reached the GET listener: it is still just the greeting.
    let seen = sse_drain_until(&mut stream, &["Partly cloudy"], 2).await;
    assert!(seen.contains(": mcp-sse"));
    assert!(
        !seen.contains("Partly cloudy") && !seen.contains("list-1"),
        "the GET listener must never carry a POST request's response: {seen:?}"
    );
}

/// A POST-attached stream publishes a resumption cursor. A freshly attached
/// listener still starts past it; only an explicit `Last-Event-ID` replays it,
/// which is the one placement Streamable HTTP permits.
#[tokio::test]
async fn aggregate_sse_post_stream_is_resumable_only_by_an_explicit_cursor() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut attached = attach_sse_body(&plugin, &session_id).await;

    let mut cursors = Vec::new();
    for id in [501_i64, 502] {
        let mut call_ctx = route_tool_call(&plugin, &session_id, id).await;
        let upstream = weather_tool_result(id);
        let response_headers = known_json_response_headers(&upstream);
        let delivered =
            final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
        let (status, body, headers) = post_stream(delivered);
        assert_post_attached_stream(status, &body, &headers);
        let retained = commit_post_stream(&mut call_ctx, status, &body, &headers);
        assert!(retained, "the pipeline commits the staged response");
        cursors.push(post_stream_event_id(&body));
    }

    // The listener that was attached the whole time never saw either response.
    let seen = sse_drain_until(&mut attached, &["\"id\":502"], 2).await;
    assert!(
        !seen.contains("\"id\":501") && !seen.contains("\"id\":502"),
        "an attached listener must be advanced past POST-delivered events"
    );
    drop(attached);

    // A fresh listener starts at the delivery watermark, so it sees nothing
    // either: reattaching is not a way to harvest other connections' answers.
    let mut fresh = attach_sse_body(&plugin, &session_id).await;
    let seen = sse_drain_until(&mut fresh, &["\"id\":502"], 2).await;
    assert!(seen.contains(": mcp-sse"));
    assert!(
        !seen.contains("\"id\":501") && !seen.contains("\"id\":502"),
        "a fresh GET listener must not replay POST-delivered responses"
    );
    drop(fresh);

    // Resuming at the first cursor replays only what came after it.
    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), cursors[0].clone());
    let resumed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    assert_eq!(
        ctx.metadata
            .get("mcp.sse.resume_requested")
            .map(String::as_str),
        Some("true")
    );
    let mut body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut body, &["\"id\":502"], 4).await;
    assert!(seen.contains("\"id\":502"), "resumption replays: {seen:?}");
    assert!(
        !seen.contains("\"id\":501"),
        "the cursor's own event is not replayed again"
    );
}

/// A client that offered only `application/json` is answered with JSON, never
/// with a representation it said it cannot read (RFC 9110 12.5.1).
#[tokio::test]
async fn aggregate_sse_json_only_accept_never_opens_a_post_stream() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx =
        route_tool_call_with_accept(&plugin, &session_id, 510, "application/json").await;
    assert!(
        !mcp_sse_stream_is_open_for_test(&call_ctx),
        "a JSON-only client opens no POST stream"
    );
    assert!(!call_ctx.metadata.contains_key("mcp.sse.stream"));

    let upstream = weather_tool_result(510);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    assert!(
        matches!(delivered, PluginResult::Continue),
        "the upstream JSON response stays exactly as it is"
    );
}

/// The event carries the bytes the client is actually allowed to receive: a
/// response transform or redaction that rewrote the still-valid `200` JSON-RPC
/// response is what gets framed, not the pre-policy payload.
#[tokio::test]
async fn aggregate_sse_post_stream_carries_the_transformed_bytes() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 520).await;
    let redacted = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 520,
        "result": { "structuredContent": { "temperature": 22.5, "conditions": "[redacted]" } }
    }))
    .unwrap();
    let redacted_headers = known_json_response_headers(&redacted);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &redacted_headers, &redacted).await;
    let (status, body, headers) = post_stream(delivered);
    assert_post_attached_stream(status, &body, &headers);
    let retained = commit_post_stream(&mut call_ctx, status, &body, &headers);
    assert!(retained, "the pipeline commits the staged response");
    let message = post_stream_message(&body);
    assert_eq!(
        message["result"]["structuredContent"]["conditions"],
        "[redacted]"
    );
    assert!(
        !body.contains("Partly cloudy"),
        "the pre-policy payload must never be framed"
    );
}

/// Issue #5441: the pipeline's retention boundary. A representation a phase
/// AFTER the plugin replaced — the late final body/header policy, a committed
/// hook, or the authoritative pre-commit authorization terminal — is not the one
/// the reservation promised, so it is aborted and never becomes `Last-Event-ID`
/// replay history. The client got the terminal; nothing can resume the answer it
/// was not allowed to receive.
#[tokio::test]
async fn aggregate_sse_post_stream_replaced_after_staging_is_never_replayable() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 560).await;
    let upstream = weather_tool_result(560);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    let (status, body, headers) = post_stream(delivered);
    assert_post_attached_stream(status, &body, &headers);
    assert!(mcp_sse_publication_is_staged_for_test(&call_ctx));

    // The pre-commit authorization gate replaced the response after the plugin
    // staged it, so the bytes the reservation promised never reach the client.
    let terminal_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let terminal_body = "{\"error\":\"unauthorized\"}";
    let retained = commit_post_stream(&mut call_ctx, 401, terminal_body, &terminal_headers);
    assert!(!retained, "a replaced response is not retained");
    assert!(!mcp_sse_publication_is_staged_for_test(&call_ctx));

    // A cursor older than anything the session published replays nothing: the
    // refused answer is not in the ring under any id.
    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), "0".to_string());
    let resumed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    let mut listener_body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut listener_body, &["Partly cloudy"], 2).await;
    assert!(seen.contains(": mcp-sse"));
    assert!(
        !seen.contains("Partly cloudy"),
        "an aborted publication must never be replayable: {seen:?}"
    );
}

/// The same boundary keeps a body a later phase REWROTE out of replay: only the
/// exact staged octets under `200 text/event-stream` are retained.
#[tokio::test]
async fn aggregate_sse_post_stream_rewritten_after_staging_is_never_replayable() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 570).await;
    let upstream = weather_tool_result(570);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    let (status, body, headers) = post_stream(delivered);
    assert_post_attached_stream(status, &body, &headers);

    let rewritten = format!("{body}: tampered\n\n");
    let retained = commit_post_stream(&mut call_ctx, status, &rewritten, &headers);
    assert!(!retained, "rewritten bytes are not retained");

    let (mut ctx, mut resume_headers) = sse_get(&session_id);
    resume_headers.insert("last-event-id".to_string(), "0".to_string());
    let resumed = plugin.before_proxy(&mut ctx, &mut resume_headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    let mut listener_body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut listener_body, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"), "replayed: {seen:?}");
    assert!(!seen.contains("tampered"));
}

/// Issue #5441: the SYNTHETIC short-circuit lifecycle answers inline.
///
/// Every synthetic writer — the H1/H2 `before_proxy` rejection writer and each
/// native-H3 reject writer, which share one core — returns the finished response
/// before the late policy re-close, the committed hooks, and the pre-commit
/// authorization gate the staged reservation is settled at. So this lifecycle
/// must not stage: the ordinary `application/json` answer is written on the POST
/// instead, the identity is settled here, and nothing is left for a phase that
/// will never run.
#[tokio::test]
async fn aggregate_sse_post_stream_answers_inline_on_the_synthetic_lifecycle() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 580).await;
    assert!(mcp_sse_stream_is_open_for_test(&call_ctx));
    mark_synthetic_short_circuit_for_test(&mut call_ctx);

    let upstream = weather_tool_result(580);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    assert!(
        matches!(delivered, PluginResult::Continue),
        "a synthetic answer stays the inline JSON representation, got {delivered:?}"
    );
    assert!(
        !mcp_sse_publication_is_staged_for_test(&call_ctx),
        "nothing may be staged on a lifecycle that never reaches the commit boundary"
    );
    assert!(
        !mcp_sse_stream_is_open_for_test(&call_ctx),
        "the identity is settled here, exactly as every other inline answer settles it"
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("inline")
    );

    // Nothing entered replay history, so there is nothing to resume.
    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), "0".to_string());
    let resumed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    let mut listener_body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut listener_body, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"), "replayed: {seen:?}");
}

/// A WAF instance that scores `6` for a response-body match under a block
/// threshold of `10`, and inspects any media type.
fn scoring_response_body_waf() -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let waf = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "response_inspection": true,
        "response_body_inspection": true,
        "inspect_binary_body": true,
        "scoring": { "enabled": true, "block_threshold": 10 },
        "custom_rules": [{
            "id": "CUSTOM-RESP-WEATHER",
            "name": "weather mention",
            "category": "custom",
            "severity": "medium",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "Partly cloudy",
            "action": "monitor",
            "score": 6
        }]
    }))
    .expect("the scoring WAF config is valid");
    Arc::new(waf)
}

/// A WAF instance whose only enforcing rule matches the SSE FRAMING, which the
/// JSON representation does not contain.
fn enforcing_framing_waf() -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let waf = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "response_inspection": true,
        "response_body_inspection": true,
        "inspect_binary_body": true,
        "custom_rules": [{
            "id": "CUSTOM-RESP-FRAMING",
            "name": "event framing",
            "category": "custom",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "event: message",
            "action": "enforce"
        }]
    }))
    .expect("the framing WAF config is valid");
    Arc::new(waf)
}

/// Issue #5441 composition: re-closing the final body policy over the
/// POST-attached event stream must not score the SAME response twice.
///
/// The authoritative phase accepts the JSON-RPC answer at score `6` under a
/// threshold of `10`. The legacy `mcp_gateway` hook then re-frames those exact
/// bytes as the event stream, and the pipeline re-closes the policy over the new
/// representation — where the same rule matches again. Accumulating would make
/// that `12` and refuse a response that legitimately passed, so the final
/// client-visible phases supersede their own previous contribution instead.
#[tokio::test]
async fn aggregate_sse_post_stream_is_not_double_scored_by_the_late_policy() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mcp = sse_tool_plugin(&server);
    let waf = scoring_response_body_waf();
    let session_id = initialize(&mcp).await;
    let _ = aggregate_tool_names(&mcp, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&mcp, &session_id, 590).await;
    let upstream = weather_tool_result(590);
    let json_headers = known_json_response_headers(&upstream);

    // The authoritative final client-visible body phase, over the JSON answer.
    let accepted = waf
        .finalize_client_visible_response_body(&mut call_ctx, 200, &json_headers, &upstream)
        .await;
    assert!(
        matches!(accepted, PluginResult::Continue),
        "score 6 is under the threshold of 10, got {accepted:?}"
    );

    // The legacy hook selects a representation neither final phase has seen.
    let delivered = final_response_body(&mcp, &mut call_ctx, 200, &json_headers, &upstream).await;
    let (status, stream_body, stream_headers) = post_stream(delivered);
    assert_post_attached_stream(status, &stream_body, &stream_headers);

    // The pipeline's late re-close, over the bytes the client receives.
    let plugins = vec![Arc::clone(&waf)];
    let mut late_status = status;
    let mut late_headers = stream_headers.clone();
    let mut late_body = Bytes::from(stream_body.clone().into_bytes());
    let replaced = enforce_late_final_response_policy_for_test(
        &plugins,
        &mut call_ctx,
        &mut late_status,
        &mut late_headers,
        &mut late_body,
    )
    .await;
    assert!(
        !replaced,
        "the same response-phase evidence must not be counted twice"
    );
    assert_eq!(late_status, 200);
    assert_eq!(late_body, Bytes::from(stream_body.clone().into_bytes()));

    // Delivered, and therefore retained.
    let retained = commit_post_stream(&mut call_ctx, late_status, &stream_body, &late_headers);
    assert!(retained, "an accepted response is retained for resumption");
}

/// The same late pass stays FAIL-CLOSED: a representation that genuinely trips a
/// rule only the framed bytes contain is refused, and the refused response is
/// never retained for replay.
#[tokio::test]
async fn aggregate_sse_post_stream_framing_that_trips_a_rule_is_refused() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mcp = sse_tool_plugin(&server);
    let waf = enforcing_framing_waf();
    let session_id = initialize(&mcp).await;
    let _ = aggregate_tool_names(&mcp, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&mcp, &session_id, 600).await;
    let upstream = weather_tool_result(600);
    let json_headers = known_json_response_headers(&upstream);

    // The JSON answer carries no SSE framing, so the authoritative phase passes.
    let accepted = waf
        .finalize_client_visible_response_body(&mut call_ctx, 200, &json_headers, &upstream)
        .await;
    assert!(matches!(accepted, PluginResult::Continue));

    let delivered = final_response_body(&mcp, &mut call_ctx, 200, &json_headers, &upstream).await;
    let (status, stream_body, stream_headers) = post_stream(delivered);

    let plugins = vec![Arc::clone(&waf)];
    let mut late_status = status;
    let mut late_headers = stream_headers.clone();
    let mut late_body = Bytes::from(stream_body.clone().into_bytes());
    let replaced = enforce_late_final_response_policy_for_test(
        &plugins,
        &mut call_ctx,
        &mut late_status,
        &mut late_headers,
        &mut late_body,
    )
    .await;
    assert!(
        replaced,
        "a representation that trips a rule must be refused"
    );
    assert_ne!(late_status, 200);

    // The client receives the refusal, and the refused answer is not replayable.
    let retained = commit_post_stream(&mut call_ctx, late_status, "", &late_headers);
    assert!(!retained, "a refused response is never retained");
    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), "0".to_string());
    let resumed = mcp.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    let mut listener_body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut listener_body, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"), "replayed: {seen:?}");
}

/// A transport that never handed the body over is not a delivery. The native-H3
/// writer settles on `bytes_received == response_body_bytes`, so a failed or
/// partial write reaches the shared settle call with `accepted = false`; this
/// drives that same call directly, because a real partial QUIC write cannot be
/// produced without a live H3 transport.
#[tokio::test]
async fn aggregate_sse_post_stream_undelivered_on_h3_is_never_replayable() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 610).await;
    let upstream = weather_tool_result(610);
    let response_headers = known_json_response_headers(&upstream);
    let delivered =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    let (status, stream_body, stream_headers) = post_stream(delivered);
    assert_post_attached_stream(status, &stream_body, &stream_headers);

    // `mcp_sse_publication_matches_response` said yes; the H3 writer's extra
    // term — the completed body write — said no.
    assert!(mcp_sse_publication_is_staged_for_test(&call_ctx));
    assert!(!settle_mcp_sse_publication_undelivered_for_test(
        &mut call_ctx
    ));

    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), "0".to_string());
    let resumed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_raw(resumed).0, 200);
    let mut listener_body = sse_body(&mut ctx);
    let seen = sse_drain_until(&mut listener_body, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"), "replayed: {seen:?}");
}

/// A non-200 final response keeps its own failure semantics on the POST:
/// reframing it as a `200` event stream would present a failure as a successful
/// JSON-RPC answer, and it must not reach the listener either.
#[tokio::test]
async fn aggregate_sse_preserves_non_ok_upstream_http_status_inline() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;
    let mut stream = attach_sse_body(&plugin, &session_id).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 550).await;
    let upstream = weather_tool_result(550);
    let response_headers = known_json_response_headers(&upstream);
    let preserved =
        final_response_body(&plugin, &mut call_ctx, 503, &response_headers, &upstream).await;
    assert!(
        matches!(preserved, PluginResult::Continue),
        "reframing a 5xx as a 200 event stream would erase its failure semantics"
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("inline")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&call_ctx));

    let seen = sse_drain_until(&mut stream, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"));
}

#[tokio::test]
async fn aggregate_sse_cancellation_marks_an_open_routed_request_and_suppresses_its_result() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;
    let mut stream = attach_sse_body(&plugin, &session_id).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 600).await;

    // The cancellation arrives on a DIFFERENT connection while the routed call
    // is still in flight. It can only report `cancelled` because the identity
    // was opened before the upstream dispatch, not when its response returned.
    let (ack, cancel_ctx) = cancel_notification(&plugin, &session_id, json!(600)).await;
    assert_eq!(reject_raw(ack).0, 202);
    assert_eq!(
        cancel_ctx
            .metadata
            .get("mcp.sse.cancel")
            .map(String::as_str),
        Some("cancelled"),
        "a genuinely open production stream must be cancellable"
    );

    // The eventual result is suppressed: the POST's stream opens and closes
    // carrying no message, which is what a cancelled request looks like.
    let upstream = weather_tool_result(600);
    let response_headers = known_json_response_headers(&upstream);
    let suppressed =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
    let (status, body, headers) = post_stream(suppressed);
    assert_post_attached_stream(status, &body, &headers);
    assert!(
        !mcp_sse_publication_is_staged_for_test(&call_ctx),
        "a cancelled request stages nothing for replay"
    );
    assert_eq!(body, ": mcp-sse\n\n");
    assert!(
        !body.contains("event: message"),
        "a cancelled request must not be answered with its result"
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("suppressed")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&call_ctx));

    // Capacity came back exactly once, and the cancelled result never reached
    // the listener either.
    let seen = sse_drain_until(&mut stream, &["Partly cloudy"], 2).await;
    assert!(!seen.contains("Partly cloudy"));
}

#[tokio::test]
async fn aggregate_sse_policy_replacement_answers_inline_and_returns_the_identity() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "sse_multiplexing": true, "sse_max_streams_per_session": 1 });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut call_ctx = route_tool_call(&plugin, &session_id, 700).await;
    // A result that fails outputSchema validation is replaced by a gateway
    // JSON-RPC error. That replacement is the client's answer on the POST and
    // is never framed as this request's event stream.
    let invalid = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 700,
        "result": { "structuredContent": { "temperature": "warm", "conditions": 3 } }
    }))
    .unwrap();
    let response_headers = known_json_response_headers(&invalid);
    let replaced =
        final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &invalid).await;
    let (status, body, response_headers) = reject_json(replaced);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32012);
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        call_ctx
            .metadata
            .get("mcp.sse.delivery")
            .map(String::as_str),
        Some("inline")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&call_ctx));

    // The single stream slot is usable again, which is only true if the
    // replacement released the identity exactly once.
    let (pinged, _) = ping_with_context(&plugin, &session_id, json!("after-policy")).await;
    assert_eq!(reject_json(pinged).0, 200);
}

#[tokio::test]
async fn aggregate_sse_dropped_request_releases_the_identity_exactly_once() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "sse_multiplexing": true, "sse_max_streams_per_session": 1 });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut in_flight = route_tool_call(&plugin, &session_id, 800).await;
    // While it holds the only slot, a second request cannot open one and is
    // answered inline instead — proof the routed request really is open.
    let (inline, second) = ping_with_context(&plugin, &session_id, json!("second")).await;
    let (status, body, _) = reject_json(inline);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("second"));
    assert_eq!(
        second.metadata.get("mcp.sse.error").map(String::as_str),
        Some("stream_cardinality_overflow")
    );

    // The request now dies without a response — backend failure, replaced
    // rejection, or client disconnect. Dropping the lease is the one release
    // path and it must return the capacity.
    drop_mcp_sse_stream_for_test(&mut in_flight);
    let (reused, reused_ctx) = ping_with_context(&plugin, &session_id, json!("after-drop")).await;
    assert_eq!(reject_json(reused).0, 200);
    assert_eq!(
        reused_ctx
            .metadata
            .get("mcp.sse.stream")
            .map(String::as_str),
        Some("open"),
        "the released slot must be reusable"
    );

    // Exactly once: a late result for the released identity is answered inline
    // rather than streamed, and the identity is not reopened.
    let upstream = weather_tool_result(800);
    let response_headers = known_json_response_headers(&upstream);
    let late =
        final_response_body(&plugin, &mut in_flight, 200, &response_headers, &upstream).await;
    assert!(
        matches!(late, PluginResult::Continue),
        "a released identity must answer inline, never stream late"
    );
}

#[tokio::test]
async fn aggregate_sse_completed_identities_cannot_exhaust_stream_capacity() {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({
        "sse_multiplexing": true,
        "sse_max_streams_per_session": 2
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    // Far more sequential requests than `sse_max_streams_per_session`. Each one
    // opens its identity before dispatch and completes it on its own POST, so
    // capacity is returned every time and none is refused for cardinality.
    for index in 0..6 {
        let id = format!("sequential-{index}");
        let (result, ctx) = ping_with_context(&plugin, &session_id, json!(id)).await;
        let (status, body, _) = reject_json(result);
        assert_eq!(status, 200);
        assert_eq!(body["id"], json!(id));
        assert_eq!(
            ctx.metadata.get("mcp.sse.stream").map(String::as_str),
            Some("open"),
            "request {index} must not be refused for cardinality"
        );
        assert!(!ctx.metadata.contains_key("mcp.sse.error"));
    }

    // A completed identity is terminal: reusing that id inside the session is
    // refused as an identity and answered inline, never joined to a live stream.
    let (retried, retry) = ping_with_context(&plugin, &session_id, json!("sequential-5")).await;
    let (status, body, _) = reject_json(retried);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("sequential-5"));
    assert_eq!(
        retry.metadata.get("mcp.sse.error").map(String::as_str),
        Some("stream_completed")
    );
}

/// A replay window too small to keep the delivered event costs resumability,
/// never delivery: the POST still carries the answer, and a cursor that would
/// have needed the dropped event fails closed instead of silently resuming.
#[tokio::test]
async fn aggregate_sse_tiny_replay_window_still_delivers_but_refuses_a_stale_cursor() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let mut config = aggregate_output_validation_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({
        "sse_multiplexing": true,
        "sse_max_retained_events": 1,
        "sse_max_replay_events": 0
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let mut cursors = Vec::new();
    for id in [501_i64, 502] {
        let mut call_ctx = route_tool_call(&plugin, &session_id, id).await;
        let upstream = weather_tool_result(id);
        let response_headers = known_json_response_headers(&upstream);
        let delivered =
            final_response_body(&plugin, &mut call_ctx, 200, &response_headers, &upstream).await;
        let (status, body, headers) = post_stream(delivered);
        assert_post_attached_stream(status, &body, &headers);
        let retained = commit_post_stream(&mut call_ctx, status, &body, &headers);
        assert!(retained, "the pipeline commits the staged response");
        assert_eq!(post_stream_message(&body)["id"], json!(id));
        cursors.push(post_stream_event_id(&body));
    }

    // Nothing was retained, so resuming at the first cursor is `410 Gone`
    // rather than a stream that silently skips the second response.
    let (mut ctx, mut headers) = sse_get(&session_id);
    headers.insert("last-event-id".to_string(), cursors[0].clone());
    let refused = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(reject_json(refused).0, 410);
    assert_eq!(
        ctx.metadata.get("mcp.sse.error").map(String::as_str),
        Some("last_event_id_too_old")
    );
}

#[tokio::test]
async fn aggregate_sse_notifications_and_batches_never_open_a_stream() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;
    let mut stream = attach_sse_body(&plugin, &session_id).await;

    // Notification form: no id, so no JSON-RPC response and no identity.
    let (mut note_ctx, mut note_headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "method": "tools/list",
        "params": {}
    }));
    accept_both_representations(&mut note_headers);
    note_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let noted = plugin.before_proxy(&mut note_ctx, &mut note_headers).await;
    let (status, body, _) = reject_raw(noted);
    assert_eq!(status, 202, "a notification-only POST keeps its 202");
    assert!(body.is_empty());
    assert!(!mcp_sse_stream_is_open_for_test(&note_ctx));
    assert!(!note_ctx.metadata.contains_key("mcp.sse.stream"));

    // Batch members stay inside the one HTTP response array the batch
    // restriction requires.
    let (mut batch_ctx, mut batch_headers) = mcp_ctx(json!([
        { "jsonrpc": "2.0", "id": "b1", "method": "ping", "params": {} },
        { "jsonrpc": "2.0", "id": "b2", "method": "ping", "params": {} }
    ]));
    accept_both_representations(&mut batch_headers);
    batch_headers.insert("mcp-session-id".to_string(), session_id.clone());
    let batched = plugin
        .before_proxy(&mut batch_ctx, &mut batch_headers)
        .await;
    let (status, body, _) = reject_json(batched);
    assert_eq!(status, 200);
    let responses = body.as_array().expect("batches answer with an array");
    assert_eq!(responses.len(), 2);
    assert!(!mcp_sse_stream_is_open_for_test(&batch_ctx));

    let seen = sse_drain_until(&mut stream, &["\"b1\""], 2).await;
    assert!(!seen.contains("\"b1\""), "no batch member was streamed");
}

#[tokio::test]
async fn aggregate_sse_initialize_always_answers_json_on_the_post() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;
    let mut stream = attach_sse_body(&plugin, &session_id).await;

    // An initialize carrying an existing session header must still answer with
    // JSON: its reply names the NEW session in a header, and an event stream
    // cannot convey it.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": "init-2",
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    }));
    accept_both_representations(&mut headers);
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("init-2"));
    assert!(response_headers.contains_key("mcp-session-id"));
    assert!(!mcp_sse_stream_is_open_for_test(&ctx));

    let seen = sse_drain_until(&mut stream, &["init-2"], 2).await;
    assert!(
        !seen.contains("init-2"),
        "initialize must never be streamed"
    );
}

#[test]
fn transparent_catalog_policy_requires_aggregate_mode() {
    for (section, field, value) in [
        ("policy", "default_action", json!("deny")),
        ("policy", "default_action", json!("allow")),
        ("policy", "tools", json!({})),
        ("policy", "hide_denied_tools", json!(false)),
        ("discovery", "on_new_tool", json!("hide_until_configured")),
        ("discovery", "on_schema_change", json!("allow")),
        ("discovery", "aggregate_tools", json!(true)),
        ("discovery", "aggregate_resources", json!(false)),
        ("discovery", "aggregate_prompts", json!(true)),
        ("discovery", "namespace_separator", json!(".")),
        ("discovery", "cache_ttl_seconds", json!(300)),
    ] {
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        config[section] = json!({});
        config[section][field] = value;
        let error = create_plugin("mcp_gateway", &config).err().unwrap();
        assert!(error.contains(&format!("{section}.{field}")), "{error}");
        assert!(error.contains("transparent_proxy"), "{error}");
        config["mode"] = json!("aggregate_router");
        assert!(create_plugin("mcp_gateway", &config).is_ok());
    }
}

/// Issue #7136: `observability.emit_metadata: false` suppresses every
/// descriptive `mcp.*` key, including the route decision, the hashed session id
/// and the protocol versions that synthetic and refused paths used to record
/// unconditionally. With the flag on, the same paths record them.
#[tokio::test]
async fn emit_metadata_false_records_no_mcp_metadata_on_synthetic_and_refused_paths() {
    fn mcp_keys(ctx: &ferrum_edge::plugins::RequestContext) -> Vec<String> {
        let mut keys: Vec<String> = ctx
            .metadata
            .keys()
            .filter(|key| key.starts_with("mcp."))
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    for emit_metadata in [true, false] {
        let mut config = aggregate_config("http://127.0.0.1:9/mcp");
        config["observability"] = json!({ "emit_metadata": emit_metadata });
        let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

        let (mut init_ctx, mut init_headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "unit-test", "version": "1" }
            }
        }));
        let (status, _, response_headers) =
            reject_json(plugin.before_proxy(&mut init_ctx, &mut init_headers).await);
        assert_eq!(status, 200);
        let session_id = response_headers["mcp-session-id"].clone();

        let (mut ping_ctx, mut ping_headers) =
            mcp_ctx(json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }));
        ping_headers.insert("mcp-session-id".to_string(), session_id.clone());
        let _ = plugin.before_proxy(&mut ping_ctx, &mut ping_headers).await;

        let (mut version_ctx, mut version_headers) =
            mcp_ctx(json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }));
        version_headers.insert("mcp-session-id".to_string(), session_id.clone());
        version_headers.insert("mcp-protocol-version".to_string(), "1999-01-01".to_string());
        let _ = plugin
            .before_proxy(&mut version_ctx, &mut version_headers)
            .await;

        let (mut delete_ctx, mut delete_headers) = mcp_ctx(json!({}));
        delete_ctx.method = "DELETE".to_string();
        let _ = plugin
            .before_proxy(&mut delete_ctx, &mut delete_headers)
            .await;

        for (label, ctx) in [
            ("initialize", &init_ctx),
            ("ping", &ping_ctx),
            ("unsupported protocol version", &version_ctx),
            ("DELETE without a session", &delete_ctx),
        ] {
            let keys = mcp_keys(ctx);
            if emit_metadata {
                assert!(
                    keys.iter().any(|key| key == "mcp.route_decision"),
                    "{label} records its route decision: {keys:?}"
                );
            } else {
                assert!(keys.is_empty(), "{label} leaked mcp metadata: {keys:?}");
            }
        }
    }
}

/// Issue #7136: `policy.hide_denied_tools` is the one knob for listing denied
/// tools. The former `discovery.hide_denied_items` duplicated it (both had to
/// be `false`) and is now an unknown key, so setting it fails loudly instead of
/// silently changing nothing.
#[test]
fn the_retired_discovery_hide_denied_items_key_is_refused() {
    let mut config = aggregate_config("http://127.0.0.1:9/mcp");
    config["discovery"]["hide_denied_items"] = json!(false);
    let error = create_plugin("mcp_gateway", &config).err().unwrap();
    assert!(error.contains("unknown configuration key"), "{error}");
    assert!(error.contains("hide_denied_items"), "{error}");
}

#[test]
fn a_root_endpoint_path_is_refused_at_admission() {
    // The endpoint reserves its whole subtree, so `/` would reserve the entire
    // origin and 404 every other handler on the proxy. That is a total outage
    // on reload, not a routing preference, so it is refused before it can run.
    for mode in ["aggregate_router", "transparent_proxy"] {
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        config["mode"] = json!(mode);
        config["endpoint"]["path"] = json!("/");
        let error = create_plugin("mcp_gateway", &config).err().unwrap();
        assert!(error.contains("endpoint.path"), "{error}");
        assert!(error.contains("sub-path"), "{error}");
        // A sub-path of the same shape is still admitted.
        config["endpoint"]["path"] = json!("/mcp");
        assert!(create_plugin("mcp_gateway", &config).is_ok());
    }
}

#[tokio::test]
async fn endpoint_scope_refuses_descendants_in_both_modes() {
    let upstream = MockServer::start().await;
    for mode in ["aggregate_router", "transparent_proxy"] {
        for endpoint in ["/mcp", "/mcp/"] {
            let mut config = transparent_config(&format!("{}/mcp", upstream.uri()));
            config["mode"] = json!(mode);
            config["endpoint"]["path"] = json!(endpoint);
            let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
            for path in [
                "/mcp",
                "/mcp/",
                "/mcp//",
                "/mcp/tools",
                "/mcp/tools/",
                "/mcp%2F",
                "/mcp%2f",
                "/mcp/.",
                "/mcp/./",
                "/MCP",
                "/mCp/",
                "/MCP/tools",
            ] {
                if path == endpoint {
                    continue;
                }
                for method in ["POST", "GET", "DELETE", "PUT", "HEAD", "OPTIONS"] {
                    let (mut ctx, mut headers) = mcp_ctx(json!({
                        "jsonrpc": "2.0", "id": 1, "method": "ping"
                    }));
                    ctx.path = path.to_string();
                    ctx.method = method.to_string();
                    assert!(!plugin.should_buffer_request_body(&ctx));
                    let (status, body, _) =
                        reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
                    assert_eq!(status, 404, "{mode} {endpoint} {method} {path}");
                    assert_eq!(body["error"]["code"], -32600);
                    assert_eq!(body["error"]["message"], "Unknown MCP endpoint");
                    assert_eq!(ctx.path, path);
                    assert!(ctx.route_override_backend_host.is_none());
                    assert!(ctx.route_override_path.is_none());
                    // A reserved descendant is denied, exactly like the 405.
                    assert_eq!(
                        ctx.metadata.get("mcp.route_decision").map(String::as_str),
                        Some("deny"),
                        "{mode} {endpoint} {method} {path}"
                    );
                }
            }
            // A sibling path outside the reserved subtree stays available.
            let (mut ctx, mut headers) = mcp_ctx(json!({}));
            ctx.path = "/mcpx".to_string();
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
        }
    }
    assert!(upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn endpoint_spelling_must_match_the_authorized_path_exactly() {
    for (endpoint, alias) in [("/mcp", "/mcp/"), ("/mcp/", "/mcp")] {
        let mut config = transparent_config("http://upstream.example:8080/canonical/mcp");
        config["endpoint"]["path"] = json!(endpoint);
        let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

        for method in ["POST", "GET", "DELETE"] {
            let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
            ctx.path = endpoint.to_string();
            ctx.method = method.to_string();
            assert_eq!(plugin.should_buffer_request_body(&ctx), method == "POST");
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
            assert_eq!(ctx.path, endpoint);
            assert_eq!(ctx.route_override_path.as_deref(), Some("/canonical/mcp"));

            let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
            ctx.path = alias.to_string();
            ctx.method = method.to_string();
            assert!(!plugin.should_buffer_request_body(&ctx));
            let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
            assert_eq!(status, 404);
            assert_eq!(body["error"]["message"], "Unknown MCP endpoint");
            assert!(ctx.route_override_backend_host.is_none());
            assert!(ctx.route_override_path.is_none());
        }
    }
}

#[tokio::test]
async fn exact_endpoint_preserves_aggregate_session_and_tool_policy() {
    let upstream = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", upstream.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    for initialize_path in ["/mcp"] {
        let mut owner = caller_as_consumer(initialize_request_body(), "consumer-a", "alice");
        owner.0.path = initialize_path.to_string();
        let session_id = initialize_as(&plugin, owner).await;
        for path in ["/mcp"] {
            let mut other = caller_as_consumer(tools_list_body(2), "consumer-b", "mallory");
            other.0.path = path.to_string();
            assert_session_refused(reuse_session_as(&plugin, &session_id, other).await);

            let mut owner = caller_as_consumer(tools_list_body(3), "consumer-a", "alice");
            owner.0.path = path.to_string();
            assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);

            for tool in ["github.merge_pr", "github.create_pr"] {
                // Denied tool and allowed tool with invalid arguments must
                // both stop before routing at the configured spelling.
                let denied = json!({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": tool, "arguments": {}}
                });
                let (mut ctx, mut headers) = caller_as_consumer(denied, "consumer-a", "alice");
                ctx.path = path.to_string();
                headers.insert("mcp-session-id".to_string(), session_id.clone());
                let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
                assert!(body.get("error").is_some());
                assert!(ctx.route_override_backend_host.is_none());
            }

            let request = json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "github.create_pr", "arguments": {"repo": "payments-api"}}
            });
            let (mut ctx, mut headers) = caller_as_consumer(request.clone(), "consumer-a", "alice");
            ctx.path = path.to_string();
            headers.insert("mcp-session-id".to_string(), session_id.clone());
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
            assert_eq!(ctx.path, "/mcp");
            assert_eq!(ctx.route_override_path.as_deref(), Some("/mcp"));
            let rewritten = plugin
                .transform_request_body_with_context(
                    &mut ctx,
                    &serde_json::to_vec(&request).unwrap(),
                    Some("application/json"),
                    &headers,
                )
                .await
                .unwrap();
            let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
            assert_eq!(rewritten["params"]["name"], "create_pr");
            assert!(plugin.should_buffer_response_body(&ctx));
            let response = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 5,
                "result": {"content": [{
                    "type": "resource_link", "uri": "file:///project/generated.txt", "name": "File"
                }]}
            }))
            .unwrap();
            let rewritten = plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &response,
                    Some("application/json"),
                    &known_json_response_headers(&response),
                )
                .await
                .unwrap();
            let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
            assert!(
                rewritten["result"]["content"][0]["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with("mcp://github/")
            );
        }
    }
}

#[tokio::test]
async fn exact_endpoint_attaches_sse_and_deletes_the_same_session() {
    let plugin = mcp_plugin();
    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) = sse_get(&session_id);
    ctx.path = "/mcp".to_string();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Reject {
            status_code: 200,
            ..
        }
    ));
    assert_eq!(ctx.path, "/mcp");
    assert!(mcp_aggregate_sse_listener_is_staged_for_test(&ctx));
    let mut stream = sse_body(&mut ctx);

    let (mut ctx, mut headers) = sse_get(&session_id);
    ctx.path = "/mcp".to_string();
    ctx.method = "DELETE".to_string();
    let (status, _, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while stream.next().await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "DELETE must end the attached SSE body");
    let (mut ctx, mut headers) = sse_get(&session_id);
    assert_eq!(
        reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await).0,
        404
    );
}

fn raw_response_id(body: &str) -> String {
    let fields: std::collections::BTreeMap<String, &serde_json::value::RawValue> =
        serde_json::from_str(body).unwrap();
    fields["id"].get().to_string()
}

#[tokio::test]
async fn synthetic_singletons_and_batches_echo_exact_numeric_id_tokens() {
    let plugin = create_plugin("mcp_gateway", &aggregate_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    let ids = [
        "18446744073709551616",
        "18446744073709551617",
        "1.00000000000000001",
        "1.00000000000000002",
        "1e0",
        "1.0",
        "-0",
        "0",
        "\"7\"",
    ];
    let members: Vec<String> = ids
        .iter()
        .map(|id| format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#))
        .collect();
    for (id, member) in ids.iter().zip(&members) {
        let (mut ctx, mut headers) = mcp_ctx_raw(member.as_bytes().to_vec());
        let (status, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200);
        assert_eq!(&raw_response_id(&body), id);
    }
    let (mut ctx, mut headers) = mcp_ctx_raw(format!("[{}]", members.join(",")).into_bytes());
    let (_, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    let responses: Vec<&serde_json::value::RawValue> = serde_json::from_str(&body).unwrap();
    assert_eq!(responses.len(), ids.len());
    for (response, id) in responses.iter().zip(ids) {
        assert_eq!(raw_response_id(response.get()), id);
    }
}

#[tokio::test]
async fn routed_tool_request_and_response_rewrites_preserve_numeric_ids() {
    let upstream = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", upstream.uri())),
    )
    .unwrap()
    .unwrap();
    let session = initialize(&plugin).await;
    let id = "18446744073709551617";
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"github.create_pr","arguments":{{"repo":"payments-api"}}}}}}"#
    );
    let (mut ctx, mut headers) = mcp_ctx_raw(body.as_bytes().to_vec());
    headers.insert("mcp-session-id".to_string(), session);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let rewritten = plugin
        .transform_request_body_with_context(&mut ctx, body.as_bytes(), None, &headers)
        .await
        .unwrap();
    assert_eq!(
        raw_response_id(std::str::from_utf8(&rewritten).unwrap()),
        id
    );
    let response = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource","resource":{{"uri":"file:///project/README.md","text":"ok"}}}}]}}}}"#
    );
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            response.as_bytes(),
            Some("application/json"),
            &known_json_response_headers(response.as_bytes()),
        )
        .await
        .unwrap();
    assert_eq!(
        raw_response_id(std::str::from_utf8(&rewritten).unwrap()),
        id
    );
}

#[tokio::test]
async fn transparent_invalid_batch_preserves_each_reflected_numeric_id() {
    let plugin = create_plugin("mcp_gateway", &transparent_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    let body = br#"[
        {"jsonrpc":"2.0","id":18446744073709551616,"method":"ping"},
        {"jsonrpc":"2.0","id":18446744073709551617,"method":"ping"},
        {}
    ]"#;
    let (mut ctx, mut headers) = mcp_ctx_raw(body.to_vec());
    let (_, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    let responses: Vec<&serde_json::value::RawValue> = serde_json::from_str(&body).unwrap();
    assert_eq!(responses.len(), 3);
    assert_eq!(raw_response_id(responses[0].get()), "18446744073709551616");
    assert_eq!(raw_response_id(responses[1].get()), "18446744073709551617");
    assert_eq!(raw_response_id(responses[2].get()), "null");
    assert!(ctx.route_override_backend_host.is_none());
}

#[tokio::test]
async fn mismatched_post_stream_response_is_refused_under_the_request_id() {
    // The upstream/policy body names a different id than the request that
    // opened this identity, so it may be neither framed as that request's event
    // stream nor returned as a successful inline answer. The refusal still has
    // to name the request, otherwise the client's pending call never resolves.
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;
    let mut stream = attach_sse_body(&plugin, &session_id).await;

    let mut ctx = route_tool_call(&plugin, &session_id, 901).await;
    // The body is valid under the pinned `outputSchema`, so the id is its ONLY
    // defect. A result that also failed `validate_tool_results` would be
    // refused with `-32012` by the earlier fail-closed enforcement pass and
    // never reach the delivery decision this test is about.
    let mismatch = weather_tool_result(902);
    let response_headers = known_json_response_headers(&mismatch);
    let refused = final_response_body(&plugin, &mut ctx, 200, &response_headers, &mismatch).await;
    let (status, refused_body, refused_headers) = reject_raw(refused);
    assert_eq!(status, 200);
    assert_eq!(
        refused_headers.get("content-type").map(String::as_str),
        Some("application/json"),
        "a refusal is a JSON-RPC error on the POST, not a framed event"
    );
    let parsed: Value = serde_json::from_str(&refused_body).unwrap();
    assert_eq!(parsed["error"]["code"], json!(-32603));
    assert!(parsed.get("result").is_none());
    assert_eq!(
        raw_response_id(&refused_body),
        "901",
        "the refusal must correlate to the request the client is waiting on"
    );
    assert_eq!(
        ctx.metadata.get("mcp.sse.delivery").map(String::as_str),
        Some("refused")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&ctx));

    // Nothing reached the listener, and the identity's capacity came back.
    let seen = sse_drain_until(&mut stream, &["\"id\":902"], 2).await;
    assert!(!seen.contains("\"id\":902"));
    assert!(!seen.contains("\"id\":901"));
}

#[tokio::test]
async fn mismatched_post_stream_refusal_keeps_a_numeric_id_token() {
    // A numeric identity is its exact admitted wire token, so the refusal
    // cannot round-trip it through f64 either.
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = sse_tool_plugin(&server);
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1).await;

    let id = "18446744073709551617";
    let request = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"github.create_pr","arguments":{{"repo":"payments-api"}}}}}}"#
    );
    let (mut ctx, mut headers) = mcp_ctx_raw(request.clone().into_bytes());
    accept_both_representations(&mut headers);
    headers.insert("mcp-session-id".to_string(), session_id);
    let routed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(routed, PluginResult::Continue));
    assert!(mcp_sse_stream_is_open_for_test(&ctx));
    let _ = plugin
        .transform_request_body_with_context(&mut ctx, request.as_bytes(), None, &headers)
        .await;

    // Schema-valid, exactly as above: only the id token differs from the one
    // this request opened its identity under.
    let mismatched = br#"{"jsonrpc":"2.0","id":18446744073709551616,"result":{"structuredContent":{"temperature":22.5,"conditions":"Partly cloudy"}}}"#;
    let response_headers = known_json_response_headers(mismatched);
    let refused = final_response_body(&plugin, &mut ctx, 200, &response_headers, mismatched).await;
    let (_, refused_body, _) = reject_raw(refused);
    assert_eq!(raw_response_id(&refused_body), id);
    let parsed: Value = serde_json::from_str(&refused_body).unwrap();
    assert_eq!(parsed["error"]["code"], json!(-32603));
}

#[tokio::test]
async fn an_oversized_reflected_id_is_refused_without_echoing_it() {
    // The singleton path has no batch response budget, so a multi-kilobyte id
    // must not be mirrored back at request size.
    let plugin = create_plugin("mcp_gateway", &aggregate_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    let oversized = "z".repeat(5000);
    let request = format!(r#"{{"jsonrpc":"2.0","id":"{oversized}","method":"ping"}}"#);
    let (mut ctx, mut headers) = mcp_ctx_raw(request.into_bytes());
    let (status, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["error"]["code"], json!(-32600));
    assert_eq!(parsed["id"], Value::Null);
    assert!(!body.contains(&oversized), "the id must not be echoed");

    // An id just inside the bound still round-trips exactly.
    let bounded = "z".repeat(4000);
    let request = format!(r#"{{"jsonrpc":"2.0","id":"{bounded}","method":"ping"}}"#);
    let (mut ctx, mut headers) = mcp_ctx_raw(request.into_bytes());
    let (status, body, _) = reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(raw_response_id(&body), format!("\"{bounded}\""));
}

/// `initialize` request body used by the session-ownership tests below.
fn initialize_request_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "unit-test", "version": "1" }
        }
    })
}

fn tools_list_body(request_id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/list",
        "params": {}
    })
}

/// One MCP caller: its request context plus that request's header map.
type McpCaller = (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
);

/// Caller authenticated as a gateway Consumer with the given id and username.
fn caller_as_consumer(body: Value, id: &str, username: &str) -> McpCaller {
    let (mut ctx, headers) = mcp_ctx(body);
    let mut consumer = create_test_consumer();
    consumer.id = id.to_string();
    consumer.username = username.to_string();
    ctx.identified_consumer = Some(Arc::new(consumer));
    ctx.authenticated_identity = None;
    (ctx, headers)
}

/// Caller carrying an externally authenticated identity with no gateway
/// Consumer mapping (the `jwks_auth` shape).
fn caller_as_identity(body: Value, identity: &str) -> McpCaller {
    let (mut ctx, headers) = mcp_ctx(body);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some(identity.to_string());
    (ctx, headers)
}

/// Caller on a proxy with no authentication plugin: no principal at all.
fn caller_unauthenticated(body: Value) -> McpCaller {
    let (mut ctx, headers) = mcp_ctx(body);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = None;
    (ctx, headers)
}

/// Drive a synthetic `initialize` for one caller and return the minted session.
async fn initialize_as(
    plugin: &std::sync::Arc<dyn ferrum_edge::plugins::Plugin>,
    caller: McpCaller,
) -> String {
    let (mut ctx, mut headers) = caller;
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["result"]["serverInfo"]["name"], "ferrum-mcp-gateway");
    response_headers
        .get("mcp-session-id")
        .expect("synthetic initialize must return an MCP session")
        .clone()
}

/// Replay a request on an existing downstream session as one caller.
async fn reuse_session_as(
    plugin: &std::sync::Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    caller: McpCaller,
) -> PluginResult {
    let (mut ctx, mut headers) = caller;
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    plugin.before_proxy(&mut ctx, &mut headers).await
}

fn assert_session_refused(result: PluginResult) {
    let (status, body, _) = reject_raw(result);
    assert_eq!(status, 404);
    assert!(
        body.is_empty(),
        "refusal must reuse the session error shape"
    );
}

fn assert_tools_listed(result: PluginResult) {
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert!(body["result"]["tools"].as_array().is_some());
}

#[tokio::test]
async fn aggregate_session_is_bound_to_the_consumer_that_created_it() {
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let owner = caller_as_consumer(initialize_request_body(), "consumer-a", "alice");
    let session_id = initialize_as(&plugin, owner).await;

    // Another authenticated Consumer holding the same session id is refused
    // with the ordinary session-not-found shape rather than served the session.
    let other = caller_as_consumer(tools_list_body(2), "consumer-b", "mallory");
    assert_session_refused(reuse_session_as(&plugin, &session_id, other).await);

    // The creating Consumer still gets the session.
    let owner = caller_as_consumer(tools_list_body(3), "consumer-a", "alice");
    assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);

    // An unknown session id keeps producing the same error for that Consumer.
    let owner = caller_as_consumer(tools_list_body(4), "consumer-a", "alice");
    assert_session_refused(reuse_session_as(&plugin, "no-such-session", owner).await);
}

#[tokio::test]
async fn full_session_store_never_evicts_another_principals_live_session() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({
        "max_sessions": 1,
        "max_sessions_per_principal": 1,
        "session_ttl_seconds": 3600
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let owner = caller_as_consumer(initialize_request_body(), "consumer-a", "alice");
    let session_id = initialize_as(&plugin, owner).await;

    let other = caller_as_consumer(initialize_request_body(), "consumer-b", "bob");
    let (mut ctx, mut headers) = other;
    let refused = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (_, body, _) = reject_json(refused);
    assert_eq!(body["error"]["code"], -32013);

    let owner = caller_as_consumer(tools_list_body(3), "consumer-a", "alice");
    assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);
}

#[tokio::test]
async fn principal_at_its_session_cap_replaces_only_its_own_oldest_session() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({
        "max_sessions": 3,
        "max_sessions_per_principal": 1,
        "session_ttl_seconds": 3600
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let alice_old = initialize_as(
        &plugin,
        caller_as_consumer(initialize_request_body(), "consumer-a", "alice"),
    )
    .await;
    let bob = initialize_as(
        &plugin,
        caller_as_consumer(initialize_request_body(), "consumer-b", "bob"),
    )
    .await;
    let alice_new = initialize_as(
        &plugin,
        caller_as_consumer(initialize_request_body(), "consumer-a", "alice"),
    )
    .await;

    let alice = caller_as_consumer(tools_list_body(4), "consumer-a", "alice");
    assert_session_refused(reuse_session_as(&plugin, &alice_old, alice).await);
    let alice = caller_as_consumer(tools_list_body(5), "consumer-a", "alice");
    assert_tools_listed(reuse_session_as(&plugin, &alice_new, alice).await);
    let bob_caller = caller_as_consumer(tools_list_body(6), "consumer-b", "bob");
    assert_tools_listed(reuse_session_as(&plugin, &bob, bob_caller).await);
}

/// One gateway as its own type, for the admission-index checks, and as the
/// trait object the request helpers take.
fn session_quota_gateway(
    upstream_url: &str,
    sessions: Value,
) -> (Arc<McpGateway>, Arc<dyn Plugin>) {
    let mut config = aggregate_config(upstream_url);
    config["sessions"] = sessions;
    let gateway = Arc::new(McpGateway::new(&config, PluginHttpClient::default()).unwrap());
    let plugin: Arc<dyn Plugin> = gateway.clone();
    (gateway, plugin)
}

fn consumer_initialize(owner: &str) -> McpCaller {
    caller_as_consumer(initialize_request_body(), owner, owner)
}

/// Issue #8274: an `initialize` below both caps reads no stored session, and
/// one at the caller's own quota reads only that caller's sessions.
#[tokio::test]
async fn initialize_reads_only_the_callers_sessions_and_only_at_a_cap() {
    const QUOTA: usize = 8;
    const OWNERS: usize = 16;
    let (gateway, plugin) = session_quota_gateway(
        "http://127.0.0.1:9/mcp",
        json!({
            "max_sessions": QUOTA * OWNERS,
            "max_sessions_per_principal": QUOTA,
            "session_ttl_seconds": 3600
        }),
    );
    for _ in 0..QUOTA {
        for owner in 0..OWNERS {
            initialize_as(&plugin, consumer_initialize(&format!("owner-{owner}"))).await;
        }
    }
    assert_eq!(gateway.session_admission_visits_for_tests(), 0);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(QUOTA * OWNERS));

    // The store is now full and every owner is at its quota.
    initialize_as(&plugin, consumer_initialize("owner-0")).await;
    assert_eq!(gateway.session_admission_visits_for_tests(), QUOTA as u64);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(QUOTA * OWNERS));

    // A caller with nothing to replace is refused without reading any.
    let (mut ctx, mut headers) = consumer_initialize("newcomer");
    let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(body["error"]["code"], -32013);
    assert_eq!(gateway.session_admission_visits_for_tests(), QUOTA as u64);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(QUOTA * OWNERS));
}

/// Issue #8274: use, `DELETE`, and quota eviction keep the admission index equal
/// to the store, and "oldest" follows the last use rather than the creation.
#[tokio::test]
async fn session_index_follows_use_delete_and_quota_eviction() {
    let server = start_mcp_catalog_server().await;
    let (gateway, plugin) = session_quota_gateway(
        &format!("{}/mcp", server.uri()),
        json!({
            "max_sessions": 3,
            "max_sessions_per_principal": 2,
            "session_ttl_seconds": 3600
        }),
    );
    let list = |request_id| caller_as_consumer(tools_list_body(request_id), "alice", "alice");

    let first = initialize_as(&plugin, consumer_initialize("alice")).await;
    let second = initialize_as(&plugin, consumer_initialize("alice")).await;
    assert_tools_listed(reuse_session_as(&plugin, &first, list(2)).await);
    let third = initialize_as(&plugin, consumer_initialize("alice")).await;
    assert_session_refused(reuse_session_as(&plugin, &second, list(3)).await);
    assert_tools_listed(reuse_session_as(&plugin, &first, list(4)).await);
    assert_tools_listed(reuse_session_as(&plugin, &third, list(5)).await);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(2));

    // A deleted session frees its owner's quota: the next one evicts nothing.
    let (mut ctx, mut headers) = caller_as_consumer(json!({}), "alice", "alice");
    ctx.method = "DELETE".to_string();
    headers.insert("mcp-session-id".to_string(), first);
    let (status, _, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(1));
    initialize_as(&plugin, consumer_initialize("alice")).await;
    assert_tools_listed(reuse_session_as(&plugin, &third, list(6)).await);
    assert_eq!(gateway.check_session_index_for_tests(), Ok(2));
}

/// Issue #8274: a session used after it was indexed outlives its first
/// deadline; an idle one is reclaimed by any caller's `initialize`.
#[tokio::test]
async fn initialize_reclaims_idle_sessions_and_keeps_used_ones() {
    let server = start_mcp_catalog_server().await;
    let (gateway, plugin) = session_quota_gateway(
        &format!("{}/mcp", server.uri()),
        json!({
            "max_sessions": 2,
            "max_sessions_per_principal": 2,
            "session_ttl_seconds": 3
        }),
    );
    let used = initialize_as(&plugin, consumer_initialize("alice")).await;
    initialize_as(&plugin, consumer_initialize("bob")).await;
    let list = |request_id| caller_as_consumer(tools_list_body(request_id), "alice", "alice");

    tokio::time::sleep(std::time::Duration::from_millis(1700)).await;
    assert_tools_listed(reuse_session_as(&plugin, &used, list(2)).await);
    tokio::time::sleep(std::time::Duration::from_millis(1700)).await;

    // The full store has room again only because bob's idle session expired.
    initialize_as(&plugin, consumer_initialize("carol")).await;
    assert_eq!(gateway.check_session_index_for_tests(), Ok(2));
    assert_tools_listed(reuse_session_as(&plugin, &used, list(3)).await);
}

/// Issue #8274: a session rolled back because its broker slot was refused
/// leaves nothing behind in the admission index.
#[tokio::test]
async fn refused_broker_pairing_leaves_no_indexed_session() {
    let (gateway, plugin) = session_quota_gateway(
        "http://127.0.0.1:9/mcp",
        json!({ "sse_multiplexing": true }),
    );
    initialize_as(&plugin, consumer_initialize("alice")).await;
    gateway.retire_sse_broker_for_tests();
    let (mut ctx, mut headers) = consumer_initialize("alice");
    let (_, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(body["error"].is_object());
    assert_eq!(gateway.check_session_index_for_tests(), Ok(1));
}

/// Issue #8274: concurrent admissions never pass either cap, and the index
/// matches the store once they finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_initializes_hold_both_session_caps() {
    let (gateway, plugin) = session_quota_gateway(
        "http://127.0.0.1:9/mcp",
        json!({
            "max_sessions": 6,
            "max_sessions_per_principal": 2,
            "session_ttl_seconds": 3600
        }),
    );
    let mut tasks = Vec::new();
    for attempt in 0..32 {
        let plugin = Arc::clone(&plugin);
        tasks.push(tokio::spawn(async move {
            let (mut ctx, mut headers) = consumer_initialize(&format!("owner-{}", attempt % 4));
            let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    // Four owners want eight sessions between them, so the store fills up.
    assert_eq!(gateway.check_session_index_for_tests(), Ok(6));
}

#[tokio::test]
async fn aggregate_session_is_bound_to_an_external_identity_without_a_consumer() {
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let owner = caller_as_identity(initialize_request_body(), "alice@example.test");
    let session_id = initialize_as(&plugin, owner).await;

    let other = caller_as_identity(tools_list_body(2), "mallory@example.test");
    assert_session_refused(reuse_session_as(&plugin, &session_id, other).await);

    // A Consumer-mapped caller is a different principal even when the mapped
    // username happens to equal the external identity string.
    let mapped = caller_as_consumer(tools_list_body(3), "consumer-a", "alice@example.test");
    assert_session_refused(reuse_session_as(&plugin, &session_id, mapped).await);

    let owner = caller_as_identity(tools_list_body(4), "alice@example.test");
    assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);
}

#[tokio::test]
async fn aggregate_sessions_are_unchanged_without_an_authentication_plugin() {
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let owner = caller_unauthenticated(initialize_request_body());
    let session_id = initialize_as(&plugin, owner).await;

    // No principal was available to bind, so reuse is unaffected.
    let owner = caller_unauthenticated(tools_list_body(2));
    assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);

    // An unknown session id still fails the same way.
    let owner = caller_unauthenticated(tools_list_body(3));
    assert_session_refused(reuse_session_as(&plugin, "no-such-session", owner).await);

    // The binding is compared in both directions: a session minted with no
    // principal is not reusable by an authenticated one.
    let authenticated = caller_as_consumer(tools_list_body(4), "consumer-a", "alice");
    assert_session_refused(reuse_session_as(&plugin, &session_id, authenticated).await);
}

#[tokio::test]
async fn anonymous_session_quotas_are_isolated_by_ipv6_prefix() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({
        "max_sessions": 2,
        "max_sessions_per_principal": 1,
        "session_ttl_seconds": 3600
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let mut first = caller_unauthenticated(initialize_request_body());
    first.0.client_ip = "2001:db8:1:1::1".to_string();
    let first_id = initialize_as(&plugin, first).await;
    let mut second = caller_unauthenticated(initialize_request_body());
    second.0.client_ip = "2001:db8:1:2::1".to_string();
    let second_id = initialize_as(&plugin, second).await;

    let mut first = caller_unauthenticated(tools_list_body(2));
    first.0.client_ip = "2001:db8:1:1::2".to_string();
    assert_tools_listed(reuse_session_as(&plugin, &first_id, first).await);
    let mut second = caller_unauthenticated(tools_list_body(3));
    second.0.client_ip = "2001:db8:1:2::2".to_string();
    assert_tools_listed(reuse_session_as(&plugin, &second_id, second).await);
}

// ---------------------------------------------------------------------------
// Plugin-audit regressions (#5339–#5349, #5357)
// ---------------------------------------------------------------------------

/// Issue #5344: media types and structured suffixes are case-insensitive, so an
/// otherwise identical request must not be accepted or refused on casing alone.
#[tokio::test]
async fn request_json_media_types_are_matched_case_insensitively() {
    let plugin = create_plugin("mcp_gateway", &aggregate_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    for content_type in [
        "application/json",
        "APPLICATION/JSON",
        "Application/Json-RPC",
        "application/vnd.audit+json",
        "application/vnd.audit+JSON",
        "APPLICATION/VND.AUDIT+JSON; charset=UTF-8",
        "  application/vnd.audit+Json  ",
    ] {
        let (mut ctx, mut headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "ping",
            "params": {}
        }));
        headers.insert("content-type".to_string(), content_type.to_string());
        let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200, "{content_type}");
        assert_eq!(body["id"], json!(10), "{content_type}");
        assert!(body["result"].is_object(), "{content_type}");
    }

    // A genuinely different media type is still refused.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "ping",
        "params": {}
    }));
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], json!(-32600));
}

/// Issue #5345: result logging/hashing had no producer anywhere in the plugin,
/// so the settings are rejected at admission rather than accepted and ignored.
#[tokio::test]
async fn result_logging_settings_are_rejected_rather_than_accepted_inert() {
    for field in ["log_raw_results", "log_result_hash"] {
        let mut observability = serde_json::Map::new();
        observability.insert(field.to_string(), json!(true));
        let mut config = aggregate_config("http://127.0.0.1:9/mcp");
        config["observability"] = Value::Object(observability);
        let error = create_plugin("mcp_gateway", &config)
            .err()
            .unwrap_or_else(|| panic!("observability.{field} must not be admitted"));
        assert!(error.contains(field), "{error}");
    }

    // The implemented argument-side settings stay accepted.
    let mut config = aggregate_config("http://127.0.0.1:9/mcp");
    config["observability"] = json!({
        "emit_metadata": true,
        "log_argument_hash": true,
        "log_raw_arguments": false
    });
    assert!(create_plugin("mcp_gateway", &config).is_ok());
}

/// Route one `tools/call` and return the request context so the caller can
/// inspect the argument observability metadata it produced.
async fn route_tool_call_arguments(
    validate_tool_arguments: bool,
    log_argument_hash: bool,
    log_raw_arguments: bool,
    arguments: Value,
) -> ferrum_edge::plugins::RequestContext {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["validation"] = json!({ "validate_tool_arguments": validate_tool_arguments });
    config["observability"] = json!({
        "emit_metadata": true,
        "log_argument_hash": log_argument_hash,
        "log_raw_arguments": log_raw_arguments
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 900).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 901,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": arguments }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;
    ctx
}

/// `log_raw_arguments` copies at most 4096 bytes into request metadata and
/// flags a cut value, so one call cannot put an unbounded string into every
/// transaction log line.
#[tokio::test]
async fn raw_argument_logging_is_bounded() {
    let long = "\u{00e9}".repeat(5000);
    let ctx = route_tool_call_arguments(false, false, true, json!({ "body": long })).await;
    let logged = ctx
        .metadata
        .get("mcp.arguments")
        .expect("raw arguments are logged");
    assert!(logged.len() <= 4096, "logged {} bytes", logged.len());
    assert!(logged.starts_with(r#"{"body":""#), "{logged}");
    assert_eq!(
        ctx.metadata
            .get("mcp.arguments_truncated")
            .map(String::as_str),
        Some("true")
    );

    let ctx = route_tool_call_arguments(false, false, true, json!({ "repo": 42 })).await;
    assert_eq!(
        ctx.metadata.get("mcp.arguments").map(String::as_str),
        Some(r#"{"repo":42}"#)
    );
    assert!(!ctx.metadata.contains_key("mcp.arguments_truncated"));
}

/// Issue #5357: argument observation is its own setting. Turning schema
/// validation off must not silently turn the requested observation off with it.
#[tokio::test]
async fn argument_observation_is_independent_of_argument_validation() {
    // Validation off, both observations on: the arguments are still observed —
    // and these arguments would not even have passed the schema.
    let ctx = route_tool_call_arguments(false, true, true, json!({ "repo": 42 })).await;
    assert!(
        ctx.metadata.contains_key("mcp.arguments_hash"),
        "log_argument_hash must not inherit validate_tool_arguments"
    );
    assert_eq!(
        ctx.metadata.get("mcp.arguments").map(String::as_str),
        Some(r#"{"repo":42}"#),
        "log_raw_arguments must not inherit validate_tool_arguments"
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("skipped"),
        "validation was disabled, so the verdict stays at its neutral baseline"
    );

    // Validation on, both observations off: neither key is emitted, and the
    // schema verdict still is.
    let ctx =
        route_tool_call_arguments(true, false, false, json!({ "repo": "payments-api" })).await;
    assert!(!ctx.metadata.contains_key("mcp.arguments_hash"));
    assert!(!ctx.metadata.contains_key("mcp.arguments"));
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("pass")
    );

    // Everything off: nothing is derived at all.
    let ctx =
        route_tool_call_arguments(false, false, false, json!({ "repo": "payments-api" })).await;
    assert!(!ctx.metadata.contains_key("mcp.arguments_hash"));
    assert!(!ctx.metadata.contains_key("mcp.arguments"));
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("skipped")
    );

    // Hash only, with validation on: the raw arguments stay opt-in.
    let ctx = route_tool_call_arguments(true, true, false, json!({ "repo": "payments-api" })).await;
    assert!(ctx.metadata.contains_key("mcp.arguments_hash"));
    assert!(!ctx.metadata.contains_key("mcp.arguments"));
}

/// Issue #5339: namespacing renames a prompt, it does not strip its descriptor.
/// A conforming upstream prompt keeps its `title` and its standard `arguments`
/// array so a client can still discover what `prompts/get` needs.
#[tokio::test]
async fn aggregate_prompts_list_preserves_standard_arguments_and_title() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "init",
                    "result": {"protocolVersion": "2025-11-25", "capabilities": {}}
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "prompts",
            "result": {"prompts": [
                {
                    "name": "welcome",
                    "title": "Welcome prompt",
                    "description": "Greets a named visitor",
                    "arguments": [
                        {
                            "name": "visitor",
                            "title": "Visitor",
                            "description": "Display name",
                            "required": true
                        },
                        { "name": "tone" }
                    ]
                },
                {
                    // A non-array `arguments` is not a conforming argument list.
                    "name": "legacy",
                    "arguments": {"type": "object"},
                    "argumentsSchema": {"type": "object"}
                }
            ]}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "prompts/get"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "get",
            "result": {"messages": []}
        })))
        .mount(&server)
        .await;

    let config = single_server_family_config(&format!("{}/mcp", server.uri()), false, true, false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;

    let (status, body, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 930, "prompts/list", json!({})).await;
    assert_eq!(status, 200);
    let prompts = body["result"]["prompts"].as_array().unwrap();
    let welcome = prompts
        .iter()
        .find(|prompt| prompt["name"] == json!("github.welcome"))
        .unwrap_or_else(|| panic!("namespaced prompt missing: {body}"));
    assert_eq!(welcome["title"], json!("Welcome prompt"));
    assert_eq!(
        welcome["description"],
        json!("[github] Greets a named visitor")
    );
    assert_eq!(
        welcome["arguments"],
        json!([
            {
                "name": "visitor",
                "title": "Visitor",
                "description": "Display name",
                "required": true
            },
            { "name": "tone" }
        ]),
        "the standard prompt argument array must survive namespacing verbatim"
    );

    let legacy = prompts
        .iter()
        .find(|prompt| prompt["name"] == json!("github.legacy"))
        .unwrap_or_else(|| panic!("second prompt missing: {body}"));
    assert!(
        legacy["arguments"].is_null(),
        "a non-array arguments value is not republished"
    );
    assert_eq!(legacy["argumentsSchema"], json!({"type": "object"}));

    // The namespaced name still routes: argument names are prompt-local and are
    // never rewritten, so the upstream sees its own prompt name unchanged.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 931,
        "method": "prompts/get",
        "params": { "name": "github.welcome", "arguments": { "visitor": "Pat" } }
    }));
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("mcp.upstream_prompt_name")
            .map(String::as_str),
        Some("welcome")
    );
}

/// Aggregate config on a non-default endpoint, so two instances can be composed.
fn aggregate_config_on_endpoint(upstream_url: &str, path: &str) -> Value {
    let mut config = aggregate_output_validation_config(upstream_url);
    config["endpoint"]["path"] = json!(path);
    config
}

/// Issue #5340: response-phase policy belongs to the instance that admitted the
/// request. A sibling on a disjoint endpoint — even a disabled one — must not
/// consume its validator claim or apply its own response bounds.
#[tokio::test]
async fn sibling_instances_do_not_apply_response_policy_to_another_endpoint() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let upstream = format!("{}/mcp", server.uri());

    // The serving instance: endpoint `/mcp`, result validation on, 4 KiB cap.
    let serving = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&upstream),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&serving).await;

    let upstream_response = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 941,
        "result": {
            "structuredContent": { "temperature": 22.5, "conditions": "Partly cloudy" },
            "content": [{ "type": "text", "text": "a normal response with room to spare" }]
        }
    }))
    .unwrap();
    assert!(
        upstream_response.len() > 100,
        "the sibling's 100-byte cap must actually be exceeded"
    );
    let response_headers = known_json_response_headers(&upstream_response);

    for sibling_enabled in [true, false] {
        // The unrelated instance: endpoint `/other`, a 100-byte response cap,
        // and no result validation of its own.
        let mut sibling_config = aggregate_config_on_endpoint(&upstream, "/other");
        sibling_config["enabled"] = json!(sibling_enabled);
        sibling_config["validation"] = json!({
            "validate_tool_arguments": true,
            "max_upstream_response_bytes": 100
        });
        let sibling = create_plugin("mcp_gateway", &sibling_config)
            .unwrap()
            .unwrap();

        let mut ctx = route_validated_tool_call(&serving, &session_id, 940).await;
        assert!(
            !sibling.may_enforce_response_body_policy(&ctx),
            "enabled={sibling_enabled}: a sibling must not claim another endpoint's enforcement"
        );
        assert!(
            !sibling.should_buffer_response_body(&ctx),
            "enabled={sibling_enabled}: a sibling must not buffer another endpoint's response"
        );
        let mut sibling_headers = response_headers.clone();
        assert!(
            matches!(
                sibling
                    .after_proxy(&mut ctx, 200, &mut sibling_headers)
                    .await,
                PluginResult::Continue
            ),
            "enabled={sibling_enabled}: a sibling must not refuse another endpoint's response"
        );
        assert!(
            matches!(
                sibling
                    .on_final_response_body(&mut ctx, 200, &response_headers, &upstream_response)
                    .await,
                PluginResult::Continue
            ),
            "enabled={sibling_enabled}: a sibling must not enforce on another endpoint's body"
        );

        // The serving instance still behaves exactly as it does alone.
        let mut serving_headers = response_headers.clone();
        assert!(matches!(
            serving
                .after_proxy(&mut ctx, 200, &mut serving_headers)
                .await,
            PluginResult::Continue
        ));
        assert!(matches!(
            serving
                .on_final_response_body(&mut ctx, 200, &response_headers, &upstream_response)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.metadata
                .get("mcp.result_schema_validation")
                .map(String::as_str),
            Some("pass")
        );
    }
}

/// Route one validated `tools/call` under an arbitrary JSON-RPC id token.
async fn route_validated_tool_call_with_id(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    warm_id: i64,
    call_id: Value,
) -> ferrum_edge::plugins::RequestContext {
    let _ = aggregate_tool_names(plugin, session_id, warm_id).await;
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    }));
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    ctx
}

/// Issue #5341: a response-phase refusal must name the pending request. The
/// upstream failure paths in particular have no readable JSON-RPC id of their
/// own, so an `id: null` there leaves the caller waiting for its own timeout.
#[tokio::test]
async fn response_phase_refusals_name_the_admitted_request_id() {
    let server = start_mcp_output_schema_tool_server(weather_output_schema()).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_output_validation_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    // An upstream error page: not inspectable JSON, refused at header time.
    let mut ctx =
        route_validated_tool_call_with_id(&plugin, &session_id, 950, json!("call-alpha")).await;
    let mut error_page_headers = HashMap::from([
        ("content-type".to_string(), "text/html".to_string()),
        ("content-length".to_string(), "64".to_string()),
    ]);
    let (status, body, _) = reject_json(
        plugin
            .after_proxy(&mut ctx, 503, &mut error_page_headers)
            .await,
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], json!(-32012));
    assert_eq!(body["id"], json!("call-alpha"));

    // An exact numeric wire token is reflected byte-for-byte, not through f64.
    let mut ctx = route_validated_tool_call_with_id(&plugin, &session_id, 951, json!(952)).await;
    let id = "18446744073709551616";
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"github.create_pr","arguments":{{"repo":"payments-api"}}}}}}"#
    );
    let (mut ctx_raw, mut headers) = mcp_ctx_raw(body.into_bytes());
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    assert!(matches!(
        plugin.before_proxy(&mut ctx_raw, &mut headers).await,
        PluginResult::Continue
    ));
    let mut event_stream_headers = HashMap::from([
        ("content-type".to_string(), "text/event-stream".to_string()),
        ("content-length".to_string(), "64".to_string()),
    ]);
    let (_, refused, _) = reject_raw(
        plugin
            .after_proxy(&mut ctx_raw, 200, &mut event_stream_headers)
            .await,
    );
    assert_eq!(raw_response_id(&refused), id);

    // Each in-flight request keeps its own identity: the ordinary numeric call
    // above is refused under its own id, not the huge token's.
    let mut plain_headers = HashMap::from([
        ("content-type".to_string(), "text/plain".to_string()),
        ("content-length".to_string(), "64".to_string()),
    ]);
    let (_, refused, _) = reject_json(plugin.after_proxy(&mut ctx, 200, &mut plain_headers).await);
    assert_eq!(refused["error"]["code"], json!(-32012));
    assert_eq!(refused["id"], json!(952));
}

/// Issues #5342 / #5410: the session `GET` listener is an opt-in surface —
/// answering `405` is equally conforming — and opting in never moves a POST
/// request's response onto that stream.
#[tokio::test]
async fn aggregate_sse_multiplexing_is_off_unless_explicitly_enabled() {
    // No `sessions` block at all: GET keeps the 405 and POSTs answer inline.
    let plugin = create_plugin("mcp_gateway", &aggregate_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    let (mut ctx, mut headers) = sse_get_ctx(None, Some("text/event-stream"));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        status, 405,
        "the aggregate SSE surfaces must be off by default"
    );
    assert!(body["error"].as_str().unwrap().contains("disabled"));

    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) = sse_get(&session_id);
    let (status, _, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 405);
    assert!(
        !mcp_aggregate_sse_listener_is_staged_for_test(&ctx),
        "no listener may be staged while multiplexing is off"
    );

    // The request's response stays on its own POST, as the transport requires.
    let (status, body, _) = reject_json(ping(&plugin, &session_id, json!("inline")).await);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!("inline"));
    assert!(body["result"].is_object());

    // Opting in restores the listener.
    let opted_in = mcp_plugin();
    let session_id = initialize(&opted_in).await;
    let (mut ctx, mut headers) = sse_get(&session_id);
    let (status, _, response_headers) =
        reject_raw(opted_in.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
}

/// Issue #5349: the parity metadata must name every phase the plugin is active
/// on, including the response hooks it declares through the trait itself.
#[tokio::test]
async fn mcp_gateway_parity_metadata_names_its_active_response_phases() {
    let meta = ferrum_edge::plugins::BUILTIN_PLUGIN_PARITY_META
        .iter()
        .find(|meta| meta.name == "mcp_gateway")
        .expect("mcp_gateway parity metadata");
    for phase in [
        "before_proxy",
        "transform_request_body",
        "transform_response_body",
        "after_proxy",
        "on_final_response_body",
    ] {
        assert!(
            meta.active_phases.contains(phase),
            "parity metadata omits the active {phase} phase: {}",
            meta.active_phases
        );
    }

    // Issue #5410 removed the committed-response hook with the cross-connection
    // publication it existed to gate: POST-attached delivery has no visibility
    // boundary to defer past. The declaration and the documented phase list must
    // agree in BOTH directions, so neither can drift back on its own.
    let plugin = create_plugin("mcp_gateway", &aggregate_config("http://127.0.0.1:9/mcp"))
        .unwrap()
        .unwrap();
    assert!(!plugin.requires_response_committed_hook());
    assert!(
        !meta.active_phases.contains("on_response_committed"),
        "an undeclared committed hook must not appear in the documented phase list"
    );
}

/// The published `McpGatewayConfig` component, compiled as a Draft 2020-12
/// validator with the rest of `openapi.yaml` available for local `$ref`s.
fn mcp_gateway_component_validator() -> jsonschema::Validator {
    let spec: Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/McpGatewayConfig",
        "components": spec["components"].clone()
    });
    jsonschema::draft202012::options()
        .build(&schema)
        .expect("McpGatewayConfig schema compiles")
}

fn schema_fixture_base() -> Value {
    json!({
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp" },
        "servers": {
            "demo": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "demo" }
        }
    })
}

fn schema_fixture(overrides: Value) -> Value {
    let mut config = schema_fixture_base();
    let object = config.as_object_mut().expect("fixture base is an object");
    for (key, value) in overrides.as_object().expect("overrides are an object") {
        object.insert(key.clone(), value.clone());
    }
    config
}

/// An aggregate fixture whose single `demo` server also carries `extra`.
fn server_fixture(extra: Value) -> Value {
    let mut server = json!({ "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "demo" });
    for (key, value) in extra
        .as_object()
        .expect("extra server fields are an object")
    {
        server[key] = value.clone();
    }
    schema_fixture(json!({ "servers": { "demo": server } }))
}

/// An aggregate fixture whose single `policy.tools` entry is `entry`.
fn grant_fixture(entry: Value) -> Value {
    schema_fixture(json!({ "policy": { "tools": { "demo.thing": entry } } }))
}

/// An aggregate fixture whose single `policy.tools` entry is `key` → `entry`.
fn grant_key_fixture(key: &str, entry: Value) -> Value {
    schema_fixture(json!({ "policy": { "tools": { (key): entry } } }))
}

/// Distinct ACL group names `group-{start}` through `group-{end - 1}`.
fn numbered_groups(start: usize, end: usize) -> Vec<String> {
    (start..end).map(|index| format!("group-{index}")).collect()
}

/// Issue #5346: the component is the plugin's published admission contract, so
/// a differential corpus must agree with the constructor rather than accepting
/// configs the runtime refuses or refusing defaults the runtime accepts.
#[tokio::test]
async fn mcp_gateway_openapi_component_matches_runtime_admission() {
    let validator = mcp_gateway_component_validator();

    let transparent = json!({
        "mode": "transparent_proxy",
        "endpoint": { "path": "/mcp" },
        "servers": {
            "demo": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "demo" }
        }
    });
    let transparent_with = |overrides: Value| {
        let mut config = transparent.clone();
        let object = config
            .as_object_mut()
            .expect("transparent base is an object");
        for (key, value) in overrides.as_object().expect("overrides are an object") {
            object.insert(key.clone(), value.clone());
        }
        config
    };

    let too_many_server_headers: serde_json::Map<String, Value> = (0..33)
        .map(|index| (format!("x-h{index}"), json!("v")))
        .collect();
    let fixtures: Vec<(&str, Value)> = vec![
        // Minimal and documented shapes.
        ("minimal aggregate", schema_fixture_base()),
        ("minimal transparent", transparent.clone()),
        (
            "documented example",
            json!({
                "enabled": true,
                "mode": "aggregate_router",
                "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
                "discovery": {
                    "namespace_separator": ".",
                    "cache_ttl_seconds": 300,
                    "on_new_tool": "hide_until_configured",
                    "on_schema_change": "hide_until_configured"
                },
                "sessions": {
                    "downstream_session_header": "mcp-session-id",
                    "upstream_session_header": "mcp-session-id",
                    "initialize_upstreams": "lazy",
                    "session_ttl_seconds": 3600,
                    "max_sessions": 16384
                },
                "servers": {
                    "github": {
                        "upstream_url": "http://github-mcp.example/mcp",
                        "namespace": "github",
                        "expose_tools": true
                    },
                    "jira": {
                        "upstream_url": "http://jira-mcp.example/mcp",
                        "namespace": "jira",
                        "expose_tools": true
                    }
                },
                "policy": {
                    "default_action": "deny",
                    "tools": {
                        "github.create_pr": { "action": "allow" },
                        "jira.create_issue": { "action": "allow" }
                    }
                },
                "validation": {
                    "validate_tool_arguments": true,
                    "validate_tool_results": false,
                    "max_batch_items": 32,
                    "max_batch_bytes": 1048576,
                    "max_batch_item_bytes": 262144,
                    "max_batch_response_bytes": 1048576
                }
            }),
        ),
        // Explicit nulls the constructor treats exactly as omission.
        ("null enabled", schema_fixture(json!({ "enabled": null }))),
        (
            "null discovery",
            schema_fixture(json!({ "discovery": null })),
        ),
        ("null sessions", schema_fixture(json!({ "sessions": null }))),
        (
            "null capabilities",
            schema_fixture(json!({ "capabilities": null })),
        ),
        ("null policy", schema_fixture(json!({ "policy": null }))),
        (
            "null validation",
            schema_fixture(json!({ "validation": null })),
        ),
        (
            "null observability",
            schema_fixture(json!({ "observability": null })),
        ),
        (
            "null protocol_versions",
            schema_fixture(json!({ "endpoint": { "path": "/mcp", "protocol_versions": null } })),
        ),
        (
            "null max_sessions",
            schema_fixture(json!({ "sessions": { "max_sessions": null } })),
        ),
        (
            "null cache_ttl_seconds",
            schema_fixture(json!({ "discovery": { "cache_ttl_seconds": null } })),
        ),
        (
            "null server enabled",
            schema_fixture(json!({
                "servers": {
                    "demo": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "demo",
                        "enabled": null
                    }
                }
            })),
        ),
        (
            "null policy.tools",
            schema_fixture(json!({ "policy": { "tools": null } })),
        ),
        // Per-consumer tool grants.
        (
            "tool grant groups",
            grant_fixture(json!({
                "action": "allow",
                "allowed_groups": ["readers", "readers"],
                "denied_groups": ["suspended"]
            })),
        ),
        (
            "null tool grant groups on a deny entry",
            grant_fixture(json!({
                "action": "deny",
                "allowed_groups": null,
                "denied_groups": null
            })),
        ),
        (
            "empty allowed_groups",
            grant_fixture(json!({ "action": "allow", "allowed_groups": [] })),
        ),
        (
            "empty denied_groups",
            grant_fixture(json!({ "action": "allow", "denied_groups": [] })),
        ),
        (
            "blank grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": [" \t"] })),
        ),
        (
            "over-long grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": ["g".repeat(256)] })),
        ),
        (
            "longest grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": ["g".repeat(255)] })),
        ),
        (
            "non-string grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": [7] })),
        ),
        (
            "scalar allowed_groups",
            grant_fixture(json!({ "action": "allow", "allowed_groups": "readers" })),
        ),
        (
            "grant groups on a deny entry",
            grant_fixture(json!({ "action": "deny", "allowed_groups": ["readers"] })),
        ),
        (
            "grant groups on a hidden entry",
            grant_fixture(json!({ "action": "hide_from_discovery", "denied_groups": ["readers"] })),
        ),
        (
            "too many grant group entries",
            grant_fixture(json!({ "action": "allow", "allowed_groups": vec!["same"; 513] })),
        ),
        (
            "control-character grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": ["a\x01b"] })),
        ),
        (
            "tab-bearing grant group",
            grant_fixture(json!({ "action": "allow", "allowed_groups": ["a\tb"] })),
        ),
        // Unknown keys, at every placement the constructor closes.
        ("unknown root key", schema_fixture(json!({ "bogus": 1 }))),
        (
            "unknown endpoint key",
            schema_fixture(json!({ "endpoint": { "path": "/mcp", "bogus": 1 } })),
        ),
        (
            "unknown discovery key",
            schema_fixture(json!({ "discovery": { "bogus": 1 } })),
        ),
        (
            "unknown sessions key",
            schema_fixture(json!({ "sessions": { "bogus": 1 } })),
        ),
        (
            "unknown capabilities key",
            schema_fixture(json!({ "capabilities": { "bogus": 1 } })),
        ),
        (
            "unknown policy key",
            schema_fixture(json!({ "policy": { "bogus": 1 } })),
        ),
        (
            "unknown validation key",
            schema_fixture(json!({ "validation": { "bogus": 1 } })),
        ),
        (
            "unknown observability key",
            schema_fixture(json!({ "observability": { "bogus": 1 } })),
        ),
        (
            "unknown server key",
            schema_fixture(json!({
                "servers": {
                    "demo": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "demo",
                        "bogus": 1
                    }
                }
            })),
        ),
        (
            "unknown tool policy key",
            schema_fixture(json!({
                "policy": { "tools": { "demo.thing": { "action": "allow", "bogus": 1 } } }
            })),
        ),
        (
            "stdio spawn server",
            schema_fixture(json!({
                "servers": {
                    "demo": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "demo",
                        "command": "npx"
                    }
                }
            })),
        ),
        (
            "inert result logging",
            schema_fixture(json!({ "observability": { "log_raw_results": true } })),
        ),
        (
            "inert result hashing",
            schema_fixture(json!({ "observability": { "log_result_hash": true } })),
        ),
        // Expressible scalar constraints.
        (
            "root endpoint",
            schema_fixture(json!({ "endpoint": { "path": "/" } })),
        ),
        (
            "dot-segment endpoint",
            schema_fixture(json!({ "endpoint": { "path": "/mcp/../admin" } })),
        ),
        (
            "percent-escaped endpoint",
            schema_fixture(json!({ "endpoint": { "path": "/%2fmcp" } })),
        ),
        (
            "relative endpoint",
            schema_fixture(json!({ "endpoint": { "path": "mcp" } })),
        ),
        (
            "blank protocol version",
            schema_fixture(json!({ "endpoint": { "path": "/mcp", "protocol_versions": [" "] } })),
        ),
        (
            "empty protocol versions",
            schema_fixture(json!({ "endpoint": { "path": "/mcp", "protocol_versions": [] } })),
        ),
        (
            "zero cache ttl",
            schema_fixture(json!({ "discovery": { "cache_ttl_seconds": 0 } })),
        ),
        (
            "empty namespace separator",
            schema_fixture(json!({ "discovery": { "namespace_separator": "" } })),
        ),
        (
            "blank namespace",
            schema_fixture(json!({
                "servers": {
                    "demo": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": " " }
                }
            })),
        ),
        (
            "invalid session header",
            schema_fixture(json!({ "sessions": { "downstream_session_header": "bad header" } })),
        ),
        (
            "non-http upstream",
            schema_fixture(json!({
                "servers": { "demo": { "upstream_url": "stdio://x", "namespace": "demo" } }
            })),
        ),
        (
            "query-bearing upstream",
            schema_fixture(json!({
                "servers": {
                    "demo": { "upstream_url": "http://127.0.0.1:9/mcp?a=1", "namespace": "demo" }
                }
            })),
        ),
        (
            "fragment-bearing upstream",
            schema_fixture(json!({
                "servers": {
                    "demo": { "upstream_url": "http://127.0.0.1:9/mcp#f", "namespace": "demo" }
                }
            })),
        ),
        (
            "credential-bearing upstream",
            schema_fixture(json!({
                "servers": {
                    "demo": { "upstream_url": "http://u:p@127.0.0.1:9/mcp", "namespace": "demo" }
                }
            })),
        ),
        ("no servers", schema_fixture(json!({ "servers": {} }))),
        // Expressible mode constraints.
        (
            "transparent result validation",
            transparent_with(json!({ "validation": { "validate_tool_results": true } })),
        ),
        (
            "transparent result validation disabled",
            transparent_with(json!({ "validation": { "validate_tool_results": false } })),
        ),
        (
            "transparent discovery field",
            transparent_with(json!({ "discovery": { "cache_ttl_seconds": 300 } })),
        ),
        (
            "transparent policy field",
            transparent_with(json!({ "policy": { "default_action": "allow" } })),
        ),
        (
            "advertise logging without passthrough",
            schema_fixture(json!({ "capabilities": { "advertise_logging": true } })),
        ),
        (
            "advertise tasks without passthrough",
            schema_fixture(json!({ "capabilities": { "advertise_tasks": true } })),
        ),
        (
            "advertise completions with passthrough",
            schema_fixture(json!({
                "capabilities": {
                    "advertise_completions": true,
                    "passthrough_unknown_methods": true
                }
            })),
        ),
        // Per-server upstream headers and the client-credential opt-in.
        (
            "server headers",
            server_fixture(
                json!({ "headers": { "Authorization": "Bearer svc", "x-api-key": "k" } }),
            ),
        ),
        (
            "null server headers",
            server_fixture(json!({ "headers": null })),
        ),
        (
            "scalar server headers",
            server_fixture(json!({ "headers": "Authorization: x" })),
        ),
        (
            "empty server header value",
            server_fixture(json!({ "headers": { "x-api-key": "" } })),
        ),
        (
            "non-string server header value",
            server_fixture(json!({ "headers": { "x-api-key": 7 } })),
        ),
        (
            "invalid server header name",
            server_fixture(json!({ "headers": { "bad header": "v" } })),
        ),
        (
            "control-character server header value",
            server_fixture(json!({ "headers": { "x-api-key": "a\nb" } })),
        ),
        (
            "too many server headers",
            server_fixture(json!({ "headers": too_many_server_headers })),
        ),
        (
            "forward client credentials",
            server_fixture(json!({ "forward_client_credentials": true })),
        ),
        (
            "null forward client credentials",
            server_fixture(json!({ "forward_client_credentials": null })),
        ),
        (
            "transparent forward client credentials",
            transparent_with(json!({
                "servers": {
                    "demo": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "demo",
                        "forward_client_credentials": false
                    }
                }
            })),
        ),
        // Prompt and resource policy.
        (
            "prompt and resource policy",
            schema_fixture(json!({
                "policy": {
                    "default_action": "deny",
                    "default_prompt_action": "allow",
                    "default_resource_action": "deny",
                    "prompts": { "demo.review": { "action": "deny" } },
                    "resources": { "mcp://demo/x": { "action": "allow" } }
                }
            })),
        ),
        (
            "null prompt and resource policy",
            schema_fixture(json!({
                "policy": {
                    "default_prompt_action": null,
                    "default_resource_action": null,
                    "prompts": null,
                    "resources": null
                }
            })),
        ),
        (
            "hidden prompt action",
            schema_fixture(json!({
                "policy": { "prompts": { "demo.review": { "action": "hide_from_discovery" } } }
            })),
        ),
        (
            "prompt policy without action",
            schema_fixture(json!({ "policy": { "prompts": { "demo.review": {} } } })),
        ),
        (
            "scalar resource policy entry",
            schema_fixture(json!({ "policy": { "resources": { "mcp://demo/x": "allow" } } })),
        ),
        (
            "unknown resource policy key",
            schema_fixture(json!({
                "policy": { "resources": { "mcp://demo/x": { "action": "allow", "bogus": 1 } } }
            })),
        ),
        (
            "invalid default prompt action",
            schema_fixture(json!({ "policy": { "default_prompt_action": "hide_from_discovery" } })),
        ),
        (
            "transparent prompt policy",
            transparent_with(json!({ "policy": { "prompts": {} } })),
        ),
        (
            "transparent default resource action",
            transparent_with(json!({ "policy": { "default_resource_action": "allow" } })),
        ),
    ];

    for (name, config) in fixtures {
        let schema_admits = validator.is_valid(&config);
        let runtime_admits = create_plugin("mcp_gateway", &config).is_ok();
        assert_eq!(
            schema_admits, runtime_admits,
            "{name}: schema={schema_admits} runtime={runtime_admits} config={config}"
        );
    }

    // Relationships between sibling values are deliberately left to plugin
    // load: portable JSON Schema cannot compare them. These must therefore pass
    // the schema and fail the constructor, and the component description says so.
    let runtime_only: Vec<(&str, Value)> = vec![
        (
            "batch item bound above the batch bound",
            schema_fixture(json!({
                "validation": { "max_batch_bytes": 1024, "max_batch_item_bytes": 4096 }
            })),
        ),
        (
            "SSE event bound above the retention budget",
            schema_fixture(json!({
                "sessions": { "sse_max_event_bytes": 100, "sse_max_retained_bytes": 50 }
            })),
        ),
        (
            "no exposed catalog family",
            schema_fixture(json!({
                "servers": {
                    "demo": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "demo",
                        "expose_tools": false
                    }
                }
            })),
        ),
        (
            "two enabled transparent servers",
            transparent_with(json!({
                "servers": {
                    "one": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "one" },
                    "two": { "upstream_url": "http://127.0.0.1:10/mcp", "namespace": "two" }
                }
            })),
        ),
        (
            "duplicate namespaces",
            schema_fixture(json!({
                "servers": {
                    "one": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "same" },
                    "two": { "upstream_url": "http://127.0.0.1:10/mcp", "namespace": "same" }
                }
            })),
        ),
        (
            "multi-byte grant group over 255 bytes",
            grant_fixture(json!({ "action": "allow", "allowed_groups": ["é".repeat(128)] })),
        ),
        (
            "grant key outside every server namespace",
            grant_key_fixture(
                "other.thing",
                json!({ "action": "allow", "denied_groups": ["x"] }),
            ),
        ),
        (
            "a grant group in both lists",
            grant_fixture(json!({
                "action": "allow",
                "allowed_groups": ["readers"],
                "denied_groups": ["readers"]
            })),
        ),
        (
            "reserved server header name",
            server_fixture(json!({ "headers": { "Content-Type": "text/plain" } })),
        ),
        (
            "case-insensitive duplicate server header",
            server_fixture(json!({ "headers": { "x-key": "a", "X-Key": "b" } })),
        ),
        (
            "session header as a server header",
            server_fixture(json!({ "headers": { "Mcp-Session-Id": "v" } })),
        ),
        (
            "unset plugin secret server header reference",
            server_fixture(json!({
                "headers": { "authorization": "${FERRUM_PLUGIN_SECRET_MCP_GATEWAY_PARITY_UNSET}" }
            })),
        ),
        (
            "more distinct grant groups than the policy cap",
            schema_fixture(json!({
                "policy": {
                    "tools": {
                        "demo.one": {
                            "action": "allow",
                            "allowed_groups": numbered_groups(0, 300)
                        },
                        "demo.two": {
                            "action": "allow",
                            "denied_groups": numbered_groups(300, 513)
                        }
                    }
                }
            })),
        ),
    ];
    for (name, config) in runtime_only {
        assert!(
            validator.is_valid(&config),
            "{name}: portable JSON Schema cannot express this relationship"
        );
        assert!(
            create_plugin("mcp_gateway", &config).is_err(),
            "{name}: the constructor must still enforce it"
        );
    }
}

// ---------------------------------------------------------------------------
// Aggregate admission holds on the final request
// ---------------------------------------------------------------------------

/// A `request_transformer` instance built from body rules only.
fn body_transformer(rules: Value) -> Arc<dyn ferrum_edge::plugins::Plugin> {
    create_plugin("request_transformer", &json!({ "rules": rules }))
        .unwrap()
        .unwrap()
}

/// Admit one aggregate request, then run the request-body transform stage the
/// proxy runs before its final request-body hook on every dispatch ladder: this
/// plugin's own public→upstream rewrite, then the later body transformer.
async fn admit_and_transform(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    later: Option<&Arc<dyn ferrum_edge::plugins::Plugin>>,
    session_id: &str,
    request: Value,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
    Vec<u8>,
) {
    let (mut ctx, mut headers) = mcp_ctx(request.clone());
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let admitted = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(admitted, PluginResult::Continue),
        "the call must be admitted and routed upstream: {admitted:?}"
    );
    let mut body = serde_json::to_vec(&request).unwrap();
    for stage in std::iter::once(plugin).chain(later) {
        let transformed = stage
            .transform_request_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &headers,
            )
            .await;
        if let Some(rewritten) = transformed {
            body = rewritten;
        }
    }
    (ctx, headers, body)
}

/// Run the final request-body hook the way both dispatch ladders do: on the
/// short-lived hook-context clone HTTP/1.1 and HTTP/2 build, and on the live
/// context native HTTP/3 hands the hook. Both must reach the same verdict.
async fn final_body_verdicts(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    ctx: &mut ferrum_edge::plugins::RequestContext,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> [PluginResult; 2] {
    let mut hook_ctx = ferrum_edge::_test_support::clone_for_final_request_body_hooks_for_test(ctx);
    let h1_h2 = plugin
        .on_final_request_body_with_context(&mut hook_ctx, headers, body)
        .await;
    let h3 = plugin
        .on_final_request_body_with_context(ctx, headers, body)
        .await;
    [h1_h2, h3]
}

fn assert_admission_drift_refused(verdicts: [PluginResult; 2], request_id: i64, case: &str) {
    assert_admission_drift_refused_with_id(verdicts, json!(request_id), case);
}

/// As [`assert_admission_drift_refused`], for a message whose refusal carries
/// `expected_id` (`null` for a notification or a client-sent response).
fn assert_admission_drift_refused_with_id(
    verdicts: [PluginResult; 2],
    expected_id: Value,
    case: &str,
) {
    for verdict in verdicts {
        let (status, body, _) = reject_json(verdict);
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], json!(-32014), "{case}: {body}");
        assert_eq!(
            body["error"]["message"], "MCP request changed after gateway admission",
            "{case}"
        );
        assert_eq!(body["id"], expected_id, "{case}: names the call");
    }
}

fn assert_admission_holds(verdicts: [PluginResult; 2], case: &str) {
    for verdict in verdicts {
        assert!(
            matches!(verdict, PluginResult::Continue),
            "{case}: {verdict:?}"
        );
    }
}

async fn aggregate_plugin_with_catalog() -> (MockServer, Arc<dyn ferrum_edge::plugins::Plugin>) {
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    (server, plugin)
}

fn allowed_tool_call(request_id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": "github.create_pr",
            "alias": "merge_pr",
            "arguments": { "repo": "payments-api" }
        }
    })
}

fn prompt_get(request_id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "prompts/get",
        "params": { "name": "github.code_review", "arguments": { "focus": "security" } }
    })
}

fn resource_read(request_id: i64, public_uri: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "resources/read",
        "params": { "uri": public_uri }
    })
}

/// The advisory's scenario: the client names an allowed tool, a later
/// `request_transformer` rule moves a client-supplied alias into `params.name`,
/// and the denied upstream tool would otherwise be dispatched.
#[tokio::test]
async fn aggregate_later_body_rename_to_denied_tool_is_refused_before_egress() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    assert!(plugin.enforces_finalized_request_policy());
    let session_id = initialize(&plugin).await;
    let rename = body_transformer(json!([
        {"operation": "rename", "target": "body", "key": "params.alias", "new_key": "params.name"}
    ]));

    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&rename), &session_id, allowed_tool_call(51)).await;
    let final_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        final_body["params"]["name"], "merge_pr",
        "precondition: the later transform replaced the admitted upstream name"
    );
    assert!(plugin.enforces_final_request_body_policy(&ctx, &headers, &body));
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        51,
        "renamed to a denied tool",
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.admission_violation")
            .map(String::as_str),
        Some("target_changed")
    );
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );

    // Control: the same allowed call without the later rename still reaches
    // the upstream under the gateway's own recorded public→upstream rewrite.
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(52)).await;
    let final_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(final_body["params"]["name"], "create_pr");
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "the gateway's own rewrite",
    );

    // Control: the denied tool named directly is still refused at admission.
    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 53,
        "method": "tools/call",
        "params": { "name": "github.merge_pr", "arguments": {} }
    }));
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let (_, denied, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(denied["error"]["code"], json!(-32001));
}

#[tokio::test]
async fn aggregate_final_body_refuses_method_argument_and_destination_drift() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;

    let swap = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "method", "value": "prompts/get"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, allowed_tool_call(61)).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        61,
        "method replaced",
    );

    let swap = body_transformer(json!([{
        "operation": "update",
        "target": "body",
        "key": "params.arguments.repo",
        "value": "billing-api"
    }]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, allowed_tool_call(62)).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        62,
        "validated arguments replaced",
    );

    let swap = body_transformer(json!([
        {"operation": "add", "target": "body", "key": "params.arguments.force", "value": true}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, allowed_tool_call(63)).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        63,
        "argument added after validation",
    );

    // A member outside the admitted operation may still be shaped.
    let shape = body_transformer(json!([
        {"operation": "add", "target": "body", "key": "params._meta.source", "value": "gateway"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&shape), &session_id, allowed_tool_call(64)).await;
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "unrelated params member",
    );

    // Retargeting the selected upstream after admission is refused too.
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(65)).await;
    ctx.route_override_backend_host = Some("unadmitted-mcp.example".to_string());
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        65,
        "destination replaced",
    );

    // The public spelling reaching the upstream means the gateway's own rewrite
    // did not happen, which is not the admitted operation either.
    let (mut ctx, headers, _) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(66)).await;
    let public_body = serde_json::to_vec(&allowed_tool_call(66)).unwrap();
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &public_body).await,
        66,
        "public name forwarded unrewritten",
    );

    // A final body that stopped being one unambiguous JSON-RPC object.
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(67)).await;
    let text = String::from_utf8(body).unwrap();
    let method = "\"method\":\"tools/call\"";
    let duplicated = text.replacen(method, &format!("{method},{method}"), 1);
    assert_ne!(duplicated, text, "precondition: a duplicate was injected");
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, duplicated.as_bytes()).await,
        67,
        "duplicate member",
    );
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, b"[]").await,
        67,
        "no longer a singleton request",
    );
}

/// An aggregate gateway over [`start_mcp_catalog_server`] that allows every
/// tool by policy, with `discovery.on_new_tool` left at its default when
/// `on_new_tool` is `None`.
fn allow_all_aggregate_plugin(
    server: &MockServer,
    on_new_tool: Option<&str>,
) -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["policy"] = json!({ "default_action": "allow" });
    match on_new_tool {
        Some(behavior) => config["discovery"] = json!({ "on_new_tool": behavior }),
        None => {
            config.as_object_mut().unwrap().remove("discovery");
        }
    }
    create_plugin("mcp_gateway", &config).unwrap().unwrap()
}

/// `discovery.on_new_tool` defaults to `hide_until_configured`, whatever the
/// policy's `default_action`: a tool the upstream newly advertises and no
/// `policy.tools` entry names is neither listed nor callable, and its
/// `tools/call` is denied `-32001` by gateway policy before any argument is
/// looked at. Only `on_new_tool: allow` (or configuring the tool) admits it.
#[tokio::test]
async fn aggregate_default_discovery_denies_calls_to_unconfigured_new_tools() {
    let server = start_mcp_catalog_server().await;
    let call = json!({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "tools/call",
        "params": { "name": "github.merge_pr", "arguments": {} }
    });

    let plugin = allow_all_aggregate_plugin(&server, None);
    let session_id = initialize(&plugin).await;
    let names = aggregate_tool_names(&plugin, &session_id, 71).await;
    assert!(
        names.is_empty(),
        "new tools stay hidden by default: {names:?}"
    );
    let (mut ctx, mut headers) = mcp_ctx(call.clone());
    headers.insert("mcp-session-id".to_string(), session_id);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(70), "{body}");
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
    assert_eq!(
        body["error"]["message"], "MCP tool call denied by gateway policy",
        "{body}"
    );

    let plugin = allow_all_aggregate_plugin(&server, Some("allow"));
    let session_id = initialize(&plugin).await;
    let names = aggregate_tool_names(&plugin, &session_id, 72).await;
    assert!(
        names.iter().any(|name| name == "github.merge_pr"),
        "{names:?}"
    );
    let (mut ctx, mut headers) = mcp_ctx(call);
    headers.insert("mcp-session-id".to_string(), session_id);
    let routed = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(routed, PluginResult::Continue), "{routed:?}");
}

/// A redacting `ai_prompt_shield` (`scan_fields: mcp_arguments`) runs before
/// `mcp_gateway` and rewrites the buffered body views, so the gateway admits
/// the redacted arguments, forwards exactly them, and accepts them at its
/// final request-body check. A later plugin that changes the admitted
/// arguments is still refused.
#[tokio::test]
async fn aggregate_admits_and_forwards_shield_redacted_arguments() {
    let server = start_mcp_catalog_server().await;
    let plugin = allow_all_aggregate_plugin(&server, Some("allow"));
    let shield_config = json!({
        "action": "redact",
        "scan_fields": "mcp_arguments",
        "patterns": ["email"]
    });
    let shield = create_plugin("ai_prompt_shield", &shield_config)
        .unwrap()
        .unwrap();
    assert!(shield.priority() < plugin.priority());
    let session_id = initialize(&plugin).await;
    let restore = body_transformer(json!([{
        "operation": "update",
        "target": "body",
        "key": "params.arguments.contact",
        "value": "alice@example.com"
    }]));

    for (request_id, later) in [(73, None), (74, Some(&restore))] {
        let request = json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {
                "name": "github.merge_pr",
                "arguments": { "contact": "alice@example.com" }
            }
        });
        let (mut ctx, mut headers) = mcp_ctx(request.clone());
        headers.insert("mcp-session-id".to_string(), session_id.clone());
        let shielded = shield.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(shielded, PluginResult::Continue), "{shielded:?}");
        assert!(ctx.metadata.contains_key("ai_shield_redacted"));
        let admitted = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(admitted, PluginResult::Continue),
            "the shield-redacted call must be admitted: {admitted:?}"
        );
        let mut body = serde_json::to_vec(&request).unwrap();
        for stage in [&shield, &plugin].into_iter().chain(later) {
            let transformed = stage
                .transform_request_body_with_context(
                    &mut ctx,
                    &body,
                    Some("application/json"),
                    &headers,
                )
                .await;
            if let Some(rewritten) = transformed {
                body = rewritten;
            }
        }
        let forwarded: Value = serde_json::from_slice(&body).unwrap();
        let verdicts = final_body_verdicts(&plugin, &mut ctx, &headers, &body).await;
        if later.is_some() {
            assert_eq!(
                forwarded["params"]["arguments"]["contact"], "alice@example.com",
                "{forwarded}"
            );
            assert_admission_drift_refused(verdicts, request_id, "arguments restored");
            continue;
        }
        assert_eq!(forwarded["params"]["name"], "merge_pr", "{forwarded}");
        assert_eq!(
            forwarded["params"]["arguments"],
            json!({ "contact": "[REDACTED:email]" }),
            "{forwarded}"
        );
        assert_admission_holds(verdicts, "shield-redacted arguments");
    }
}

#[tokio::test]
async fn aggregate_final_body_refuses_prompt_and_resource_target_drift() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;

    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, prompt_get(71)).await;
    let final_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(final_body["params"]["name"], "code_review");
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "the gateway's own prompt rewrite",
    );

    let swap = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "params.name", "value": "internal_prompt"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, prompt_get(72)).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        72,
        "prompts/get name replaced",
    );

    let swap = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "params.arguments.focus", "value": "none"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, prompt_get(73)).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        73,
        "prompts/get arguments replaced",
    );

    let (status, listed, _) =
        aggregate_request_with_metadata(&plugin, &session_id, 74, "resources/list", json!({}))
            .await;
    assert_eq!(status, 200);
    let public_uri = listed["result"]["resources"][0]["uri"]
        .as_str()
        .unwrap_or_else(|| panic!("resources/list returned no resource: {listed}"))
        .to_string();
    let read = resource_read(75, &public_uri);
    let (mut ctx, headers, body) = admit_and_transform(&plugin, None, &session_id, read).await;
    let final_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(final_body["params"]["uri"], "file:///project/README.md");
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "the gateway's own resource rewrite",
    );

    let swap = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "params.uri", "value": "file:///etc/hosts"}
    ]));
    let read = resource_read(76, &public_uri);
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, read).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        76,
        "resources/read URI replaced",
    );
}

/// The re-check is scoped to requests this instance routed: an unrelated
/// request on the same proxy is never refused by it.
#[tokio::test]
async fn aggregate_final_body_check_ignores_requests_it_did_not_route() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/elsewhere".to_string();
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"merge_pr"}}"#;
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &headers, body));
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, body).await,
        "request this instance never admitted",
    );

    // Transparent mode has no aggregate admission to re-check.
    let transparent = create_plugin(
        "mcp_gateway",
        &transparent_config("http://github-mcp.example:8080/mcp"),
    )
    .unwrap()
    .unwrap();
    assert!(!transparent.enforces_finalized_request_policy());
}

// ---------------------------------------------------------------------------
// External session owners are bound to their identity realm
// ---------------------------------------------------------------------------

const ISSUER_A: &str = "https://issuer-a.example";
const ISSUER_B: &str = "https://issuer-b.example";

/// One `jwks_auth` instance accepting two issuers with distinct signing keys.
fn two_issuer_jwks_auth() -> ferrum_edge::plugins::jwks_auth::JwksAuth {
    use super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid;
    let key_a = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    let key_b = include_bytes!("../../../tests/fixtures/test_rsa_public_other.pem");
    let jwks_a = build_rsa_jwks_from_pem_with_kid(key_a, "issuer-a");
    let jwks_b = build_rsa_jwks_from_pem_with_kid(key_b, "issuer-b");
    ferrum_edge::plugins::jwks_auth::JwksAuth::new(
        &json!({
            "providers": [
                { "issuer": ISSUER_A, "jwks": jwks_a.to_string() },
                { "issuer": ISSUER_B, "jwks": jwks_b.to_string() }
            ]
        }),
        PluginHttpClient::default(),
    )
    .expect("two-issuer jwks_auth")
}

/// Authenticate a caller through `jwks_auth` as `subject` from `issuer`, with
/// no Consumer mapping, exactly as the authentication phase does before
/// `mcp_gateway` runs.
async fn authenticate_via_issuer(
    auth: &ferrum_edge::plugins::jwks_auth::JwksAuth,
    caller: McpCaller,
    issuer: &str,
    subject: &str,
) -> McpCaller {
    let claims = json!({ "iss": issuer, "sub": subject });
    let caller = authenticate_with_claims(auth, caller, &claims).await;
    assert_eq!(caller.0.authenticated_identity.as_deref(), Some(subject));
    caller
}

/// Authenticate a caller through `jwks_auth` with a token carrying `claims`,
/// signed by issuer B's key when `iss` names issuer B and by issuer A's key
/// otherwise, with no Consumer mapping.
async fn authenticate_with_claims(
    auth: &ferrum_edge::plugins::jwks_auth::JwksAuth,
    caller: McpCaller,
    claims: &Value,
) -> McpCaller {
    let (mut ctx, headers) = caller;
    let (private_key, kid): (&[u8], &str) = if claims["iss"] == ISSUER_B {
        (
            include_bytes!("../../../tests/fixtures/test_rsa_private_other.pem"),
            "issuer-b",
        )
    } else {
        (
            include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
            "issuer-a",
        )
    };
    let token = super::jwks_auth_support::create_rs256_token_with_kid(claims, private_key, kid);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = None;
    ctx.headers
        .retain(|name, _| !name.eq_ignore_ascii_case("authorization"));
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    let result = auth
        .authenticate(&mut ctx, &ferrum_edge::ConsumerIndex::new(&[]))
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "{claims} must authenticate: {result:?}"
    );
    assert!(ctx.identified_consumer.is_none());
    (ctx, headers)
}

fn delete_session(session_id: &str) -> McpCaller {
    let (mut ctx, headers) = sse_get_ctx(Some(session_id), None);
    ctx.method = "DELETE".to_string();
    (ctx, headers)
}

fn cancel_notification_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 99, "reason": "user" }
    })
}

fn create_pr_call(request_id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    })
}

#[tokio::test]
async fn external_identity_realm_is_committed_with_the_verifying_issuer() {
    let auth = two_issuer_jwks_auth();
    let (a, _) = authenticate_via_issuer(&auth, mcp_ctx(json!({})), ISSUER_A, "alice").await;
    let (a_again, _) = authenticate_via_issuer(&auth, mcp_ctx(json!({})), ISSUER_A, "bob").await;
    let (b, _) = authenticate_via_issuer(&auth, mcp_ctx(json!({})), ISSUER_B, "alice").await;

    let realm_a = a.authenticated_identity_realm().expect("issuer A realm");
    let realm_b = b.authenticated_identity_realm().expect("issuer B realm");
    assert_eq!(realm_a.mechanism(), "jwks_auth");
    assert_eq!(realm_b.mechanism(), "jwks_auth");
    assert_ne!(
        realm_a, realm_b,
        "equal subjects from different issuers are different principals"
    );
    assert_eq!(
        a_again.authenticated_identity_realm(),
        Some(realm_a),
        "one issuer is one realm"
    );
    let rendered = format!("{realm_a:?}");
    assert!(!rendered.contains("issuer-a.example"), "{rendered}");
}

#[tokio::test]
async fn aggregate_session_is_not_reusable_by_an_equal_subject_from_another_issuer() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "sse_multiplexing": true });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let auth = two_issuer_jwks_auth();

    let init = mcp_ctx(initialize_request_body());
    let owner = authenticate_via_issuer(&auth, init, ISSUER_A, "alice").await;
    let session_id = initialize_as(&plugin, owner).await;

    // Issuer B's `alice` presents the same session id on every session surface.
    let as_b = |caller: McpCaller| authenticate_via_issuer(&auth, caller, ISSUER_B, "alice");
    let b_list = as_b(mcp_ctx(tools_list_body(2))).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, b_list).await);
    let b_call = as_b(mcp_ctx(create_pr_call(3))).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, b_call).await);
    let b_cancel = as_b(mcp_ctx(cancel_notification_body())).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, b_cancel).await);
    let b_sse = as_b(sse_get(&session_id)).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, b_sse).await);
    let b_delete = as_b(delete_session(&session_id)).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, b_delete).await);

    // Control: a different subject from the owning issuer is refused as well.
    let stranger = mcp_ctx(tools_list_body(4));
    let stranger = authenticate_via_issuer(&auth, stranger, ISSUER_A, "mallory").await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, stranger).await);

    // The owning realm still reuses its session on every surface, and the
    // refused DELETE above did not end it.
    let as_a = |caller: McpCaller| authenticate_via_issuer(&auth, caller, ISSUER_A, "alice");
    let a_list = as_a(mcp_ctx(tools_list_body(5))).await;
    assert_tools_listed(reuse_session_as(&plugin, &session_id, a_list).await);
    let a_call = as_a(mcp_ctx(create_pr_call(6))).await;
    assert!(matches!(
        reuse_session_as(&plugin, &session_id, a_call).await,
        PluginResult::Continue
    ));
    let a_sse = as_a(sse_get(&session_id)).await;
    let (status, _, response_headers) =
        reject_raw(reuse_session_as(&plugin, &session_id, a_sse).await);
    assert_eq!(status, 200);
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    let a_delete = as_a(delete_session(&session_id)).await;
    let (status, _, _) = reject_raw(reuse_session_as(&plugin, &session_id, a_delete).await);
    assert_eq!(status, 200);
    let a_after = as_a(mcp_ctx(tools_list_body(7))).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, a_after).await);
}

// ---------------------------------------------------------------------------
// Final admission: passthrough kinds, forged rewrite metadata, upstream session
// ---------------------------------------------------------------------------

fn passthrough_client_response() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": "upstream-sampling-7",
        "result": { "roots": [] }
    })
}

fn vendor_custom_request() -> Value {
    json!({ "jsonrpc": "2.0", "id": 81, "method": "vendor/custom", "params": {} })
}

fn roots_list_changed() -> Value {
    json!({ "jsonrpc": "2.0", "method": "notifications/roots/list_changed", "params": {} })
}

async fn passthrough_plugin_with_catalog() -> (MockServer, Arc<dyn ferrum_edge::plugins::Plugin>) {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["capabilities"] = json!({ "passthrough_unknown_methods": true });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    (server, plugin)
}

/// A client answering an upstream sampling / elicitation / roots request sends
/// a JSON-RPC response with no `method`. It must still reach the upstream, and
/// may not be turned into a different message or answer a different request.
#[tokio::test]
async fn aggregate_passthrough_client_response_is_admitted_and_bound_to_its_id() {
    let (_server, plugin) = passthrough_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;
    let response = passthrough_client_response;

    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, response()).await;
    assert!(plugin.enforces_final_request_body_policy(&ctx, &headers, &body));
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "a client-sent JSON-RPC response",
    );

    let rebind = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "id", "value": "upstream-sampling-8"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&rebind), &session_id, response()).await;
    assert_admission_drift_refused_with_id(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        Value::Null,
        "response re-addressed to another upstream request",
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.admission_violation")
            .map(String::as_str),
        Some("response_id_changed")
    );

    let add_method = body_transformer(json!([
        {"operation": "add", "target": "body", "key": "method", "value": "tools/call"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&add_method), &session_id, response()).await;
    assert_admission_drift_refused_with_id(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        Value::Null,
        "method injected into a response",
    );
}

#[tokio::test]
async fn aggregate_passthrough_method_and_message_kind_are_bound() {
    let (_server, plugin) = passthrough_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;
    let custom = vendor_custom_request;

    let (mut ctx, headers, body) = admit_and_transform(&plugin, None, &session_id, custom()).await;
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "passthrough request",
    );

    let swap = body_transformer(json!([
        {"operation": "update", "target": "body", "key": "method", "value": "tools/call"}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&swap), &session_id, custom()).await;
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        81,
        "passthrough method replaced by a policed one",
    );

    let notification = roots_list_changed;
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, notification()).await;
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "passthrough notification",
    );

    let add_id = body_transformer(json!([
        {"operation": "add", "target": "body", "key": "id", "value": 5}
    ]));
    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, Some(&add_id), &session_id, notification()).await;
    assert_admission_drift_refused_with_id(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        Value::Null,
        "notification turned into a request",
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.admission_violation")
            .map(String::as_str),
        Some("message_kind_changed")
    );
}

/// Forgeable `mcp.rewrite.*` metadata cannot drive the gateway's rewrite to a
/// different upstream item: whatever the rewrite produced, the final body must
/// carry the recorded upstream identity.
#[tokio::test]
async fn aggregate_forged_rewrite_metadata_cannot_retarget_the_admitted_item() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;

    for (request, request_id, forged) in [
        (allowed_tool_call(91), 91, "merge_pr"),
        (prompt_get(92), 92, "internal_prompt"),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(request.clone());
        headers.insert("mcp-session-id".to_string(), session_id.clone());
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        // A later before_proxy hook rewrites the public rewrite staging.
        ctx.metadata
            .insert("mcp.rewrite.upstream_value".to_string(), forged.to_string());
        let original = serde_json::to_vec(&request).unwrap();
        let transformed = plugin
            .transform_request_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &headers,
            )
            .await;
        let body = transformed.unwrap_or(original);
        assert_admission_drift_refused(
            final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
            request_id,
            "forged rewrite metadata",
        );
    }
}

/// The mediated upstream session id the gateway placed on the backend request
/// is part of the admitted call: a later header transform cannot swap it.
#[tokio::test]
async fn aggregate_final_check_binds_the_mediated_upstream_session_header() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;

    let (mut ctx, headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(95)).await;
    assert_eq!(
        headers.get("mcp-session-id").map(String::as_str),
        Some("upstream-session"),
        "precondition: the gateway mediated an upstream session"
    );
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "the gateway's own upstream session",
    );

    let mut swapped = headers.clone();
    swapped.insert("mcp-session-id".to_string(), "another-session".to_string());
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &swapped, &body).await,
        95,
        "upstream session replaced",
    );
    assert_eq!(
        ctx.metadata
            .get("mcp.admission_violation")
            .map(String::as_str),
        Some("upstream_session_changed")
    );

    let mut duplicated = headers.clone();
    duplicated.insert("Mcp-Session-Id".to_string(), "another-session".to_string());
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &duplicated, &body).await,
        95,
        "second upstream session spelling",
    );

    // Dropping the header cannot bind the call to another session.
    let mut dropped = headers.clone();
    dropped.remove("mcp-session-id");
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &dropped, &body).await,
        "upstream session header removed",
    );
}

// ---------------------------------------------------------------------------
// jwks_auth realm: unpinned issuers and identity claim paths
// ---------------------------------------------------------------------------

fn issuer_a_inline_jwks() -> String {
    let key_a = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid(key_a, "issuer-a").to_string()
}

fn single_provider_jwks_auth(provider: Value) -> ferrum_edge::plugins::jwks_auth::JwksAuth {
    ferrum_edge::plugins::jwks_auth::JwksAuth::new(
        &json!({ "providers": [provider] }),
        PluginHttpClient::default(),
    )
    .expect("single-provider jwks_auth")
}

async fn realm_for(
    auth: &ferrum_edge::plugins::jwks_auth::JwksAuth,
    claims: Value,
) -> ferrum_edge::plugins::utils::auth_flow::ExternalIdentityRealm {
    let (ctx, _) = authenticate_with_claims(auth, mcp_ctx(json!({})), &claims).await;
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("alice"));
    ctx.authenticated_identity_realm()
        .expect("an external identity carries its realm")
}

/// One provider with no pinned issuer serving a key set shared by several
/// tenants: the verified `iss` of each token is part of the realm, so equal
/// subjects from different tenants cannot share an MCP session.
#[tokio::test]
async fn unpinned_jwks_provider_binds_each_tokens_issuer_into_the_realm() {
    let auth = single_provider_jwks_auth(json!({ "jwks": issuer_a_inline_jwks() }));
    let tenant = |iss: &str| json!({ "iss": iss, "sub": "alice" });
    let tenant_1 = realm_for(&auth, tenant("https://tenant-1.example")).await;
    let tenant_1_again = realm_for(&auth, tenant("https://tenant-1.example")).await;
    let tenant_2 = realm_for(&auth, tenant("https://tenant-2.example")).await;
    assert_eq!(tenant_1, tenant_1_again);
    assert_ne!(tenant_1, tenant_2);

    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let claims_1 = tenant("https://tenant-1.example");
    let init = mcp_ctx(initialize_request_body());
    let owner = authenticate_with_claims(&auth, init, &claims_1).await;
    let session_id = initialize_as(&plugin, owner).await;

    let claims_2 = tenant("https://tenant-2.example");
    let other = authenticate_with_claims(&auth, mcp_ctx(tools_list_body(2)), &claims_2).await;
    assert_session_refused(reuse_session_as(&plugin, &session_id, other).await);
    let owner = authenticate_with_claims(&auth, mcp_ctx(tools_list_body(3)), &claims_1).await;
    assert_tools_listed(reuse_session_as(&plugin, &session_id, owner).await);
}

/// The claim the identity is read from is part of the realm: `sub: alice` and
/// `preferred_username: alice` are different principals even under one issuer.
#[tokio::test]
async fn jwks_identity_claim_path_is_part_of_the_realm() {
    let by_sub = single_provider_jwks_auth(json!({
        "issuer": ISSUER_A,
        "jwks": issuer_a_inline_jwks()
    }));
    let by_username = single_provider_jwks_auth(json!({
        "issuer": ISSUER_A,
        "jwks": issuer_a_inline_jwks(),
        "consumer_identity_claim": "preferred_username"
    }));
    let claims = json!({ "iss": ISSUER_A, "sub": "alice", "preferred_username": "alice" });
    let sub_realm = realm_for(&by_sub, claims.clone()).await;
    let username_realm = realm_for(&by_username, claims.clone()).await;
    assert_ne!(sub_realm, username_realm);
    assert_eq!(sub_realm, realm_for(&by_sub, claims).await);
}

/// The final backend-header policy owns the mediated upstream session header:
/// every spelling is replaced by exactly the recorded value, and tampering it
/// observes before the final request-body hook is still refused there.
#[tokio::test]
async fn aggregate_final_backend_header_policy_reasserts_the_upstream_session() {
    let (_server, plugin) = aggregate_plugin_with_catalog().await;
    assert!(plugin.enforces_final_backend_header_policy());
    let session_id = initialize(&plugin).await;

    // A later before_proxy header rule swapped the session: the policy pass
    // restores it, and the final request-body hook still refuses the call.
    let (mut ctx, mut headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(97)).await;
    headers.insert("mcp-session-id".to_string(), "another-session".to_string());
    headers.insert("MCP-SESSION-ID".to_string(), "third-session".to_string());
    plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
    let sessions: Vec<&String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| value)
        .collect();
    assert_eq!(sessions, vec!["upstream-session"]);
    assert_admission_drift_refused(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        97,
        "session swapped before the final request-body hook",
    );

    // A finalized-egress overlay merged AFTER the final request-body hook is
    // simply overwritten: the upstream still receives the recorded session.
    let (mut ctx, mut headers, body) =
        admit_and_transform(&plugin, None, &session_id, allowed_tool_call(98)).await;
    plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "untouched session",
    );
    headers.insert("mcp-session-id".to_string(), "overlay-session".to_string());
    plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
    assert_eq!(
        headers.get("mcp-session-id").map(String::as_str),
        Some("upstream-session")
    );

    // A dropped header is re-inserted; a request this instance never routed is
    // left alone.
    headers.remove("mcp-session-id");
    plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
    assert_eq!(
        headers.get("mcp-session-id").map(String::as_str),
        Some("upstream-session")
    );
    let unrelated = create_test_context();
    let mut unrelated_headers =
        HashMap::from([("mcp-session-id".to_string(), "client-value".to_string())]);
    plugin.enforce_final_backend_header_policy(&unrelated, &mut unrelated_headers);
    assert_eq!(
        unrelated_headers.get("mcp-session-id").map(String::as_str),
        Some("client-value")
    );
}

/// JSON-RPC 2.0 forbids a message that is both a call and a reply; admission
/// refuses it instead of classifying it as a reply and dispatching its method.
#[tokio::test]
async fn aggregate_admission_refuses_an_envelope_mixing_method_and_reply() {
    let (_server, plugin) = passthrough_plugin_with_catalog().await;
    let session_id = initialize(&plugin).await;
    for mixed in [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "result": {} }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "vendor/custom", "error": {} }),
    ] {
        let (mut ctx, mut headers) = mcp_ctx(mixed.clone());
        headers.insert("mcp-session-id".to_string(), session_id.clone());
        let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200, "{mixed}");
        assert_eq!(body["error"]["code"], json!(-32600), "{mixed}: {body}");
        assert!(ctx.route_override_backend_host.is_none(), "{mixed}");
    }
}

// ---------------------------------------------------------------------------
// Per-consumer tool grants (`allowed_groups` / `denied_groups`)
// ---------------------------------------------------------------------------

type GrantConsumer = Arc<ferrum_edge::config::types::Consumer>;

/// `create_pr` is granted to `pr-writers` or `admins`, `merge_pr` to `admins`
/// except `suspended`, and `hidden_new` to every caller.
fn grant_config(upstream_url: &str) -> Value {
    let mut config = aggregate_config(upstream_url);
    config["policy"]["tools"] = json!({
        "github.create_pr": { "action": "allow", "allowed_groups": ["pr-writers", "admins"] },
        "github.merge_pr": {
            "action": "allow",
            "allowed_groups": ["admins"],
            "denied_groups": ["suspended"]
        },
        "github.hidden_new": { "action": "allow" }
    });
    config
}

async fn grant_plugin_with(
    configure: impl FnOnce(&mut Value),
) -> (MockServer, Arc<dyn ferrum_edge::plugins::Plugin>) {
    let server = start_mcp_catalog_server().await;
    let mut config = grant_config(&format!("{}/mcp", server.uri()));
    configure(&mut config);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    (server, plugin)
}

async fn grant_plugin() -> (MockServer, Arc<dyn ferrum_edge::plugins::Plugin>) {
    grant_plugin_with(|_| {}).await
}

/// A gateway Consumer record as one config snapshot resolves it. Two records
/// with the same id are the same principal, so a later snapshot with changed
/// `acl_groups` keeps its MCP session.
fn consumer_with_groups(id: &str, groups: &[&str]) -> GrantConsumer {
    let mut consumer = create_test_consumer();
    consumer.id = id.to_string();
    consumer.username = id.to_string();
    consumer.acl_groups = groups.iter().map(|group| group.to_string()).collect();
    Arc::new(consumer)
}

fn caller_with(body: Value, consumer: &GrantConsumer) -> McpCaller {
    let (mut ctx, headers) = mcp_ctx(body);
    ctx.identified_consumer = Some(Arc::clone(consumer));
    ctx.authenticated_identity = None;
    (ctx, headers)
}

/// Caller with an external identity and no Consumer mapping.
fn caller_as_alice(body: Value) -> McpCaller {
    caller_as_identity(body, "alice")
}

fn named_tool_call(request_id: i64, name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": { "name": name, "arguments": { "repo": "payments-api" } }
    })
}

/// Send one request on an existing session and keep its context.
async fn send_on_session(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    caller: McpCaller,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    let (mut ctx, mut headers) = caller;
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

/// Sorted public tool names one `tools/list` returns to one caller.
async fn listed_tools(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    caller: McpCaller,
) -> Vec<String> {
    let (result, _) = send_on_session(plugin, session_id, caller).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    let mut names: Vec<String> = body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list result missing tools array: {body}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

/// Mint a session for one consumer.
async fn session_for(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    consumer: &GrantConsumer,
) -> String {
    let caller = caller_with(initialize_request_body(), consumer);
    initialize_as(plugin, caller).await
}

/// Sorted public tool names `tools/list` returns to one consumer.
async fn tools_listed_to(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    consumer: &GrantConsumer,
) -> Vec<String> {
    let caller = caller_with(tools_list_body(2), consumer);
    listed_tools(plugin, session_id, caller).await
}

/// One `tools/call` of `name` as one consumer.
async fn call_tool_as(
    plugin: &Arc<dyn ferrum_edge::plugins::Plugin>,
    session_id: &str,
    consumer: &GrantConsumer,
    request_id: i64,
    name: &str,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    let caller = caller_with(named_tool_call(request_id, name), consumer);
    send_on_session(plugin, session_id, caller).await
}

/// The single `-32001` refusal: no tool name, group, or reason in the answer.
fn assert_tool_call_denied(result: PluginResult, request_id: i64) -> Value {
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(request_id), "{body}");
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
    assert_eq!(
        body["error"]["message"],
        "MCP tool call denied by gateway policy"
    );
    assert!(body["error"].get("data").is_none(), "{body}");
    body
}

fn assert_routed(result: &PluginResult, case: &str) {
    assert!(
        matches!(result, PluginResult::Continue),
        "{case}: {result:?}"
    );
}

fn policy_decision(ctx: &ferrum_edge::plugins::RequestContext) -> Option<&str> {
    ctx.metadata.get("mcp.policy_decision").map(String::as_str)
}

#[tokio::test]
async fn tool_grants_filter_tools_list_per_consumer() {
    let (_server, plugin) = grant_plugin().await;
    let writer = consumer_with_groups("writer", &["pr-writers"]);
    let admin = consumer_with_groups("admin", &["admins", "unrelated"]);
    let outsider = consumer_with_groups("outsider", &["unrelated"]);
    for (consumer, expected) in [
        (&writer, vec!["github.create_pr", "github.hidden_new"]),
        (
            &admin,
            vec!["github.create_pr", "github.hidden_new", "github.merge_pr"],
        ),
        (&outsider, vec!["github.hidden_new"]),
    ] {
        let session = session_for(&plugin, consumer).await;
        assert_eq!(
            tools_listed_to(&plugin, &session, consumer).await,
            expected,
            "{}",
            consumer.id
        );
    }
}

/// `hide_denied_tools: false` keeps policy-denied tools visible, but a tool the
/// consumer is not granted is still omitted entirely.
#[tokio::test]
async fn ungranted_tools_are_omitted_even_when_denied_tools_are_listed() {
    let (_server, plugin) = grant_plugin_with(|config| {
        config["policy"]["hide_denied_tools"] = json!(false);
        config["policy"]["tools"]["github.merge_pr"] = json!({ "action": "deny" });
    })
    .await;
    let outsider = consumer_with_groups("outsider", &["unrelated"]);
    let session = session_for(&plugin, &outsider).await;
    assert_eq!(
        tools_listed_to(&plugin, &session, &outsider).await,
        vec!["github.hidden_new", "github.merge_pr"]
    );
}

#[tokio::test]
async fn tool_grants_decide_tools_call_per_consumer() {
    let (_server, plugin) = grant_plugin().await;
    let writer = consumer_with_groups("writer", &["pr-writers"]);
    let admin = consumer_with_groups("admin", &["admins"]);
    let writer_session = session_for(&plugin, &writer).await;
    let admin_session = session_for(&plugin, &admin).await;

    let (result, ctx) =
        call_tool_as(&plugin, &writer_session, &writer, 10, "github.create_pr").await;
    assert_routed(&result, "granted through pr-writers");
    assert_eq!(policy_decision(&ctx), Some("allow"));

    let (result, ctx) =
        call_tool_as(&plugin, &writer_session, &writer, 11, "github.merge_pr").await;
    assert_tool_call_denied(result, 11);
    assert_eq!(policy_decision(&ctx), Some("deny_group"));
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );
    assert!(
        ctx.route_override_backend_host.is_none(),
        "an ungranted call is never routed upstream"
    );

    let (result, ctx) = call_tool_as(&plugin, &admin_session, &admin, 12, "github.merge_pr").await;
    assert_routed(&result, "granted through admins");
    assert_eq!(policy_decision(&ctx), Some("allow"));
}

#[tokio::test]
async fn denied_groups_take_precedence_over_allowed_groups() {
    let (_server, plugin) = grant_plugin().await;
    let suspended = consumer_with_groups("suspended-admin", &["admins", "suspended"]);
    let session = session_for(&plugin, &suspended).await;
    assert_eq!(
        tools_listed_to(&plugin, &session, &suspended).await,
        vec!["github.create_pr", "github.hidden_new"]
    );

    let (result, ctx) = call_tool_as(&plugin, &session, &suspended, 20, "github.merge_pr").await;
    assert_tool_call_denied(result, 20);
    assert_eq!(policy_decision(&ctx), Some("deny_group"));

    // `suspended` only revokes the tool that names it.
    let (result, _) = call_tool_as(&plugin, &session, &suspended, 21, "github.create_pr").await;
    assert_routed(&result, "admins still grants create_pr");
}

/// A named way of building a caller for a request body.
type CallerCase = (&'static str, fn(Value) -> McpCaller);

/// No mapped Consumer (an anonymous proxy, or an external identity without a
/// Consumer mapping) is never granted a group-conditioned tool; ungated tools
/// keep working for it.
#[tokio::test]
async fn group_conditioned_tools_fail_closed_without_a_consumer() {
    let (_server, plugin) = grant_plugin().await;
    let callers: [CallerCase; 2] = [
        ("anonymous", caller_unauthenticated),
        ("external identity", caller_as_alice),
    ];
    for (case, caller) in callers {
        let session = initialize_as(&plugin, caller(initialize_request_body())).await;
        assert_eq!(
            listed_tools(&plugin, &session, caller(tools_list_body(2))).await,
            vec!["github.hidden_new"],
            "{case}"
        );

        let call = caller(named_tool_call(30, "github.create_pr"));
        let (result, ctx) = send_on_session(&plugin, &session, call).await;
        assert_tool_call_denied(result, 30);
        assert_eq!(policy_decision(&ctx), Some("deny_no_consumer"), "{case}");

        let call = caller(named_tool_call(31, "github.hidden_new"));
        let (result, _) = send_on_session(&plugin, &session, call).await;
        assert_routed(&result, case);
    }
}

/// A group removed through the Admin API reaches the gateway as a new config
/// snapshot, whose Consumer record the authentication phase resolves for the
/// next request. The grant follows that record on the SAME session, with no
/// re-initialize.
#[tokio::test]
async fn revoking_a_group_takes_effect_on_the_next_request_of_a_live_session() {
    let (_server, plugin) = grant_plugin().await;
    let granted = consumer_with_groups("rotating", &["pr-writers"]);
    let session = session_for(&plugin, &granted).await;
    assert_eq!(
        tools_listed_to(&plugin, &session, &granted).await,
        vec!["github.create_pr", "github.hidden_new"]
    );
    let (result, _) = call_tool_as(&plugin, &session, &granted, 40, "github.create_pr").await;
    assert_routed(&result, "before the revoke");

    let revoked = consumer_with_groups("rotating", &[]);
    assert_eq!(
        tools_listed_to(&plugin, &session, &revoked).await,
        vec!["github.hidden_new"]
    );
    let (result, ctx) = call_tool_as(&plugin, &session, &revoked, 41, "github.create_pr").await;
    assert_tool_call_denied(result, 41);
    assert_eq!(policy_decision(&ctx), Some("deny_group"));

    let regranted = consumer_with_groups("rotating", &["admins"]);
    assert_eq!(
        tools_listed_to(&plugin, &session, &regranted).await,
        vec!["github.create_pr", "github.hidden_new", "github.merge_pr"]
    );
    let (result, _) = call_tool_as(&plugin, &session, &regranted, 42, "github.merge_pr").await;
    assert_routed(&result, "after the new grant");
}

/// Hidden, denied, ungranted, and (with grants configured) unknown tools all
/// get the one `-32001` answer, so `tools/call` cannot probe which hidden tool
/// names exist.
#[tokio::test]
async fn hidden_denied_ungranted_and_unknown_tools_answer_identically() {
    let (_server, plugin) = grant_plugin_with(|config| {
        let tools = &mut config["policy"]["tools"];
        tools["github.hidden_new"] = json!({ "action": "hide_from_discovery" });
        tools["github.merge_pr"] = json!({ "action": "deny" });
    })
    .await;
    let outsider = consumer_with_groups("outsider", &["unrelated"]);
    let session = session_for(&plugin, &outsider).await;
    let listed = tools_listed_to(&plugin, &session, &outsider).await;
    assert!(listed.is_empty(), "{listed:?}");

    let mut errors = Vec::new();
    for (request_id, name) in [
        (50, "github.hidden_new"),
        (51, "github.merge_pr"),
        (52, "github.create_pr"),
        (53, "github.no_such_tool"),
    ] {
        let (result, _) = call_tool_as(&plugin, &session, &outsider, request_id, name).await;
        let body = assert_tool_call_denied(result, request_id);
        assert!(!body.to_string().contains(name), "{body}");
        errors.push(body["error"].clone());
    }
    assert!(
        errors.windows(2).all(|pair| pair[0] == pair[1]),
        "{errors:?}"
    );

    // Tool-name-only policies keep the historical unknown-tool answer.
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plain = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session = initialize(&plain).await;
    let call = mcp_ctx(named_tool_call(54, "github.no_such_tool"));
    let (result, _) = send_on_session(&plain, &session, call).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32003), "{body}");
}

/// The grant is re-decided in the final request-body hook, after the #5905
/// admission re-check, against the consumer on the context at that point.
#[tokio::test]
async fn tool_grant_is_redecided_after_final_body_admission() {
    let (_server, plugin) = grant_plugin().await;
    let writer = consumer_with_groups("writer", &["pr-writers"]);
    let session = session_for(&plugin, &writer).await;

    let request = named_tool_call(60, "github.create_pr");
    let (mut ctx, mut headers) = caller_with(request.clone(), &writer);
    headers.insert("mcp-session-id".to_string(), session.clone());
    let admitted = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_routed(&admitted, "the granted call");
    let original = serde_json::to_vec(&request).unwrap();
    let body = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .unwrap_or(original);
    assert!(plugin.enforces_final_request_body_policy(&ctx, &headers, &body));
    assert_admission_holds(
        final_body_verdicts(&plugin, &mut ctx, &headers, &body).await,
        "the granted consumer",
    );

    // A later plugin swaps in a consumer without the group, then clears it.
    for (consumer, decision) in [
        (Some(consumer_with_groups("writer", &[])), "deny_group"),
        (None, "deny_no_consumer"),
    ] {
        ctx.identified_consumer = consumer;
        for verdict in final_body_verdicts(&plugin, &mut ctx, &headers, &body).await {
            assert_tool_call_denied(verdict, 60);
        }
        assert_eq!(policy_decision(&ctx), Some(decision));
        assert!(
            !ctx.metadata.contains_key("mcp.admission_violation"),
            "the body itself did not drift"
        );
    }
}

/// An aggregate `servers.*` entry that exposes only tools.
fn tools_only_server(server: &MockServer, namespace: &str) -> Value {
    json!({
        "upstream_url": format!("{}/mcp", server.uri()),
        "namespace": namespace,
        "enabled": true,
        "expose_tools": true,
        "expose_resources": false,
        "expose_prompts": false
    })
}

/// Grants apply across every upstream the aggregate catalog merges.
#[tokio::test]
async fn tool_grants_filter_the_aggregate_catalog_across_upstreams() {
    let github = start_mcp_catalog_server().await;
    let jira = start_mcp_catalog_server().await;
    let config = json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp" },
        "discovery": {
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "on_new_tool": "allow"
        },
        "servers": {
            "github": tools_only_server(&github, "github"),
            "jira": tools_only_server(&jira, "jira")
        },
        "policy": {
            "default_action": "allow",
            "tools": {
                "github.create_pr": { "action": "allow", "allowed_groups": ["github-users"] },
                "jira.create_pr": { "action": "allow", "allowed_groups": ["jira-users"] },
                "jira.merge_pr": { "action": "allow", "denied_groups": ["contractors"] }
            }
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let github_user = consumer_with_groups("github-user", &["github-users"]);
    let contractor = consumer_with_groups("contractor", &["jira-users", "contractors"]);
    for (consumer, expected) in [
        (
            &github_user,
            vec![
                "github.create_pr",
                "github.hidden_new",
                "github.merge_pr",
                "jira.hidden_new",
                "jira.merge_pr",
            ],
        ),
        (
            &contractor,
            vec![
                "github.hidden_new",
                "github.merge_pr",
                "jira.create_pr",
                "jira.hidden_new",
            ],
        ),
    ] {
        let session = session_for(&plugin, consumer).await;
        assert_eq!(
            tools_listed_to(&plugin, &session, consumer).await,
            expected,
            "{}",
            consumer.id
        );
    }

    let session = session_for(&plugin, &contractor).await;
    let (result, ctx) = call_tool_as(&plugin, &session, &contractor, 70, "jira.create_pr").await;
    assert_routed(&result, "jira-users grants jira.create_pr");
    assert_eq!(
        ctx.metadata.get("mcp.server_id").map(String::as_str),
        Some("jira")
    );
    for (request_id, name) in [(71, "github.create_pr"), (72, "jira.merge_pr")] {
        let (result, ctx) = call_tool_as(&plugin, &session, &contractor, request_id, name).await;
        assert_tool_call_denied(result, request_id);
        assert_eq!(policy_decision(&ctx), Some("deny_group"), "{name}");
    }
}

#[test]
fn tool_grant_config_errors_are_clear_and_withhold_group_names() {
    let secret = "MCP_GROUP_SECRET";
    let over_long = format!("{secret}{}", "g".repeat(255));
    // 136 characters but 256 bytes: the bound is in bytes, like Consumer groups.
    let multi_byte = format!("{secret}{}", "é".repeat(120));
    let control = format!("{secret}\x07");
    let cases = [
        (
            json!({ "action": "allow", "allowed_groups": [] }),
            "`policy.tools.*.allowed_groups` must not be empty",
        ),
        (
            json!({ "action": "allow", "denied_groups": [] }),
            "`policy.tools.*.denied_groups` must not be empty",
        ),
        (
            json!({ "action": "allow", "allowed_groups": secret }),
            "must be an array of ACL group names",
        ),
        (
            json!({ "action": "allow", "denied_groups": [7] }),
            "entries must be strings",
        ),
        (
            json!({ "action": "allow", "allowed_groups": [" \t"] }),
            "must contain non-whitespace characters",
        ),
        (
            json!({ "action": "allow", "allowed_groups": [over_long] }),
            "must not exceed 255 bytes",
        ),
        (
            json!({ "action": "allow", "allowed_groups": [multi_byte] }),
            "must not exceed 255 bytes",
        ),
        (
            json!({ "action": "allow", "denied_groups": [control] }),
            "must not contain control characters",
        ),
        (
            json!({ "action": "deny", "allowed_groups": [] }),
            "require `action: allow`",
        ),
        (
            json!({ "action": "allow", "allowed_groups": vec![secret; 513] }),
            "must not have more than 512 entries",
        ),
        (
            json!({ "action": "deny", "allowed_groups": [secret] }),
            "require `action: allow`",
        ),
        (
            json!({ "action": "hide_from_discovery", "denied_groups": [secret] }),
            "require `action: allow`",
        ),
        (
            json!({ "action": "allow", "allowed_groups": [secret], "denied_groups": [secret] }),
            "must not name the same group",
        ),
    ];
    for (entry, reason) in cases {
        let error = create_plugin("mcp_gateway", &grant_fixture(entry.clone()))
            .err()
            .unwrap_or_else(|| panic!("{entry} must be rejected"));
        assert!(error.contains(reason), "{entry}: {error}");
        assert!(!error.contains(secret), "{entry}: {error}");
    }

    let too_many = schema_fixture(json!({
        "policy": {
            "tools": {
                "demo.one": { "action": "allow", "allowed_groups": numbered_groups(0, 512) },
                "demo.two": { "action": "allow", "denied_groups": numbered_groups(511, 513) }
            }
        }
    }));
    let error = create_plugin("mcp_gateway", &too_many)
        .err()
        .expect("more than 512 distinct groups must be rejected");
    assert!(
        error.contains("must not reference more than 512 distinct ACL groups"),
        "{error}"
    );
    assert!(!error.contains("group-512"), "{error}");

    // A group-conditioned key must be a tool some enabled, tool-exposing
    // server could publish under `discovery.namespace_separator`.
    let grant = json!({ "action": "allow", "allowed_groups": ["readers"] });
    let servers = json!({
        "demo": { "upstream_url": "http://127.0.0.1:9/mcp", "namespace": "demo" },
        "docs": {
            "upstream_url": "http://127.0.0.1:10/mcp",
            "namespace": "docs",
            "expose_tools": false,
            "expose_resources": true
        },
        "off": { "upstream_url": "http://127.0.0.1:11/mcp", "namespace": "off", "enabled": false }
    });
    let config_with_grant_on = |key: &str| {
        schema_fixture(json!({
            "servers": servers.clone(),
            "policy": { "tools": { (key): grant.clone() } }
        }))
    };
    for key in ["thing", "demo_thing", "other.thing", "demo."] {
        let error = create_plugin("mcp_gateway", &config_with_grant_on(key))
            .err()
            .unwrap_or_else(|| panic!("{key} must be rejected"));
        assert!(
            error.contains("so the grant could never apply"),
            "{key}: {error}"
        );
    }
    // A disabled or tool-less server publishes no tools, so a grant on its
    // namespace is inert and admitted: switching an upstream off must not
    // require deleting its grants.
    for key in ["docs.thing", "off.thing", "demo.thing"] {
        assert!(
            create_plugin("mcp_gateway", &config_with_grant_on(key)).is_ok(),
            "{key}"
        );
    }
    let custom_separator = |key: &str| {
        schema_fixture(json!({
            "discovery": { "namespace_separator": "__" },
            "policy": { "tools": { (key): grant.clone() } }
        }))
    };
    assert!(create_plugin("mcp_gateway", &custom_separator("demo__thing")).is_ok());
    assert!(create_plugin("mcp_gateway", &custom_separator("demo.thing")).is_err());
    // Tool-name-only entries are not restricted to known namespaces.
    let plain = grant_key_fixture("other.thing", json!({ "action": "deny" }));
    assert!(create_plugin("mcp_gateway", &plain).is_ok());

    // Accepted: explicit nulls, duplicate names, a deny-only grant, and
    // exactly the cap.
    for entry in [
        json!({ "action": "allow", "allowed_groups": null, "denied_groups": null }),
        json!({ "action": "deny", "allowed_groups": null }),
        json!({ "action": "allow", "allowed_groups": ["readers", "readers"] }),
        json!({ "action": "allow", "denied_groups": ["contractors"] }),
        json!({ "action": "allow", "allowed_groups": numbered_groups(0, 512) }),
    ] {
        assert!(
            create_plugin("mcp_gateway", &grant_fixture(entry.clone())).is_ok(),
            "{entry}"
        );
    }
}

/// Nothing emits `notifications/*/list_changed`, so the synthetic `initialize`
/// must not promise it.
#[tokio::test]
async fn aggregate_initialize_does_not_advertise_list_changed() {
    let server = start_mcp_catalog_server().await;
    let config = aggregate_config(&format!("{}/mcp", server.uri()));
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let capabilities = &body["result"]["capabilities"];
    for family in ["tools", "resources", "prompts"] {
        assert_eq!(
            capabilities[family]["listChanged"],
            json!(false),
            "{family}: {body}"
        );
    }
}

/// A batch `tools/list` member is filtered per caller, and a batch `tools/call`
/// member is refused as singleton-only (`-32009`) whatever the grant says.
#[tokio::test]
async fn tool_grants_apply_inside_a_json_rpc_batch() {
    let (_server, plugin) = grant_plugin().await;
    let writer = consumer_with_groups("writer", &["pr-writers"]);
    let outsider = consumer_with_groups("outsider", &["unrelated"]);
    for (consumer, expected) in [
        (&writer, vec!["github.create_pr", "github.hidden_new"]),
        (&outsider, vec!["github.hidden_new"]),
    ] {
        let session = session_for(&plugin, consumer).await;
        let batch = json!([
            tools_list_body(1),
            named_tool_call(2, "github.create_pr"),
            named_tool_call(3, "github.merge_pr")
        ]);
        let (result, _) = send_on_session(&plugin, &session, caller_with(batch, consumer)).await;
        let (status, body, _) = reject_json(result);
        assert_eq!(status, 200);
        let responses = body.as_array().expect("a batch answers with an array");
        assert_eq!(responses.len(), 3, "{body}");
        let mut names: Vec<&str> = responses[0]["result"]["tools"]
            .as_array()
            .expect("the tools/list member has a result")
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(names, expected, "{}", consumer.id);
        for response in &responses[1..] {
            assert_eq!(response["error"]["code"], json!(-32009), "{response}");
        }
    }
}

/// With `sessions.sse_multiplexing` on and a client that accepts an event
/// stream, grant decisions are unchanged: gateway-authored answers stay inline
/// JSON, and only a granted call opens a request stream.
#[tokio::test]
async fn tool_grants_hold_on_the_sse_multiplexed_post_path() {
    let (_server, plugin) = grant_plugin_with(|config| {
        config["sessions"] = json!({ "sse_multiplexing": true });
    })
    .await;
    let writer = consumer_with_groups("writer", &["pr-writers"]);
    let session = session_for(&plugin, &writer).await;
    let sse_caller = |body: Value| {
        let (ctx, mut headers) = caller_with(body, &writer);
        headers.insert("accept".to_string(), CLIENT_ACCEPTS_BOTH.to_string());
        (ctx, headers)
    };

    let (result, ctx) = send_on_session(&plugin, &session, sse_caller(tools_list_body(2))).await;
    let (status, body, response_headers) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert!(!mcp_sse_stream_is_open_for_test(&ctx));
    let mut names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .expect("tools/list has a result")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["github.create_pr", "github.hidden_new"]);

    let call = sse_caller(named_tool_call(3, "github.merge_pr"));
    let (result, ctx) = send_on_session(&plugin, &session, call).await;
    assert!(!mcp_sse_stream_is_open_for_test(&ctx));
    assert_eq!(policy_decision(&ctx), Some("deny_group"));
    assert_tool_call_denied(result, 3);

    let call = sse_caller(named_tool_call(4, "github.create_pr"));
    let (result, ctx) = send_on_session(&plugin, &session, call).await;
    assert_routed(&result, "a granted call on the SSE path");
    assert!(mcp_sse_stream_is_open_for_test(&ctx));
    assert_eq!(policy_decision(&ctx), Some("allow"));
}

/// Interned group indices at the edges of the bit set's 64-bit words: 63 and
/// 64 straddle the first boundary and 511 is the last representable bit.
#[tokio::test]
async fn tool_grants_resolve_group_bits_across_word_boundaries() {
    let (_server, plugin) = grant_plugin_with(|config| {
        // `github.create_pr` sorts, and is written, first, so `group-{i}` is
        // interned at index `i`.
        config["policy"]["tools"] = json!({
            "github.create_pr": { "action": "allow", "allowed_groups": numbered_groups(0, 512) },
            "github.hidden_new": { "action": "allow", "allowed_groups": ["group-511"] },
            "github.merge_pr": { "action": "allow", "allowed_groups": ["group-64"] }
        });
    })
    .await;
    for (group, expected) in [
        ("group-0", vec!["github.create_pr"]),
        ("group-63", vec!["github.create_pr"]),
        ("group-64", vec!["github.create_pr", "github.merge_pr"]),
        ("group-511", vec!["github.create_pr", "github.hidden_new"]),
        ("group-512", vec![]),
    ] {
        let consumer = consumer_with_groups(group, &[group]);
        let session = session_for(&plugin, &consumer).await;
        assert_eq!(
            tools_listed_to(&plugin, &session, &consumer).await,
            expected,
            "{group}"
        );
    }

    let bit_63 = consumer_with_groups("bit-63", &["group-63"]);
    let session = session_for(&plugin, &bit_63).await;
    let (result, _) = call_tool_as(&plugin, &session, &bit_63, 80, "github.merge_pr").await;
    assert_tool_call_denied(result, 80);
    let bit_64 = consumer_with_groups("bit-64", &["group-64"]);
    let session = session_for(&plugin, &bit_64).await;
    let (result, _) = call_tool_as(&plugin, &session, &bit_64, 81, "github.merge_pr").await;
    assert_routed(&result, "group-64 grants merge_pr");
}

/// An entry with only `denied_groups` grants every mapped Consumer outside
/// those groups, and still never a request with no mapped Consumer.
#[tokio::test]
async fn a_denied_groups_only_entry_still_requires_a_consumer() {
    let (_server, plugin) = grant_plugin_with(|config| {
        let entry = json!({ "action": "allow", "denied_groups": ["contractors"] });
        config["policy"]["tools"]["github.hidden_new"] = entry;
    })
    .await;

    let session = initialize_as(&plugin, caller_unauthenticated(initialize_request_body())).await;
    let caller = caller_unauthenticated(tools_list_body(2));
    let listed = listed_tools(&plugin, &session, caller).await;
    assert!(listed.is_empty(), "{listed:?}");
    let call = caller_unauthenticated(named_tool_call(90, "github.hidden_new"));
    let (result, ctx) = send_on_session(&plugin, &session, call).await;
    assert_tool_call_denied(result, 90);
    assert_eq!(policy_decision(&ctx), Some("deny_no_consumer"));

    let employee = consumer_with_groups("employee", &[]);
    let session = session_for(&plugin, &employee).await;
    assert_eq!(
        tools_listed_to(&plugin, &session, &employee).await,
        vec!["github.hidden_new"]
    );
    let (result, _) = call_tool_as(&plugin, &session, &employee, 91, "github.hidden_new").await;
    assert_routed(&result, "a mapped Consumer outside denied_groups");

    let contractor = consumer_with_groups("contractor", &["contractors"]);
    let session = session_for(&plugin, &contractor).await;
    let (result, ctx) = call_tool_as(&plugin, &session, &contractor, 92, "github.hidden_new").await;
    assert_tool_call_denied(result, 92);
    assert_eq!(policy_decision(&ctx), Some("deny_group"));
}

// ---------------------------------------------------------------------------
// OpenAPI bridge (issue #5906): tools generated from OpenAPI operations that
// run as HTTP requests to the proxy's own backend.
// ---------------------------------------------------------------------------

fn bridge_operations() -> Value {
    json!([
        {
            "name": "getPet",
            "method": "GET",
            "path": "/pets/{petId}",
            "title": "Get a pet",
            "description": "Fetch one pet by id",
            "parameters": [
                {
                    "name": "petId",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string" }
                },
                { "name": "verbose", "in": "query", "schema": { "type": "boolean" } },
                {
                    "name": "tags",
                    "in": "query",
                    "schema": { "type": "array", "items": { "type": "string" } }
                },
                { "name": "X-Trace-Tag", "in": "header", "schema": { "type": "string" } }
            ],
            "output_schema": {
                "type": "object",
                "properties": { "id": { "type": "string" }, "name": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "createPet",
            "method": "POST",
            "path": "/pets",
            "request_body": {
                "required": true,
                "schema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"]
                }
            }
        },
        {
            "name": "deletePet",
            "method": "DELETE",
            "path": "/pets/{petId}",
            "parameters": [{
                "name": "petId",
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }]
        }
    ])
}

fn bridge_config() -> Value {
    json!({
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "discovery": { "on_new_tool": "allow", "on_schema_change": "allow" },
        "policy": { "default_action": "allow" },
        "servers": {
            "petstore": {
                "namespace": "pets",
                "openapi": { "operations": bridge_operations() }
            }
        }
    })
}

fn bridge_plugin_with(configure: impl FnOnce(&mut Value)) -> Arc<dyn Plugin> {
    let mut config = bridge_config();
    configure(&mut config);
    create_plugin("mcp_gateway", &config).unwrap().unwrap()
}

fn bridge_config_error(configure: impl FnOnce(&mut Value)) -> String {
    let mut config = bridge_config();
    configure(&mut config);
    match create_plugin("mcp_gateway", &config) {
        Err(error) => error,
        Ok(_) => panic!("bridge config must be rejected: {config}"),
    }
}

fn bridge_tool_call(request_id: i64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

/// Admit one bridged `tools/call` on a fresh session and keep its context and
/// backend-bound header map.
async fn bridge_call(
    plugin: &Arc<dyn Plugin>,
    request_id: i64,
    name: &str,
    arguments: Value,
) -> (
    PluginResult,
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let session = initialize(plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(bridge_tool_call(request_id, name, arguments));
    headers.insert("mcp-session-id".to_string(), session);
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx, headers)
}

fn bridge_metadata<'a>(
    ctx: &'a ferrum_edge::plugins::RequestContext,
    key: &str,
) -> Option<&'a str> {
    ctx.metadata.get(key).map(String::as_str)
}

/// The exact JSON-RPC envelope a bridged call was admitted from.
fn admitted_envelope(ctx: &ferrum_edge::plugins::RequestContext) -> Vec<u8> {
    ctx.request_body_bytes
        .as_ref()
        .expect("admitted envelope")
        .to_vec()
}

fn bridge_invalid_arguments(result: PluginResult, request_id: i64) {
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(request_id), "{body}");
    assert_eq!(body["error"]["code"], json!(-32602), "{body}");
}

#[tokio::test]
async fn openapi_bridge_tools_enter_the_shared_catalog_with_method_annotations() {
    let plugin = bridge_plugin_with(|_| {});
    let session = initialize(&plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(tools_list_body(2));
    headers.insert("mcp-session-id".to_string(), session);
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let tools = body["result"]["tools"].as_array().expect("tools array");
    let mut names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec!["pets.createPet", "pets.deletePet", "pets.getPet"]
    );
    let tool = |name: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .cloned()
            .unwrap()
    };
    let get = tool("pets.getPet");
    assert_eq!(get["annotations"]["readOnlyHint"], json!(true));
    assert_eq!(get["title"], "Get a pet");
    assert_eq!(get["description"], "[pets] Fetch one pet by id");
    assert_eq!(get["inputSchema"]["required"], json!(["petId"]));
    assert_eq!(get["inputSchema"]["additionalProperties"], json!(false));
    assert_eq!(get["outputSchema"]["type"], "object");
    assert_eq!(
        tool("pets.deletePet")["annotations"]["destructiveHint"],
        json!(true)
    );
    let create = tool("pets.createPet");
    assert_eq!(create["inputSchema"]["required"], json!(["body"]));
    assert_eq!(
        create["inputSchema"]["properties"]["body"]["required"],
        json!(["name"])
    );
}

#[tokio::test]
async fn openapi_bridge_call_builds_the_rest_request_for_the_proxy_backend() {
    let plugin = bridge_plugin_with(|_| {});
    let arguments = json!({
        "petId": "7",
        "verbose": true,
        "tags": ["a b", "c&d"],
        "X-Trace-Tag": "trace-1"
    });
    let (result, mut ctx, headers) = bridge_call(&plugin, 11, "pets.getPet", arguments).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert!(mcp_bridge_is_claimed_for_test(&ctx));
    assert_eq!(backend_method_override_for_test(&ctx), Some("GET"));
    // Only the backend path changes: the destination stays the proxy's own
    // backend, so no host, scheme, port, upstream, or TLS override is set.
    assert_eq!(ctx.route_override_path.as_deref(), Some("/pets/7"));
    assert!(!ctx.route_override_path_is_absolute);
    assert!(ctx.route_override_backend_host.is_none());
    assert!(ctx.route_override_backend_scheme.is_none());
    assert!(ctx.route_override_backend_port.is_none());
    assert!(ctx.route_override_upstream_id.is_none());
    assert!(ctx.route_override_resolved_tls.is_none());
    assert!(ctx.route_override_authority.is_none());
    assert_eq!(
        ctx.outbound_query_string(),
        Some("verbose=true&tags=a+b&tags=c%26d")
    );
    assert_eq!(
        headers.get("x-trace-tag").map(String::as_str),
        Some("trace-1")
    );
    assert!(!headers.contains_key("mcp-session-id"));
    assert!(!headers.contains_key("mcp-protocol-version"));
    assert!(!headers.contains_key("content-type"));
    assert_eq!(headers.get("content-length").map(String::as_str), Some("0"));
    let accept = headers.get("accept").map(String::as_str).unwrap_or("");
    assert!(accept.starts_with("application/json"), "{accept}");
    assert_eq!(
        headers.get("accept-encoding").map(String::as_str),
        Some("identity")
    );
    assert_eq!(
        bridge_metadata(&ctx, "mcp.bridge.operation"),
        Some("GET /pets/{petId}")
    );
    assert_eq!(
        bridge_metadata(&ctx, "mcp.public_tool_name"),
        Some("pets.getPet")
    );
    assert_eq!(policy_decision(&ctx), Some("allow"));
    assert_eq!(bridge_metadata(&ctx, "mcp.schema_validation"), Some("pass"));

    // The JSON-RPC envelope never reaches the REST backend: a GET sends no body.
    let envelope = admitted_envelope(&ctx);
    let body = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &envelope,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("bridged calls replace the JSON-RPC body");
    assert!(body.is_empty());
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
}

#[tokio::test]
async fn openapi_bridge_call_sends_the_admitted_json_body() {
    let plugin = bridge_plugin_with(|_| {});
    let arguments = json!({ "body": { "name": "Rex" } });
    let (result, mut ctx, headers) = bridge_call(&plugin, 12, "pets.createPet", arguments).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(backend_method_override_for_test(&ctx), Some("POST"));
    assert_eq!(ctx.route_override_path.as_deref(), Some("/pets"));
    assert_eq!(ctx.outbound_query_string(), Some(""));
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let envelope = admitted_envelope(&ctx);
    let body = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &envelope,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("bridged calls replace the JSON-RPC body");
    let sent: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent, json!({"name": "Rex"}));
}

#[tokio::test]
async fn openapi_bridge_arguments_are_validated_against_the_generated_input_schema() {
    let plugin = bridge_plugin_with(|_| {});
    // Missing required body: refused by the shared `validate_tool_arguments`.
    let (result, ctx, _) = bridge_call(&plugin, 13, "pets.createPet", json!({})).await;
    bridge_invalid_arguments(result, 13);
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));
    assert_eq!(bridge_metadata(&ctx, "mcp.schema_validation"), Some("fail"));
    // An undeclared argument is refused by `additionalProperties: false`.
    let arguments = json!({ "petId": "7", "Authorization": "Bearer x" });
    let (result, ctx, _) = bridge_call(&plugin, 14, "pets.getPet", arguments).await;
    bridge_invalid_arguments(result, 14);
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));
}

#[tokio::test]
async fn openapi_bridge_path_arguments_cannot_inject_separators_or_dot_segments() {
    let plugin = bridge_plugin_with(|_| {});
    for (id, pet_id) in [
        (20, "a/b"),
        (21, ".."),
        (22, "."),
        (23, "a?b"),
        (24, "a#b"),
        (25, "a%2Fb"),
        (26, "a b"),
        (27, ""),
        (120, "..;"),
        (121, ".;"),
        (122, "a;b"),
        (123, "..;jsessionid=x"),
    ] {
        let (result, ctx, _) =
            bridge_call(&plugin, id, "pets.getPet", json!({ "petId": pet_id })).await;
        bridge_invalid_arguments(result, id);
        assert!(!mcp_bridge_is_claimed_for_test(&ctx), "{pet_id:?}");
        assert!(ctx.route_override_path.is_none(), "{pet_id:?}");
    }
    // Every pchar stays literal and forwards unchanged.
    let arguments = json!({ "petId": "a-b_c.d~e:f@g" });
    let (result, ctx, _) = bridge_call(&plugin, 28, "pets.getPet", arguments).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        ctx.route_override_path.as_deref(),
        Some("/pets/a-b_c.d~e:f@g")
    );
}

#[tokio::test]
async fn openapi_bridge_tools_obey_policy_deny_and_hide() {
    let plugin = bridge_plugin_with(|config| {
        config["policy"]["tools"] = json!({
            "pets.deletePet": { "action": "deny" },
            "pets.createPet": { "action": "hide_from_discovery" }
        });
    });
    let session = initialize(&plugin).await;
    let mut names = aggregate_tool_names(&plugin, &session, 2).await;
    names.sort();
    assert_eq!(names, vec!["pets.getPet"]);
    let (result, ctx, _) =
        bridge_call(&plugin, 30, "pets.deletePet", json!({ "petId": "7" })).await;
    assert_tool_call_denied(result, 30);
    assert_eq!(policy_decision(&ctx), Some("deny"));
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));
    assert!(backend_method_override_for_test(&ctx).is_none());
}

#[tokio::test]
async fn openapi_bridge_tools_obey_per_consumer_grants() {
    let plugin = bridge_plugin_with(|config| {
        config["policy"]["tools"] = json!({
            "pets.deletePet": { "action": "allow", "allowed_groups": ["pet-admins"] }
        });
    });
    let outsider = consumer_with_groups("outsider", &["readers"]);
    let session = session_for(&plugin, &outsider).await;
    assert_eq!(
        tools_listed_to(&plugin, &session, &outsider).await,
        vec!["pets.createPet", "pets.getPet"]
    );
    let call = bridge_tool_call(40, "pets.deletePet", json!({ "petId": "7" }));
    let (result, ctx) = send_on_session(&plugin, &session, caller_with(call, &outsider)).await;
    assert_tool_call_denied(result, 40);
    assert_eq!(policy_decision(&ctx), Some("deny_group"));

    let admin = consumer_with_groups("admin", &["pet-admins"]);
    let session = session_for(&plugin, &admin).await;
    let call = bridge_tool_call(41, "pets.deletePet", json!({ "petId": "7" }));
    let (result, ctx) = send_on_session(&plugin, &session, caller_with(call, &admin)).await;
    assert_routed(&result, "pet-admins may delete");
    assert_eq!(backend_method_override_for_test(&ctx), Some("DELETE"));
}

#[tokio::test]
async fn openapi_bridge_final_request_is_rechecked_for_drift() {
    let plugin = bridge_plugin_with(|_| {});
    let drift = |ctx: &mut ferrum_edge::plugins::RequestContext, case: &str| match case {
        "method" => {
            set_backend_method_override_for_test(ctx, Some("DELETE"));
        }
        "path" => {
            ctx.route_override_path = Some("/admin".to_string());
        }
        "query" => {
            ctx.publish_transformed_query("verbose=false".to_string(), HashMap::new());
        }
        _ => {}
    };
    for case in ["method", "path", "query", "body"] {
        let arguments = json!({ "petId": "7", "verbose": true });
        let (result, mut ctx, headers) = bridge_call(&plugin, 50, "pets.getPet", arguments).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{case}: {result:?}"
        );
        drift(&mut ctx, case);
        let final_body: &[u8] = if case == "body" { b"{\"x\":1}" } else { b"" };
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, final_body)
            .await;
        let (status, body, _) = reject_json(result);
        assert_eq!(status, 200, "{case}");
        assert_eq!(body["error"]["code"], json!(-32014), "{case}: {body}");
        assert_eq!(body["id"], json!(50), "{case}");
    }
}

async fn admitted_bridge_get(
    plugin: &Arc<dyn Plugin>,
    request_id: i64,
) -> ferrum_edge::plugins::RequestContext {
    let arguments = json!({ "petId": "7" });
    let (result, ctx, _) = bridge_call(plugin, request_id, "pets.getPet", arguments).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    ctx
}

/// Run the bridge response phases over one backend response and return the
/// client-visible status, headers, and parsed JSON-RPC body.
async fn bridge_response(
    plugin: &Arc<dyn Plugin>,
    ctx: &mut ferrum_edge::plugins::RequestContext,
    status: u16,
    mut headers: HashMap<String, String>,
    body: &[u8],
) -> (u16, HashMap<String, String>, Value) {
    // A backend answered: the dispatch record, not a response header, says so.
    record_backend_dispatch_outcome_for_test(ctx, None, true);
    if let PluginResult::Reject {
        status_code,
        body,
        headers,
    } = plugin.after_proxy(ctx, status, &mut headers).await
    {
        return (status_code, headers, serde_json::from_str(&body).unwrap());
    }
    let mut status = status;
    let mut bytes = Bytes::copy_from_slice(body);
    ferrum_edge::plugins::normalize_response_body_for_inspection(
        std::slice::from_ref(plugin),
        ctx,
        &mut status,
        &mut headers,
        &mut bytes,
        &[],
    )
    .await;
    let result = plugin
        .on_final_response_body(ctx, status, &headers, &bytes)
        .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    (status, headers, serde_json::from_slice(&bytes).unwrap())
}

fn json_headers(body: &[u8]) -> HashMap<String, String> {
    HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
        ("etag".to_string(), "\"v1\"".to_string()),
    ])
}

#[tokio::test]
async fn openapi_bridge_success_becomes_structured_tool_result() {
    let plugin = bridge_plugin_with(|_| {});
    let mut ctx = admitted_bridge_get(&plugin, 60).await;
    let backend = br#"{"id":"7","name":"Rex"}"#;
    let (status, headers, body) =
        bridge_response(&plugin, &mut ctx, 200, json_headers(backend), backend).await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert!(
        !headers.contains_key("etag"),
        "validators describe the REST bytes"
    );
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], json!(60));
    assert_eq!(body["result"]["isError"], json!(false));
    let structured = &body["result"]["structuredContent"];
    assert_eq!(structured, &json!({"id": "7", "name": "Rex"}));
    assert_eq!(
        body["result"]["content"][0]["text"],
        r#"{"id":"7","name":"Rex"}"#
    );
    assert_eq!(
        bridge_metadata(&ctx, "mcp.bridge.upstream_status"),
        Some("200")
    );
}

#[tokio::test]
async fn openapi_bridge_non_2xx_becomes_bounded_is_error_result() {
    let plugin = bridge_plugin_with(|config| {
        config["servers"]["petstore"]["openapi"]["max_error_excerpt_bytes"] = json!(16);
    });
    let mut ctx = admitted_bridge_get(&plugin, 61).await;
    let detail = "x".repeat(200);
    let backend = format!(r#"{{"error":"not found","detail":"{detail}"}}"#);
    let (status, _, body) = bridge_response(
        &plugin,
        &mut ctx,
        404,
        json_headers(backend.as_bytes()),
        backend.as_bytes(),
    )
    .await;
    assert_eq!(status, 200, "a JSON-RPC result always rides HTTP 200");
    assert_eq!(body["id"], json!(61));
    assert_eq!(body["result"]["isError"], json!(true));
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("HTTP 404 Not Found"), "{text}");
    assert!(text.contains(r#"{"error":"not fo"#), "{text}");
    assert!(text.contains("truncated"), "{text}");
    assert!(
        !text.contains(&"x".repeat(20)),
        "the excerpt is bounded: {text}"
    );
    assert!(body["result"].get("structuredContent").is_none());
    assert_eq!(
        bridge_metadata(&ctx, "mcp.bridge.upstream_status"),
        Some("404")
    );

    let mut ctx = admitted_bridge_get(&plugin, 62).await;
    let backend = b"upstream exploded";
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let (_, _, body) = bridge_response(&plugin, &mut ctx, 502, headers, backend).await;
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("HTTP 502 Bad Gateway (gateway error: backend_error)"),
        "{text}"
    );
}

/// Drive `after_proxy` over one backend response head and return the
/// gateway-authored tool result it answered with.
async fn bridge_head_only_result(
    plugin: &Arc<dyn Plugin>,
    request_id: i64,
    status: u16,
    header: Option<(&str, &str)>,
) -> Value {
    let mut ctx = admitted_bridge_get(plugin, request_id).await;
    record_backend_dispatch_outcome_for_test(&mut ctx, None, true);
    let mut headers = HashMap::new();
    if let Some((name, value)) = header {
        headers.insert(name.to_string(), value.to_string());
    }
    let result = plugin.after_proxy(&mut ctx, status, &mut headers).await;
    let (reply_status, body, _) = reject_json(result);
    assert_eq!(reply_status, 200, "{body}");
    assert_eq!(body["id"], json!(request_id), "{body}");
    body["result"].clone()
}

fn tool_result_text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

#[tokio::test]
async fn openapi_bridge_head_only_responses_are_gateway_authored_results() {
    let plugin = bridge_plugin_with(|config| {
        config["servers"]["petstore"]["openapi"]["max_response_body_bytes"] = json!(64);
    });
    let result = bridge_head_only_result(&plugin, 70, 204, None).await;
    assert_eq!(result["isError"], json!(false));
    assert_eq!(tool_result_text(&result), "HTTP 204 No Content");

    // A 2xx whose body the bridge cannot return stays `isError: false`: the
    // operation ran, and an error would invite a retry of a call that may not
    // be idempotent. The note says why the body is absent.
    let coded = Some(("content-encoding", "gzip"));
    let result = bridge_head_only_result(&plugin, 71, 200, coded).await;
    assert_eq!(result["isError"], json!(false));
    assert!(tool_result_text(&result).contains("content coding"));
    assert!(tool_result_text(&result).contains("omitted"));

    let stream = Some(("content-type", "text/event-stream"));
    let result = bridge_head_only_result(&plugin, 72, 200, stream).await;
    assert_eq!(result["isError"], json!(false));
    assert!(tool_result_text(&result).contains("event-stream"));

    let oversized = Some(("content-length", "65"));
    let result = bridge_head_only_result(&plugin, 73, 200, oversized).await;
    assert_eq!(result["isError"], json!(false));
    assert!(tool_result_text(&result).contains("64 byte bridge bound"));

    let partial = Some(("content-range", "bytes 0-1/8"));
    let result = bridge_head_only_result(&plugin, 75, 206, partial).await;
    assert_eq!(result["isError"], json!(false));
    assert!(tool_result_text(&result).contains("partial response"));

    // The same representations on a non-2xx stay errors.
    let coded = Some(("content-encoding", "gzip"));
    let result = bridge_head_only_result(&plugin, 76, 500, coded).await;
    assert_eq!(result["isError"], json!(true));

    // Nothing was dispatched (an open breaker): the gateway authored the
    // response, and its own stamped class is reported.
    let mut ctx = admitted_bridge_get(&plugin, 74).await;
    let mut headers = HashMap::from([(
        "x-gateway-error".to_string(),
        "circuit_breaker_open".to_string(),
    )]);
    let result = plugin.after_proxy(&mut ctx, 503, &mut headers).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["result"]["isError"], json!(true));
    let text = tool_result_text(&body["result"]);
    assert!(
        text.contains("gateway error: circuit_breaker_open"),
        "{text}"
    );
}

#[tokio::test]
async fn openapi_bridge_gateway_error_class_comes_from_the_dispatch_outcome() {
    let plugin = bridge_plugin_with(|_| {});
    // A backend that sends `X-Gateway-Error` itself is still a backend
    // response: the header is never read, and its body is excerpted.
    let mut ctx = admitted_bridge_get(&plugin, 130).await;
    let mut headers = json_headers(br#"{"error":"busy"}"#);
    headers.insert(
        "x-gateway-error".to_string(),
        "circuit_breaker_open".to_string(),
    );
    let backend = br#"{"error":"busy"}"#;
    let (status, _, body) = bridge_response(&plugin, &mut ctx, 503, headers, backend).await;
    assert_eq!(status, 200);
    let text = tool_result_text(&body["result"]);
    assert!(
        text.starts_with("HTTP 503 Service Unavailable (gateway error: backend_error)"),
        "{text}"
    );
    assert!(!text.contains("circuit_breaker_open"), "{text}");
    assert!(text.contains("busy"), "{text}");
    assert_eq!(
        bridge_metadata(&ctx, "mcp.bridge.gateway_error"),
        Some("backend_error")
    );

    // A failure before the request reached the wire is a connection failure,
    // answered from the status line alone.
    let mut ctx = admitted_bridge_get(&plugin, 131).await;
    let class = Some(ferrum_edge::retry::ErrorClass::ConnectionRefused);
    record_backend_dispatch_outcome_for_test(&mut ctx, class, false);
    let mut headers = HashMap::new();
    let result = plugin.after_proxy(&mut ctx, 502, &mut headers).await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(131));
    let text = tool_result_text(&body["result"]);
    assert_eq!(
        text,
        "HTTP 502 Bad Gateway (gateway error: connection_failure)"
    );
}

#[tokio::test]
async fn openapi_bridge_structured_content_and_text_are_bounded() {
    let plugin = bridge_plugin_with(|config| {
        config["servers"]["petstore"]["openapi"]["max_structured_content_bytes"] = json!(32);
    });
    let mut ctx = admitted_bridge_get(&plugin, 80).await;
    let name = "r".repeat(64);
    let backend = format!(r#"{{"id":"7","name":"{name}"}}"#);
    let (_, _, body) = bridge_response(
        &plugin,
        &mut ctx,
        200,
        json_headers(backend.as_bytes()),
        backend.as_bytes(),
    )
    .await;
    // Past the structured bound the body is never parsed: it is returned as
    // text only, with a note, and the 2xx stays a success.
    assert_eq!(body["result"]["isError"], json!(false));
    assert!(body["result"].get("structuredContent").is_none());
    assert_eq!(body["result"]["content"][0]["text"], backend.as_str());
    let note = body["result"]["content"][1]["text"].as_str().unwrap();
    assert!(note.contains("structuredContent bound"), "{note}");

    // A 2xx body past the response bound, with no declared length (chunked),
    // is omitted with a note rather than returned or reported as a failure.
    let plugin = bridge_plugin_with(|config| {
        config["servers"]["petstore"]["openapi"]["max_response_body_bytes"] = json!(16);
    });
    let mut ctx = admitted_bridge_get(&plugin, 82).await;
    let headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("transfer-encoding".to_string(), "chunked".to_string()),
    ]);
    let backend = br#"{"id":"7","name":"a name that does not fit"}"#;
    let (_, _, body) = bridge_response(&plugin, &mut ctx, 200, headers, backend).await;
    assert_eq!(body["result"]["isError"], json!(false));
    let text = tool_result_text(&body["result"]);
    assert!(text.contains("16 byte bridge bound"), "{text}");
    assert!(text.contains("omitted"), "{text}");
    assert!(!text.contains("a name"), "{text}");

    // Duplicate member names make the reading parser-dependent: omitted.
    let mut ctx = admitted_bridge_get(&plugin, 83).await;
    let backend = br#"{"a":1,"a":2}"#;
    let (_, _, body) =
        bridge_response(&plugin, &mut ctx, 200, json_headers(backend), backend).await;
    assert_eq!(body["result"]["isError"], json!(false));
    assert!(tool_result_text(&body["result"]).contains("repeats a member name"));

    // Plain text stays text, with no structured content.
    let mut ctx = admitted_bridge_get(&plugin, 81).await;
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let (_, _, body) = bridge_response(&plugin, &mut ctx, 200, headers, b"hello").await;
    assert_eq!(body["result"]["isError"], json!(false));
    assert_eq!(body["result"]["content"][0]["text"], "hello");
    assert!(body["result"].get("structuredContent").is_none());
}

#[tokio::test]
async fn openapi_bridge_unconverted_backend_response_is_never_released() {
    let plugin = bridge_plugin_with(|_| {});
    let mut ctx = admitted_bridge_get(&plugin, 90).await;
    record_backend_dispatch_outcome_for_test(&mut ctx, None, true);
    let backend = br#"{"id":"7"}"#;
    let mut headers = json_headers(backend);
    assert!(matches!(
        plugin.after_proxy(&mut ctx, 200, &mut headers).await,
        PluginResult::Continue
    ));
    // The normalize phase never ran (for example its replacement was refused
    // by the retained-response budget): the raw REST body must not leak.
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, backend)
        .await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(90));
    // The operation ran (a 2xx), so the replacement is not an error.
    assert_eq!(body["result"]["isError"], json!(false));
    let text = tool_result_text(&body["result"]);
    assert!(text.contains("could not be converted"), "{text}");
    assert!(
        !text.contains(r#""id""#),
        "the REST body never leaks: {text}"
    );
}

#[tokio::test]
async fn openapi_bridge_chunked_backend_response_is_converted() {
    let plugin = bridge_plugin_with(|_| {});
    let mut ctx = admitted_bridge_get(&plugin, 91).await;
    // No declared length: the response head alone decides nothing, and the
    // buffered body is converted like any other.
    let headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("transfer-encoding".to_string(), "chunked".to_string()),
    ]);
    let backend = br#"{"id":"7","name":"Rex"}"#;
    let (status, _, body) = bridge_response(&plugin, &mut ctx, 200, headers, backend).await;
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(91));
    assert_eq!(body["result"]["isError"], json!(false));
    assert_eq!(
        body["result"]["structuredContent"],
        json!({"id": "7", "name": "Rex"})
    );
}

#[tokio::test]
async fn openapi_bridge_maps_the_public_path_through_the_proxy_listen_prefix() {
    let plugin = bridge_plugin_with(|config| {
        config["endpoint"]["path"] = json!("/petstore/mcp");
        bridge_operation(config, 0)["path"] = json!("/petstore/pets/{petId}");
    });
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.listen_path = Some("/petstore".to_string());
    proxy.strip_listen_path = true;
    let proxy = Arc::new(proxy);
    let session = {
        let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
        ctx.path = "/petstore/mcp".to_string();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        let (_, _, response_headers) = reject_json(result);
        response_headers.get("mcp-session-id").unwrap().clone()
    };
    let request = bridge_tool_call(95, "pets.getPet", json!({ "petId": "7" }));
    let (mut ctx, mut headers) = mcp_ctx(request);
    ctx.path = "/petstore/mcp".to_string();
    ctx.matched_proxy = Some(Arc::clone(&proxy));
    ctx.set_matched_path_strip_len("/petstore".len());
    headers.insert("mcp-session-id".to_string(), session);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    // Exactly the backend-relative path a direct `GET /petstore/pets/7`
    // produces once the proxy strips its listen path.
    assert_eq!(ctx.route_override_path.as_deref(), Some("/pets/7"));
    assert!(!ctx.route_override_path_is_absolute);
}

#[tokio::test]
async fn openapi_bridge_listen_prefix_equal_to_the_operation_path_maps_to_the_backend_root() {
    // The empty-replacement case: an operation served at exactly the proxy's
    // listen prefix loses the whole prefix, and the backend sees `/`, never
    // an empty or relative path.
    let plugin = bridge_plugin_with(|config| {
        config["endpoint"]["path"] = json!("/petstore/mcp");
        bridge_operation(config, 1)["path"] = json!("/petstore");
    });
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.listen_path = Some("/petstore".to_string());
    proxy.strip_listen_path = true;
    let proxy = Arc::new(proxy);
    let session = {
        let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
        ctx.path = "/petstore/mcp".to_string();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        let (_, _, response_headers) = reject_json(result);
        response_headers.get("mcp-session-id").unwrap().clone()
    };
    let arguments = json!({ "body": { "name": "Rex" } });
    let request = bridge_tool_call(96, "pets.createPet", arguments);
    let (mut ctx, mut headers) = mcp_ctx(request);
    ctx.path = "/petstore/mcp".to_string();
    ctx.matched_proxy = Some(Arc::clone(&proxy));
    ctx.set_matched_path_strip_len("/petstore".len());
    headers.insert("mcp-session-id".to_string(), session);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(ctx.route_override_path.as_deref(), Some("/"));
    assert!(!ctx.route_override_path_is_absolute);
}

/// Call `pets.getPet` (operation path `operation_path`) through a gateway at
/// `/petstore/mcp` on a proxy whose listen path is `/petstore`.
async fn bridge_get_on_petstore_route(
    operation_path: &str,
    strip_listen_path: bool,
    request_id: i64,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    bridge_get_on_route(
        "/petstore",
        "/petstore".len(),
        operation_path,
        strip_listen_path,
        request_id,
    )
    .await
}

/// Call `pets.getPet` through a gateway at `/petstore/mcp` on a proxy with
/// `listen_path`, whose router match left `strip_len` as the matched offset.
async fn bridge_get_on_route(
    listen_path: &str,
    strip_len: usize,
    operation_path: &str,
    strip_listen_path: bool,
    request_id: i64,
) -> (PluginResult, ferrum_edge::plugins::RequestContext) {
    let plugin = bridge_plugin_with(|config| {
        config["endpoint"]["path"] = json!("/petstore/mcp");
        bridge_operation(config, 0)["path"] = json!(operation_path);
    });
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.listen_path = Some(listen_path.to_string());
    proxy.strip_listen_path = strip_listen_path;
    let proxy = Arc::new(proxy);
    let session = {
        let (mut ctx, mut headers) = mcp_ctx(initialize_request_body());
        ctx.path = "/petstore/mcp".to_string();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        let (_, _, response_headers) = reject_json(result);
        response_headers.get("mcp-session-id").unwrap().clone()
    };
    let request = bridge_tool_call(request_id, "pets.getPet", json!({ "petId": "7" }));
    let (mut ctx, mut headers) = mcp_ctx(request);
    ctx.path = "/petstore/mcp".to_string();
    ctx.matched_proxy = Some(Arc::clone(&proxy));
    ctx.set_matched_path_strip_len(strip_len);
    headers.insert("mcp-session-id".to_string(), session);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

#[tokio::test]
async fn openapi_bridge_refuses_every_call_on_exact_and_regex_routes() {
    // The router's matched offset is a listen PREFIX only on a literal-prefix
    // route. An exact route serves only the endpoint itself, and a regex
    // route is anchored to the whole request path, so neither can reach
    // another public path: every bridged call is refused, whatever
    // `strip_listen_path` says, rather than forwarded unchecked.
    for listen_path in ["=/petstore/mcp", "~/petstore/.*"] {
        for strip in [false, true] {
            let (result, ctx) = bridge_get_on_route(
                listen_path,
                "/petstore/mcp".len(),
                "/petstore/pets/{petId}",
                strip,
                99,
            )
            .await;
            let (status, body, _) = reject_json(result);
            assert_eq!(status, 200, "{listen_path} strip={strip}");
            assert_eq!(body["error"]["code"], json!(-32603), "{body}");
            assert!(ctx.route_override_path.is_none(), "{listen_path}");
            assert!(!mcp_bridge_is_claimed_for_test(&ctx));
        }
    }
}

#[tokio::test]
async fn openapi_bridge_refuses_paths_outside_the_listen_prefix_without_strip_listen_path() {
    // GHSA-26x8-8jq5-f73p: a non-stripping proxy forwards the full public
    // path, so the listen-prefix boundary must still be enforced; otherwise
    // a bridged operation reaches backend paths no direct request to this
    // route could.
    for (strip, operation_path) in [
        (false, "/internal/admin/{petId}"),
        (false, "/petstorefront/{petId}"),
        (true, "/internal/admin/{petId}"),
        (true, "/petstorefront/{petId}"),
    ] {
        let (result, ctx) = bridge_get_on_petstore_route(operation_path, strip, 97).await;
        let (status, body, _) = reject_json(result);
        assert_eq!(status, 200, "{operation_path} strip={strip}");
        assert_eq!(body["error"]["code"], json!(-32603), "{body}");
        assert_eq!(
            body["error"]["message"], "OpenAPI bridge operation path is outside this proxy's route",
            "{body}"
        );
        assert!(ctx.route_override_path.is_none(), "{operation_path}");
        assert!(backend_method_override_for_test(&ctx).is_none());
        assert!(!mcp_bridge_is_claimed_for_test(&ctx));
    }

    // Inside the prefix a non-stripping proxy forwards the public path as is.
    let (result, ctx) = bridge_get_on_petstore_route("/petstore/pets/{petId}", false, 98).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(ctx.route_override_path.as_deref(), Some("/petstore/pets/7"));
    assert!(!ctx.route_override_path_is_absolute);
}

#[test]
fn openapi_bridge_operations_inside_the_endpoint_scope_are_refused() {
    // Issue #7406: the endpoint reserves its subtree ASCII
    // case-insensitively, so an operation there is unreachable to direct
    // clients of the same route.
    // Operation 0 declares a `petId` path parameter; operation 1 none.
    for (index, path) in [
        (1, "/mcp"),
        (1, "/MCP"),
        (1, "/Mcp/status"),
        (0, "/Mcp/pets/{petId}"),
        (0, "/mcp/{petId}"),
    ] {
        let error = bridge_config_error(|config| {
            bridge_operation(config, index)["path"] = json!(path);
        });
        assert!(
            error.contains("inside the `endpoint.path` scope"),
            "{path}: {error}"
        );
    }
    for path in ["/mcpx/{petId}", "/mcp-tools/{petId}"] {
        let mut config = bridge_config();
        bridge_operation(&mut config, 0)["path"] = json!(path);
        assert!(
            create_plugin("mcp_gateway", &config).unwrap().is_some(),
            "{path}"
        );
    }

    // A whole-segment path parameter stands for any value, so it can spell
    // the endpoint: `{"petId": "MCP"}` would reach `/MCP/status`, which a
    // direct client of this route is refused with 404.
    for (endpoint, path) in [
        ("/mcp", "/{petId}/status"),
        ("/mcp", "/{petId}"),
        ("/api/mcp", "/api/{petId}/status"),
        ("/api/mcp", "/{petId}/mcp"),
        ("/api/mcp", "/api/{petId}"),
        // Both repeats of one parameter carry the same value.
        ("/one/one", "/{petId}/{petId}"),
    ] {
        let error = bridge_config_error(|config| {
            config["endpoint"]["path"] = json!(endpoint);
            bridge_operation(config, 0)["path"] = json!(path);
        });
        assert!(
            error.contains("inside the `endpoint.path` scope"),
            "{endpoint} {path}: {error}"
        );
    }
    // A parameter path that is too short to reach the scope, or whose literal
    // segments differ, is not inside it.
    for (endpoint, path) in [
        ("/mcp/v1", "/{petId}"),
        ("/api/mcp", "/{petId}"),
        ("/api/mcp", "/other/{petId}/status"),
        // `/{petId}/{petId}` repeats ONE value, so it can never spell two
        // different endpoint segments.
        ("/one/two", "/{petId}/{petId}"),
    ] {
        let mut config = bridge_config();
        config["endpoint"]["path"] = json!(endpoint);
        bridge_operation(&mut config, 0)["path"] = json!(path);
        assert!(
            create_plugin("mcp_gateway", &config).unwrap().is_some(),
            "{endpoint} {path}"
        );
    }
}

/// Admit one bridged `tools/call` like [`bridge_call`], after `prepare` has
/// set up the request context and the client's request headers.
async fn bridge_call_with(
    plugin: &Arc<dyn Plugin>,
    call: Value,
    prepare: impl FnOnce(&mut ferrum_edge::plugins::RequestContext, &mut HashMap<String, String>),
) -> (
    PluginResult,
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let session = initialize(plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(call);
    headers.insert("mcp-session-id".to_string(), session);
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    prepare(&mut ctx, &mut headers);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx, headers)
}

#[tokio::test]
async fn openapi_bridge_calls_obey_the_route_allowed_methods() {
    let plugin = bridge_plugin_with(|_| {});
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.allowed_methods = Some(vec!["GET".to_string(), "POST".to_string()]);
    let proxy = Arc::new(proxy);

    // The route filter saw only the MCP `POST`; the bridged `DELETE` is
    // refused against the same list before anything is dispatched.
    let call = bridge_tool_call(140, "pets.deletePet", json!({ "petId": "7" }));
    let (result, ctx, _) = bridge_call_with(&plugin, call, |ctx, _| {
        ctx.matched_proxy = Some(Arc::clone(&proxy));
    })
    .await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(140), "{body}");
    assert_eq!(body["error"]["code"], json!(-32003), "{body}");
    assert_eq!(body["error"]["message"], "Unknown MCP tool", "{body}");
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));
    assert!(backend_method_override_for_test(&ctx).is_none());
    assert!(ctx.route_override_path.is_none());
    assert_eq!(policy_decision(&ctx), Some("method_not_allowed"));

    let unknown = bridge_tool_call(148, "pets.noSuchTool", json!({}));
    let (result, _, _) = bridge_call_with(&plugin, unknown, |_, _| {}).await;
    let (_, unknown_body, _) = reject_json(result);
    assert_eq!(body["error"], unknown_body["error"]);

    let call = bridge_tool_call(141, "pets.getPet", json!({ "petId": "7" }));
    let (result, ctx, _) = bridge_call_with(&plugin, call, |ctx, _| {
        ctx.matched_proxy = Some(Arc::clone(&proxy));
    })
    .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(backend_method_override_for_test(&ctx), Some("GET"));
}

/// A bridged tool whose operation method the route's `allowed_methods`
/// refuses can never be called, so `tools/list` does not advertise it; a
/// route without a method restriction still lists every operation.
#[tokio::test]
async fn openapi_bridge_tools_list_hides_tools_the_route_methods_refuse() {
    let plugin = bridge_plugin_with(|_| {});
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.allowed_methods = Some(vec!["GET".to_string(), "POST".to_string()]);
    let proxy = Arc::new(proxy);
    let session = initialize(&plugin).await;

    let (mut ctx, mut headers) = mcp_ctx(json!({
        "jsonrpc": "2.0",
        "id": 142,
        "method": "tools/list",
        "params": {}
    }));
    headers.insert("mcp-session-id".to_string(), session.clone());
    ctx.matched_proxy = Some(Arc::clone(&proxy));
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    let names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list result missing tools array: {body}"))
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"pets.getPet"), "{body}");
    assert!(names.contains(&"pets.createPet"), "{body}");
    assert!(
        !names.contains(&"pets.deletePet"),
        "a DELETE operation the route refuses must not be listed: {body}"
    );

    let names = aggregate_tool_names(&plugin, &session, 143).await;
    assert!(
        names.iter().any(|name| name == "pets.deletePet"),
        "without a method restriction every operation is listed: {names:?}"
    );
}

/// The route's method refusal is decided before argument validation, so a
/// granted caller sending invalid arguments to a refused operation learns the
/// method refusal, not the argument error, and no schema verdict is recorded.
#[tokio::test]
async fn openapi_bridge_method_refusal_precedes_argument_validation() {
    let plugin = bridge_plugin_with(|_| {});
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.allowed_methods = Some(vec!["GET".to_string(), "POST".to_string()]);
    let proxy = Arc::new(proxy);

    // `petId` must be a string: this call fails `inputSchema` validation.
    let call = bridge_tool_call(144, "pets.deletePet", json!({ "petId": 7 }));
    let (result, ctx, _) = bridge_call_with(&plugin, call, |ctx, _| {
        ctx.matched_proxy = Some(Arc::clone(&proxy));
    })
    .await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(144), "{body}");
    assert_eq!(body["error"]["code"], json!(-32003), "{body}");
    assert_eq!(body["error"]["message"], "Unknown MCP tool", "{body}");
    assert_eq!(policy_decision(&ctx), Some("method_not_allowed"));
    assert_eq!(
        ctx.metadata
            .get("mcp.schema_validation")
            .map(String::as_str),
        Some("skipped"),
        "arguments of a refused operation are never validated"
    );
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));

    // With the method allowed, the same invalid call is an argument error.
    let call = bridge_tool_call(145, "pets.deletePet", json!({ "petId": 7 }));
    let (result, _, _) = bridge_call_with(&plugin, call, |_, _| {}).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32602), "{body}");
}

/// A per-consumer grant is still decided first: an ungranted caller gets the
/// ordinary denial whatever the route's methods are.
#[tokio::test]
async fn openapi_bridge_grant_denial_precedes_the_method_refusal() {
    let plugin = bridge_plugin_with(|config| {
        config["policy"]["tools"] = json!({
            "pets.deletePet": { "action": "allow", "allowed_groups": ["pet-admins"] }
        });
    });
    let mut proxy = super::plugin_utils::create_test_proxy();
    proxy.allowed_methods = Some(vec!["GET".to_string(), "POST".to_string()]);
    let proxy = Arc::new(proxy);

    for (consumer, request_id, expected_decision) in [
        (
            consumer_with_groups("outsider", &["readers"]),
            146,
            "deny_group",
        ),
        (
            consumer_with_groups("admin", &["pet-admins"]),
            147,
            "method_not_allowed",
        ),
    ] {
        let session = session_for(&plugin, &consumer).await;
        let call = bridge_tool_call(request_id, "pets.deletePet", json!({ "petId": "7" }));
        let (mut ctx, headers) = caller_with(call, &consumer);
        ctx.matched_proxy = Some(Arc::clone(&proxy));
        let (result, ctx) = send_on_session(&plugin, &session, (ctx, headers)).await;
        assert_tool_call_refused(result, request_id);
        assert_eq!(policy_decision(&ctx), Some(expected_decision));
    }
}

fn assert_tool_call_refused(result: PluginResult, request_id: i64) {
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(request_id), "{body}");
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
}

const BRIDGE_TRACEPARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

#[tokio::test]
async fn openapi_bridge_forwards_only_allowlisted_client_headers() {
    let plugin = bridge_plugin_with(|config| {
        let forwarded = json!(["X-Api-Version"]);
        config["servers"]["petstore"]["openapi"]["forward_request_headers"] = forwarded;
    });
    let correlation = create_plugin("correlation_id", &json!({}))
        .unwrap()
        .unwrap();
    let client_headers = [
        ("host", "api.example"),
        ("user-agent", "agent/1"),
        ("accept-language", "en"),
        ("traceparent", BRIDGE_TRACEPARENT),
        ("x-api-version", "2"),
        ("authorization", "Bearer client-token"),
        ("cookie", "session=abc"),
        ("x-http-method-override", "DELETE"),
        ("x-original-url", "/admin"),
        ("range", "bytes=0-10"),
        ("if-match", "\"v1\""),
        ("x-custom-app", "1"),
    ];
    let call = bridge_tool_call(150, "pets.getPet", json!({ "petId": "7" }));
    let session = initialize(&plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(call);
    headers.insert("mcp-session-id".to_string(), session);
    headers.insert("mcp-protocol-version".to_string(), "2025-11-25".to_string());
    for (name, value) in client_headers {
        headers.insert(name.to_string(), value.to_string());
    }
    // `correlation_id` (priority 50) publishes its id and places its header
    // before `mcp_gateway` runs.
    correlation.on_request_received(&mut ctx).await;
    correlation.before_proxy(&mut ctx, &mut headers).await;
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    for name in [
        "authorization",
        "cookie",
        "x-http-method-override",
        "x-original-url",
        "range",
        "if-match",
        "x-custom-app",
        "mcp-session-id",
        "mcp-protocol-version",
    ] {
        assert!(
            !headers.contains_key(name),
            "{name} must not reach the REST backend"
        );
    }
    for (name, value) in [
        ("host", "api.example"),
        ("user-agent", "agent/1"),
        ("accept-language", "en"),
        ("traceparent", BRIDGE_TRACEPARENT),
        ("x-api-version", "2"),
    ] {
        assert_eq!(headers.get(name).map(String::as_str), Some(value), "{name}");
    }
    let request_id = headers.get("x-request-id").map(String::as_str);
    assert!(
        request_id.is_some(),
        "the gateway's correlation id is forwarded"
    );
    assert_eq!(request_id, bridge_metadata(&ctx, "request_id"));
}

#[tokio::test]
async fn openapi_bridge_header_arguments_cannot_set_the_request_correlation_header() {
    let plugin = bridge_plugin_with(|config| {
        bridge_operation(config, 0)["parameters"][3]["name"] = json!("X-Request-Id");
    });
    let arguments = json!({ "petId": "7", "X-Request-Id": "forged" });
    // Without a `correlation_id` instance the name is an ordinary header.
    let call = bridge_tool_call(151, "pets.getPet", arguments.clone());
    let (result, _, headers) = bridge_call_with(&plugin, call, |_, _| {}).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        headers.get("x-request-id").map(String::as_str),
        Some("forged")
    );

    // With one on the request, a tool argument may never set it.
    let correlation = create_plugin("correlation_id", &json!({}))
        .unwrap()
        .unwrap();
    let call = bridge_tool_call(152, "pets.getPet", arguments);
    let session = initialize(&plugin).await;
    let (mut ctx, mut headers) = mcp_ctx(call);
    headers.insert("mcp-session-id".to_string(), session);
    correlation.on_request_received(&mut ctx).await;
    correlation.before_proxy(&mut ctx, &mut headers).await;
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    bridge_invalid_arguments(result, 152);
    assert!(!mcp_bridge_is_claimed_for_test(&ctx));
}

#[tokio::test]
async fn openapi_bridge_request_body_transforms_are_carried_or_refused() {
    let plugin = bridge_plugin_with(|_| {});
    // A change inside the JSON body argument after admission (as a custom
    // plugin's request-body transform would make) is re-validated and carried
    // into the REST body the backend receives.
    let arguments = json!({ "body": { "name": "Rex" } });
    let (result, mut ctx, headers) = bridge_call(&plugin, 160, "pets.createPet", arguments).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let redacted = json!({ "body": { "name": "[REDACTED]" } });
    let redacted = serde_json::to_vec(&bridge_tool_call(160, "pets.createPet", redacted)).unwrap();
    let body = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &redacted,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("bridged calls replace the JSON-RPC body");
    let sent: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent, json!({"name": "[REDACTED]"}));
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    // A transformed envelope that no longer describes the admitted call, or
    // whose change would alter the request line after routing, is refused.
    let pet = |request_id: i64, name: &str, pet_id: Value| {
        bridge_tool_call(request_id, name, json!({ "petId": pet_id }))
    };
    let cases = [
        ("request_changed", pet(161, "pets.getPet", json!("8"))),
        ("target_changed", pet(161, "pets.deletePet", json!("7"))),
        ("request_id_changed", pet(999, "pets.getPet", json!("7"))),
        ("arguments_invalid", pet(161, "pets.getPet", json!(7))),
        ("arguments_invalid", pet(161, "pets.getPet", json!("a/b"))),
    ];
    for (reason, transformed) in cases {
        let (result, mut ctx, headers) =
            bridge_call(&plugin, 161, "pets.getPet", json!({ "petId": "7" })).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let transformed = serde_json::to_vec(&transformed).unwrap();
        let body = plugin
            .transform_request_body_with_context(
                &mut ctx,
                &transformed,
                Some("application/json"),
                &headers,
            )
            .await
            .expect("bridged calls replace the JSON-RPC body");
        assert!(body.is_empty(), "{reason}: the admitted GET sends no body");
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body)
            .await;
        let (status, rejected, _) = reject_json(result);
        assert_eq!(status, 200, "{reason}");
        assert_eq!(
            rejected["error"]["code"],
            json!(-32014),
            "{reason}: {rejected}"
        );
        assert_eq!(rejected["id"], json!(161), "{reason}");
        assert_eq!(
            bridge_metadata(&ctx, "mcp.admission_violation"),
            Some(reason)
        );
    }

    // An unparsable transformed envelope is refused the same way.
    let (result, mut ctx, headers) =
        bridge_call(&plugin, 162, "pets.getPet", json!({ "petId": "7" })).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let body = plugin
        .transform_request_body_with_context(&mut ctx, b"not json", None, &headers)
        .await
        .expect("bridged calls replace the JSON-RPC body");
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    let (_, rejected, _) = reject_json(result);
    assert_eq!(rejected["error"]["code"], json!(-32014), "{rejected}");
}

#[test]
fn openapi_bridge_only_openapi_servers_get_the_generated_config_budget() {
    use ferrum_edge::plugins::mcp_openapi_bridge::config_declares_openapi_server;
    assert!(config_declares_openapi_server(&bridge_config()));
    let upstream_only = json!({
        "servers": { "echo": { "namespace": "echo", "upstream_url": "http://127.0.0.1:9/mcp" } }
    });
    assert!(!config_declares_openapi_server(&upstream_only));
    assert!(!config_declares_openapi_server(&json!({})));
    let null_openapi = json!({ "servers": { "echo": { "openapi": null } } });
    assert!(!config_declares_openapi_server(&null_openapi));
}

#[test]
fn openapi_bridge_header_names_reserve_transport_identity_and_ferrum_fields() {
    use ferrum_edge::plugins::mcp_openapi_bridge::bridge_header_name_is_reserved;
    for name in [
        "Authorization",
        "authorization",
        "Cookie",
        "Host",
        "Connection",
        "TE",
        "Transfer-Encoding",
        "Upgrade",
        "Content-Length",
        "Proxy-Authorization",
        "Proxy-Anything",
        "X-Forwarded-For",
        "x_forwarded_host",
        "Forwarded",
        "X-Ferrum-Original-Content-Encoding",
        "Ferrum-Internal",
        "X-Gateway-Error",
        "X-Consumer-Username",
        "x_consumer_custom_id",
        "X-Geo-Country",
        "Mcp-Session-Id",
        "Mcp-Protocol-Version",
        "Last-Event-ID",
        "Expect",
        "True-Client-IP",
        "CF-Connecting-IP",
        "X-Client-IP",
        "X-HTTP-Method-Override",
        "x_http_method",
        "X-Method-Override",
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-Original-URI",
        "traceparent",
        "Tracestate",
        "baggage",
        "Range",
        "If-Range",
        "Early-Data",
        "HTTP2-Settings",
        "X-Envoy-Original-Path",
        "x-istio-attributes",
        "l5d-dst-override",
    ] {
        assert!(
            bridge_header_name_is_reserved(name),
            "{name} must be reserved"
        );
    }
    for name in [
        "X-Trace-Tag",
        "X-Api-Version",
        "If-Match",
        "Accept-Language",
    ] {
        assert!(
            !bridge_header_name_is_reserved(name),
            "{name} is an ordinary field"
        );
    }
}

/// One configuration edit applied to [`bridge_config`].
type BridgeConfigEdit = Box<dyn FnOnce(&mut Value)>;

/// One configured bridge operation of [`bridge_config`], for mutation.
fn bridge_operation(config: &mut Value, index: usize) -> &mut Value {
    &mut config["servers"]["petstore"]["openapi"]["operations"][index]
}

#[test]
fn openapi_bridge_config_rejections_are_clear() {
    for name in [
        "Authorization",
        "Cookie",
        "Host",
        "X-Forwarded-For",
        "mcp-session-id",
    ] {
        let error = bridge_config_error(|config| {
            bridge_operation(config, 0)["parameters"][3]["name"] = json!(name);
        });
        assert!(error.contains("reserved request header"), "{name}: {error}");
    }
    let error = bridge_config_error(|config| {
        config["sessions"] = json!({ "downstream_session_header": "x-trace-tag" });
    });
    assert!(error.contains("MCP session header"), "{error}");
    for name in ["authorization", "cookie", "x-http-method-override", "range"] {
        let error = bridge_config_error(|config| {
            let forwarded = json!([name]);
            config["servers"]["petstore"]["openapi"]["forward_request_headers"] = forwarded;
        });
        assert!(error.contains("reserved request header"), "{name}: {error}");
    }
    let error = bridge_config_error(|config| {
        config["sessions"] = json!({ "downstream_session_header": "x-session" });
        let forwarded = json!(["x-session"]);
        config["servers"]["petstore"]["openapi"]["forward_request_headers"] = forwarded;
    });
    assert!(error.contains("forward_request_headers"), "{error}");

    let cases: Vec<(&str, BridgeConfigEdit)> = vec![
        (
            "exactly one of",
            Box::new(|config| {
                config["servers"]["petstore"]["upstream_url"] = json!("http://127.0.0.1:9/mcp");
            }),
        ),
        (
            "requires `upstream_url` or `openapi`",
            Box::new(|config| {
                config["servers"]["petstore"] = json!({ "namespace": "pets" });
            }),
        ),
        (
            "requires mode `aggregate_router`",
            Box::new(|config| {
                config["mode"] = json!("transparent_proxy");
                let object = config.as_object_mut().unwrap();
                object.remove("discovery");
                object.remove("policy");
            }),
        ),
        (
            "`expose_resources` requires `upstream_url`",
            Box::new(|config| {
                config["servers"]["petstore"]["expose_resources"] = json!(true);
            }),
        ),
        (
            "passthrough_unknown_methods",
            Box::new(|config| {
                config["capabilities"] = json!({ "passthrough_unknown_methods": true });
            }),
        ),
        (
            "`GET`, `POST`, `PUT`, `PATCH`, or `DELETE`",
            Box::new(|config| {
                bridge_operation(config, 0)["method"] = json!("HEAD");
            }),
        ),
        (
            "does not template",
            Box::new(|config| {
                bridge_operation(config, 0)["path"] = json!("/pets");
            }),
        ),
        (
            "does not declare",
            Box::new(|config| {
                bridge_operation(config, 1)["path"] = json!("/pets/{owner}");
            }),
        ),
        (
            "whole path segment",
            Box::new(|config| {
                bridge_operation(config, 2)["path"] = json!("/pets/id-{petId}");
            }),
        ),
        (
            "is an object",
            Box::new(|config| {
                let schema = json!({ "type": "object" });
                bridge_operation(config, 0)["parameters"][1]["schema"] = schema;
            }),
        ),
        (
            "duplicates an earlier operation name",
            Box::new(|config| {
                bridge_operation(config, 1)["name"] = json!("getPet");
            }),
        ),
        (
            "must declare `type: object`",
            Box::new(|config| {
                bridge_operation(config, 0)["output_schema"] = json!({ "type": "array" });
            }),
        ),
        (
            "unknown configuration key",
            Box::new(|config| {
                bridge_operation(config, 0)["servers"] = json!(["http://evil.example"]);
            }),
        ),
    ];
    for (needle, configure) in cases {
        let error = bridge_config_error(configure);
        assert!(error.contains(needle), "{needle}: {error}");
    }

    let limit = ferrum_edge::plugins::mcp_openapi_bridge::MAX_BRIDGE_OPERATIONS;
    let too_many: Vec<Value> = (0..=limit)
        .map(|index| json!({ "name": format!("op{index}"), "method": "GET", "path": "/pets" }))
        .collect();
    let error = bridge_config_error(|config| {
        config["servers"]["petstore"]["openapi"]["operations"] = json!(too_many);
    });
    assert!(error.contains("must not have more than"), "{error}");
}

#[tokio::test]
async fn openapi_bridge_config_matches_the_published_component_schema() {
    let validator = mcp_gateway_component_validator();
    let accepted = bridge_config();
    assert!(
        validator.is_valid(&accepted),
        "the schema must admit a bridge server"
    );
    assert!(create_plugin("mcp_gateway", &accepted).unwrap().is_some());

    let mut both = bridge_config();
    both["servers"]["petstore"]["upstream_url"] = json!("http://127.0.0.1:9/mcp");
    assert!(
        !validator.is_valid(&both),
        "upstream_url and openapi are exclusive"
    );
    assert!(create_plugin("mcp_gateway", &both).is_err());

    let mut unknown = bridge_config();
    unknown["servers"]["petstore"]["openapi"]["base_url"] = json!("http://evil.example");
    assert!(!validator.is_valid(&unknown), "the openapi block is closed");
    assert!(create_plugin("mcp_gateway", &unknown).is_err());
}

/// Every upstream MCP call made on behalf of a request — the lazy upstream
/// `initialize`, the `notifications/initialized` notification, and catalog
/// discovery — carries that request's gateway hop count (`received + 1`) as
/// exactly one `X-Ferrum-Hops` field line, so an upstream that resolves back
/// to the gateway is refused at the proxy hop limit like a looping route
/// (issue #6128). With the limit disabled nothing is stamped.
#[tokio::test]
async fn aggregate_upstream_calls_carry_the_proxy_hop_count() {
    for (outbound_proxy_hops, expected) in [(Some(8), vec!["8"]), (None, Vec::new())] {
        let server = start_mcp_catalog_server().await;
        let plugin = create_plugin(
            "mcp_gateway",
            &aggregate_config(&format!("{}/mcp", server.uri())),
        )
        .unwrap()
        .unwrap();
        let session_id = initialize(&plugin).await;
        let before = server.received_requests().await.unwrap_or_default().len();

        let (mut ctx, mut headers) = mcp_ctx(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }));
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        headers.insert("mcp-session-id".to_string(), session_id);
        let (status, _, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(status, 200);

        let received = server.received_requests().await.unwrap_or_default();
        assert!(
            received.len() > before,
            "tools/list must reach the upstream"
        );
        for request in &received[before..] {
            let hops: Vec<&str> = request
                .headers
                .get_all("x-ferrum-hops")
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(hops, expected, "hops={outbound_proxy_hops:?}");
        }
    }
}

/// A transport failure before response headers at each real MCP caller. Successful
/// earlier stages use the same secret-bearing path, so notification/discovery/
/// deletion coverage cannot accidentally stop at the initialize failure.
async fn mcp_transport_failure_server(
    fail_method: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buffer = [0u8; 4096];
            let (header_end, content_length) = loop {
                let count = socket.read(&mut buffer).await.unwrap();
                if count == 0 {
                    break (0, 0);
                }
                data.extend_from_slice(&buffer[..count]);
                if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..end]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    break (end + 4, length);
                }
                assert!(data.len() < 32768);
            };
            if header_end == 0 {
                continue;
            }
            while data.len() < header_end + content_length {
                let count = socket.read(&mut buffer).await.unwrap();
                assert!(count > 0);
                data.extend_from_slice(&buffer[..count]);
            }
            let delete = data.starts_with(b"DELETE ");
            let body: Value = if delete {
                json!({})
            } else {
                serde_json::from_slice(&data[header_end..header_end + content_length]).unwrap()
            };
            let method = if delete {
                "DELETE"
            } else {
                body["method"].as_str().unwrap()
            };
            if method == fail_method {
                socket.shutdown().await.unwrap();
                continue;
            }
            let result = match method {
                "initialize" => json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                    "serverInfo": {"name": "redaction-control", "version": "1"}
                }),
                "tools/list" => json!({"tools": []}),
                "resources/list" => json!({"resources": []}),
                "resources/templates/list" => json!({"resourceTemplates": []}),
                "prompts/list" => json!({"prompts": []}),
                _ => json!({}),
            };
            let payload = json!({"jsonrpc": "2.0", "id": body.get("id").cloned().unwrap_or(Value::Null), "result": result}).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: upstream-session\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (origin, task)
}

#[tokio::test]
async fn mcp_transport_errors_withhold_path_credentials_at_all_four_sinks() {
    use tracing::instrument::WithSubscriber;
    super::plugin_utils::install_interest_floor();
    for failed_method in [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "DELETE",
    ] {
        let (origin, server) = mcp_transport_failure_server(failed_method).await;
        let token = "MCP_HOSTED_PATH_CREDENTIAL_6a31";
        let upstream = format!("{origin}/hosted/{token}/mcp");
        let plugin = create_plugin("mcp_gateway", &aggregate_config(&upstream))
            .unwrap()
            .unwrap();
        let session = initialize(&plugin).await;
        let logs = super::plugin_utils::CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(logs.clone())
            .finish();
        let details = async {
            let (mut ctx, mut headers) =
                mcp_ctx(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
            headers.insert("mcp-session-id".to_string(), session.clone());
            let (_, response, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
            assert!(
                ctx.plugin_http_call_ns.load(Ordering::Relaxed) > 0,
                "tracked timing survives"
            );
            if failed_method == "DELETE" {
                assert!(
                    response.get("result").is_some(),
                    "earlier stages must succeed: {response}"
                );
                let mut ctx = create_test_context();
                ctx.method = "DELETE".to_string();
                ctx.path = "/mcp".to_string();
                let mut headers = HashMap::from([("mcp-session-id".to_string(), session)]);
                let (_, response, _) =
                    reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
                assert!(ctx.plugin_http_call_ns.load(Ordering::Relaxed) > 0);
                response.to_string()
            } else {
                assert!(
                    response.get("error").is_some(),
                    "failure must reach caller: {response}"
                );
                response.to_string()
            }
        }
        .with_subscriber(subscriber)
        .await;
        server.abort();
        let logs = logs.contents();
        let expected = match failed_method {
            "initialize" => "MCP upstream initialize request failed",
            "notifications/initialized" => "MCP upstream initialized notification failed",
            "tools/list" => "MCP upstream request failed",
            _ => "MCP upstream session delete failed",
        };
        assert!(
            logs.contains(expected),
            "the intended sink must run: {logs}"
        );
        assert!(
            logs.contains(&format!("{origin}/redacted")),
            "retain safe origin: {logs}"
        );
        for output in [&logs, &details] {
            assert!(
                !output.contains(token) && !output.contains(&upstream),
                "{failed_method}: {output}"
            );
        }
    }
}

/// Session IDs are bearer-like: the configured downstream and upstream session
/// header names join the route's credential-header registry, so redaction and
/// secondary egress (`request_mirror`) withhold them under any custom name.
#[test]
fn session_header_names_are_registered_as_credential_headers() {
    let mut config = aggregate_config("http://127.0.0.1:9/mcp");
    config["sessions"] = json!({
        "initialize_upstreams": "passthrough",
        "downstream_session_header": "X-Client-Session",
        "upstream_session_header": "x-proof"
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    assert_eq!(
        plugin.request_headers_to_redact(),
        &["x-client-session".to_string(), "x-proof".to_string()]
    );
}

// ---------------------------------------------------------------------------
// Production-launch review hardening
// ---------------------------------------------------------------------------

/// A mock MCP upstream answering every POST with `tools` as its tool list.
async fn start_mcp_tools_server(tools: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": { "tools": tools }
        })))
        .mount(&server)
        .await;
    server
}

/// A tools-only aggregate gateway that never initializes its upstream and
/// admits every discovered tool, so only schema admission can hide one.
fn passthrough_tools_config(upstream_url: &str) -> Value {
    json!({
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "on_new_tool": "allow"
        },
        "policy": { "default_action": "allow" },
        "servers": {
            "github": { "upstream_url": upstream_url, "namespace": "github" }
        }
    })
}

async fn session_request(
    plugin: &Arc<dyn Plugin>,
    session_id: &str,
    body: Value,
) -> (
    PluginResult,
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let (mut ctx, mut headers) = mcp_ctx(body);
    headers.insert("mcp-session-id".to_string(), session_id.to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx, headers)
}

async fn session_list(
    plugin: &Arc<dyn Plugin>,
    session_id: &str,
    list_method: &str,
    request_id: i64,
) -> Value {
    let (result, _, _) = session_request(
        plugin,
        session_id,
        json!({ "jsonrpc": "2.0", "id": request_id, "method": list_method, "params": {} }),
    )
    .await;
    let (status, body, _) = reject_json(result);
    assert_eq!(status, 200, "{list_method}: {body}");
    body
}

fn create_pr_tools_call(request_id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": { "name": "github.create_pr", "arguments": { "repo": "payments-api" } }
    })
}

/// mcp_gateway-SOL-1: an upstream-supplied `inputSchema` reaches the recursive
/// `jsonschema` compiler on the request worker, so it must pass the same
/// bounded depth / node / local-`$ref` walk audit as `outputSchema` — whether
/// or not argument validation is enforced. Only the hostile tool is omitted;
/// its healthy sibling stays listed and callable.
#[tokio::test]
async fn hostile_discovered_input_schemas_are_refused_and_healthy_siblings_stay_usable() {
    for validate_tool_arguments in [true, false] {
        let server = start_mcp_tools_server(json!([
            {
                "name": "healthy",
                "inputSchema": {
                    "type": "object",
                    "properties": { "repo": { "type": "string" } }
                }
            },
            { "name": "ref_chain", "inputSchema": ref_chain_output_schema(512) },
            {
                "name": "previsited_ref_chain",
                "inputSchema": previsited_ref_chain_output_schema(512)
            },
            { "name": "too_deep", "inputSchema": deeply_nested_output_schema(40) },
            { "name": "too_wide", "inputSchema": node_budget_output_schema(10_100) },
            {
                "name": "external_ref",
                "inputSchema": { "$ref": "https://example.invalid/schemas/input.json" }
            },
            {
                "name": "dependencies_chain",
                "inputSchema": dependencies_ref_chain_input_schema(512)
            },
            {
                "name": "additional_items_chain",
                "inputSchema": additional_items_ref_chain_input_schema(512)
            }
        ]))
        .await;
        let mut config = passthrough_tools_config(&format!("{}/mcp", server.uri()));
        config["validation"] = json!({ "validate_tool_arguments": validate_tool_arguments });
        let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
        let session_id = initialize(&plugin).await;
        assert_eq!(
            aggregate_tool_names(&plugin, &session_id, 960).await,
            vec!["github.healthy"],
            "validate_tool_arguments={validate_tool_arguments}: every over-budget inputSchema is refused at catalog admission"
        );
        let (result, _, _) = session_request(
            &plugin,
            &session_id,
            json!({
                "jsonrpc": "2.0",
                "id": 961,
                "method": "tools/call",
                "params": { "name": "github.healthy", "arguments": { "repo": "x" } }
            }),
        )
        .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "validate_tool_arguments={validate_tool_arguments}: the healthy sibling stays callable: {result:?}"
        );
    }
}

/// A draft-07 `inputSchema` whose only reference chain lives inside
/// schema-valued `dependencies` entries — no root `$ref` — so only an audit
/// that descends into `dependencies` reaches it.
fn dependencies_ref_chain_input_schema(links: usize) -> Value {
    let mut dependencies = serde_json::Map::new();
    for index in 0..links {
        dependencies.insert(
            format!("d{index:04}"),
            json!({ "$ref": format!("#/dependencies/d{:04}", index + 1) }),
        );
    }
    dependencies.insert(format!("d{links:04}"), json!({ "type": "object" }));
    json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "dependencies": Value::Object(dependencies)
    })
}

/// A draft-07 `inputSchema` whose reference chain is reachable only through
/// `additionalItems` (the chain itself sits under an unknown keyword).
fn additional_items_ref_chain_input_schema(links: usize) -> Value {
    let mut chain = serde_json::Map::new();
    for index in 0..links {
        chain.insert(
            format!("d{index:04}"),
            json!({ "$ref": format!("#/x-chain/d{:04}", index + 1) }),
        );
    }
    chain.insert(format!("d{links:04}"), json!({ "type": "string" }));
    json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "list": {
                "type": "array",
                "items": [{ "type": "string" }],
                "additionalItems": { "$ref": "#/x-chain/d0000" }
            }
        },
        "x-chain": Value::Object(chain)
    })
}

/// A local recursive `inputSchema` that makes progress is still admitted.
#[tokio::test]
async fn recursive_local_ref_input_schema_is_still_admitted() {
    let server = start_mcp_tools_server(json!([
        { "name": "tree", "inputSchema": recursive_local_ref_output_schema() }
    ]))
    .await;
    let plugin = create_plugin(
        "mcp_gateway",
        &passthrough_tools_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 962).await,
        vec!["github.tree"]
    );
}

/// mcp_gateway-SOL-2: two enabled aggregate instances on disjoint endpoints
/// are both invoked for every buffered request body. The instance that did not
/// admit the request must neither consume the owner's rewrite marker nor clear
/// the private public→upstream tool mapping, in either chain order, so the
/// governor's final recheck still decides under the public policy name.
#[tokio::test]
async fn disjoint_sibling_gateway_never_consumes_the_owners_trusted_tool_rewrite() {
    for owner_first in [true, false] {
        let server = start_mcp_catalog_server().await;
        let upstream = format!("{}/mcp", server.uri());
        let owner = create_plugin("mcp_gateway", &aggregate_config(&upstream))
            .unwrap()
            .unwrap();
        let mut sibling_config = aggregate_config(&upstream);
        sibling_config["endpoint"]["path"] = json!("/other");
        let sibling = create_plugin("mcp_gateway", &sibling_config)
            .unwrap()
            .unwrap();
        let governor = Arc::new(
            AiToolGovernor::new(
                &json!({
                    "default_action": "deny",
                    "tools": { "github.create_pr": { "action": "allow" } },
                    "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
                }),
                PluginHttpClient::default(),
            )
            .expect("governor with a public-name allowlist"),
        );

        let session_id = initialize(&owner).await;
        let _ = aggregate_tool_names(&owner, &session_id, 970).await;
        let public_body = create_pr_tools_call(971);
        let (mut ctx, mut headers) = mcp_ctx(public_body.clone());
        headers.insert("mcp-session-id".to_string(), session_id.clone());
        assert!(matches!(
            governor.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert!(matches!(
            owner.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        // The sibling's own before_proxy runs too: the request is outside its
        // scope, so it does not claim it.
        assert!(matches!(
            sibling.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));

        let order: [&Arc<dyn Plugin>; 2] = if owner_first {
            [&owner, &sibling]
        } else {
            [&sibling, &owner]
        };
        let mut current = serde_json::to_vec(&public_body).unwrap();
        for plugin in order {
            if let Some(rewritten) = plugin
                .transform_request_body_with_context(
                    &mut ctx,
                    &current,
                    Some("application/json"),
                    &headers,
                )
                .await
            {
                current = rewritten;
            }
        }
        let rewritten: Value = serde_json::from_slice(&current).unwrap();
        assert_eq!(
            rewritten["params"]["name"], "create_pr",
            "owner_first={owner_first}: the owner performs its own rewrite"
        );
        assert!(
            !ferrum_edge::_test_support::mcp_trusted_tool_name_rewrite_is_none_for_test(&ctx),
            "owner_first={owner_first}: the sibling must not clear the owner's trusted mapping"
        );
        assert!(
            matches!(
                governor
                    .on_final_request_body_with_context(&mut ctx, &headers, &current)
                    .await,
                PluginResult::Continue
            ),
            "owner_first={owner_first}: the governor still allows under the public policy name"
        );
    }
}

/// mcp_gateway-SOL-3: a `hide_until_configured` schema-change quarantine is an
/// instance-wide operator gate. A new session — for the same or any principal
/// — has no old catalog, so it must not see the changed tool as fresh; only a
/// configuration change (a new plugin instance) clears the quarantine.
#[tokio::test]
async fn schema_change_quarantine_survives_new_sessions_until_reconfigured() {
    let server = start_mcp_schema_change_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["discovery"]["on_schema_change"] = json!("hide_until_configured");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let first = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &first, 980).await,
        vec!["github.create_pr"],
        "the first admitted schema is the instance baseline"
    );

    // The upstream now serves a changed schema. A brand-new session has no
    // old catalog of its own, but the instance baseline still detects it.
    let second = initialize(&plugin).await;
    assert!(
        aggregate_tool_names(&plugin, &second, 981).await.is_empty(),
        "a new session must not see a schema-changed tool as new"
    );
    let (result, _, _) = session_request(&plugin, &second, create_pr_tools_call(982)).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");

    let third = initialize(&plugin).await;
    assert!(
        aggregate_tool_names(&plugin, &third, 983).await.is_empty(),
        "the quarantine stays sticky for every later session"
    );

    // A configuration change constructs a new instance, which takes the
    // current schema as its baseline.
    let reconfigured = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let fresh = initialize(&reconfigured).await;
    assert_eq!(
        aggregate_tool_names(&reconfigured, &fresh, 984).await,
        vec!["github.create_pr"]
    );
}

const UPSTREAM_KEY_ENV: &str = "FERRUM_PLUGIN_SECRET_MCP_GATEWAY_TEST_UPSTREAM_KEY";
const UPSTREAM_KEY: &str = "svc-key-6a1f";

/// A protected MCP upstream: every request must carry `x-upstream-key`;
/// anything else is refused with 401.
async fn start_mcp_header_protected_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(wiremock::matchers::header("x-upstream-key", UPSTREAM_KEY))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "upstream",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "protected", "version": "1" },
                        "tools": [{
                            "name": "create_pr",
                            "inputSchema": {
                                "type": "object",
                                "required": ["repo"],
                                "properties": { "repo": { "type": "string" } }
                            }
                        }]
                    }
                })),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .and(wiremock::matchers::header("x-upstream-key", UPSTREAM_KEY))
        .respond_with(ResponseTemplate::new(200))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(path("/mcp"))
        .respond_with(ResponseTemplate::new(401))
        .with_priority(10)
        .mount(&server)
        .await;
    server
}

/// mcp_gateway-SOL-4 / mcp_gateway-CLAUDE-3 and mcp_gateway-CLAUDE-1:
/// `servers.*.headers` (here from a `${FERRUM_PLUGIN_SECRET_<NAME>}`
/// reference) authenticate every gateway-originated request — `initialize`,
/// `notifications/initialized`, `tools/list`, and the session `DELETE` — and
/// replace any client copy on routed calls, while the client's own
/// credentials (and the route's credential-header registry) do not follow an
/// aggregate-routed call to the tool-selected upstream by default.
#[tokio::test]
async fn configured_server_headers_authenticate_every_upstream_request_and_client_credentials_stay_home()
 {
    let server = start_mcp_header_protected_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["servers"]["github"]["headers"] =
        json!({ "X-Upstream-Key": format!("${{{UPSTREAM_KEY_ENV}}}") });
    // The reference resolves at construction only, so the shared environment
    // lock is held exactly for construction and released (restoring every
    // `FERRUM_*` variable) before any await.
    let plugin = {
        let env = EnvGuard::new(&[]);
        env.set(UPSTREAM_KEY_ENV, UPSTREAM_KEY);
        create_plugin("mcp_gateway", &config).unwrap().unwrap()
    };
    assert!(
        plugin
            .request_headers_to_redact()
            .iter()
            .any(|name| name == "x-upstream-key"),
        "configured upstream header names join the credential-header registry"
    );

    let session_id = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 990).await,
        vec!["github.create_pr"],
        "initialize, the initialized notification, and tools/list all reach the protected upstream"
    );

    let (mut ctx, mut headers) = mcp_ctx(create_pr_tools_call(991));
    ferrum_edge::_test_support::set_request_headers_to_redact_for_test(
        &mut ctx,
        vec!["x-api-key".to_string()],
    );
    for (name, value) in [
        ("mcp-session-id", session_id.as_str()),
        ("authorization", "Bearer client-token"),
        ("Cookie", "sid=client"),
        ("proxy-authorization", "Basic Y2xpZW50"),
        ("x-api-key", "client-api-key"),
        ("X-Upstream-Key", "client-forged"),
        // The spellings a CGI-style upstream reads as the same fields.
        ("proxy_authorization", "Basic Y2xpZW50"),
        ("x_api_key", "client-api-key"),
        ("x_upstream_key", "client-forged"),
        ("mcp_session_id", "client-session"),
        ("x-trace-tag", "kept"),
        ("x_trace_tag", "kept"),
    ] {
        headers.insert(name.to_string(), value.to_string());
    }
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    for credential in [
        "authorization",
        "cookie",
        "proxy-authorization",
        "proxy_authorization",
        "x-api-key",
        "x_api_key",
        "x_upstream_key",
        "mcp_session_id",
    ] {
        assert!(
            !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case(credential)),
            "{credential} must not follow an aggregate-routed call upstream: {headers:?}"
        );
    }
    let upstream_keys: Vec<&String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-upstream-key"))
        .map(|(_, value)| value)
        .collect();
    assert_eq!(
        upstream_keys,
        vec![UPSTREAM_KEY],
        "the configured value replaces every client spelling"
    );
    assert_eq!(headers.get("x-trace-tag").map(String::as_str), Some("kept"));
    assert_eq!(headers.get("x_trace_tag").map(String::as_str), Some("kept"));

    let mut delete_ctx = create_test_context();
    delete_ctx.method = "DELETE".to_string();
    delete_ctx.path = "/mcp".to_string();
    let mut delete_headers = HashMap::from([("mcp-session-id".to_string(), session_id)]);
    let (status, _, _) = reject_json(
        plugin
            .before_proxy(&mut delete_ctx, &mut delete_headers)
            .await,
    );
    assert_eq!(status, 200);

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .any(|request| request.method.as_str() == "DELETE"),
        "the session DELETE reaches the protected upstream"
    );
    for request in &requests {
        assert_eq!(
            request
                .headers
                .get("x-upstream-key")
                .and_then(|value| value.to_str().ok()),
            Some(UPSTREAM_KEY),
            "every gateway-originated request carries the configured header: {} {}",
            request.method,
            request.url
        );
    }
}

/// mcp_gateway-CLAUDE-1: `forward_client_credentials: true` is the explicit
/// per-server opt-in for end-user token propagation to a same-trust upstream;
/// configured headers still apply.
#[tokio::test]
async fn forward_client_credentials_opt_in_keeps_client_credentials() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["servers"]["github"]["forward_client_credentials"] = json!(true);
    config["servers"]["github"]["headers"] = json!({ "x-upstream-key": "literal-value" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 995).await;

    let (mut ctx, mut headers) = mcp_ctx(create_pr_tools_call(996));
    headers.insert("mcp-session-id".to_string(), session_id);
    headers.insert(
        "authorization".to_string(),
        "Bearer end-user-token".to_string(),
    );
    headers.insert("cookie".to_string(), "sid=end-user".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer end-user-token")
    );
    assert_eq!(
        headers.get("cookie").map(String::as_str),
        Some("sid=end-user")
    );
    assert_eq!(
        headers.get("x-upstream-key").map(String::as_str),
        Some("literal-value")
    );
}

/// `servers.*.headers` admission: gateway-owned names, session headers,
/// case-insensitive duplicates, invalid values, references outside the
/// plugin-secret namespace, and unset references are refused at load, and no
/// diagnostic echoes a configured value.
#[test]
fn server_header_admission_refuses_gateway_owned_names_and_unsafe_values() {
    let rejected = |headers: Value| -> String {
        let mut config = aggregate_config("http://127.0.0.1:9/mcp");
        config["servers"]["github"]["headers"] = headers;
        match create_plugin("mcp_gateway", &config) {
            Err(error) => error,
            Ok(_) => panic!("server headers must be rejected: {config}"),
        }
    };
    for name in [
        "Content-Type",
        "accept",
        "Host",
        "connection",
        "Transfer-Encoding",
        "Proxy-Authorization",
        "mcp-protocol-version",
        "Last-Event-ID",
        "x-ferrum-hops",
        "X-Forwarded-For",
        "forwarded",
        "x-consumer-id",
        "Mcp-Session-Id",
        "mcp_session_id",
    ] {
        let error = rejected(json!({ (name): "MCP_HEADER_VALUE_SECRET" }));
        assert!(
            !error.contains("MCP_HEADER_VALUE_SECRET"),
            "{name}: {error}"
        );
    }
    let error = rejected(json!({ "x-key": "a", "X-Key": "b" }));
    assert!(error.contains("more than once"), "{error}");
    let error = rejected(json!({ "x-key": "a", "x_key": "b" }));
    assert!(error.contains("more than once"), "{error}");
    let error = rejected(json!({ "x-key": "line\r\nbreak" }));
    assert!(error.contains("not a valid HTTP header value"), "{error}");
    let error = rejected(json!({ "x-key": "" }));
    assert!(error.contains("must not be empty"), "{error}");
    let error = rejected(json!({ "x-key": 7 }));
    assert!(error.contains("must be strings"), "{error}");
    let error = rejected(json!({ "bad header": "value" }));
    assert!(error.contains("valid HTTP header names"), "{error}");
    let error = rejected(json!({ "authorization": "${FERRUM_ADMIN_JWT_SECRET}" }));
    assert!(error.contains("FERRUM_PLUGIN_SECRET_"), "{error}");
    let error = rejected(json!({
        "authorization": "${FERRUM_PLUGIN_SECRET_MCP_GATEWAY_TEST_NEVER_SET}"
    }));
    assert!(error.contains("is not set"), "{error}");
    assert!(!error.contains("NEVER_SET"), "{error}");

    // Per-server header and credential settings are inert on an OpenAPI
    // bridge server, which calls this proxy's own backend.
    for (field, value) in [
        ("headers", json!({ "x-key": "v" })),
        ("forward_client_credentials", json!(true)),
    ] {
        let error = bridge_config_error(|config| {
            config["servers"]["petstore"][field] = value;
        });
        assert!(
            error.contains("requires `upstream_url`"),
            "{field}: {error}"
        );
    }

    // Transparent mode forwards the client's request unchanged, so the
    // credential opt-in has nothing to opt into.
    let mut transparent = transparent_config("http://127.0.0.1:9/mcp");
    transparent["servers"]["github"]["forward_client_credentials"] = json!(false);
    assert!(create_plugin("mcp_gateway", &transparent).is_err());
}

/// mcp_gateway-CLAUDE-2: prompts, resources, and resource templates are
/// policy-gated like tools. With no family entry they inherit
/// `policy.default_action`, so a deny-by-default gateway neither lists nor
/// routes them; explicit `policy.prompts` / `policy.resources` entries (a
/// resource keyed by public URI, a template by public URI template) open them,
/// and a denied resource cannot be reached through an allowed template under
/// an alternate public spelling.
#[tokio::test]
async fn prompt_and_resource_policy_gates_listing_and_routing() {
    let server = start_mcp_catalog_server().await;
    let upstream = format!("{}/mcp", server.uri());

    // Discover the public identities with both families open.
    let open = create_plugin("mcp_gateway", &aggregate_config(&upstream))
        .unwrap()
        .unwrap();
    let open_session = initialize(&open).await;
    let resources = session_list(&open, &open_session, "resources/list", 1001).await;
    let readme = resources["result"]["resources"][0]["uri"]
        .as_str()
        .expect("README is listed")
        .to_string();
    let templates = session_list(&open, &open_session, "resources/templates/list", 1002).await;
    let template = templates["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .expect("the project template is listed")
        .to_string();
    let generated = template.replace("{path}", "notes.txt");

    let deny_tools_only = json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } }
    });

    // Deny by default: nothing listed, nothing routed, tools unaffected.
    let mut closed_config = aggregate_config(&upstream);
    closed_config["policy"] = deny_tools_only.clone();
    let closed = create_plugin("mcp_gateway", &closed_config)
        .unwrap()
        .unwrap();
    let session = initialize(&closed).await;
    assert_eq!(
        session_list(&closed, &session, "prompts/list", 1003).await["result"]["prompts"],
        json!([])
    );
    assert_eq!(
        session_list(&closed, &session, "resources/list", 1004).await["result"]["resources"],
        json!([])
    );
    assert_eq!(
        session_list(&closed, &session, "resources/templates/list", 1005).await["result"]["resourceTemplates"],
        json!([])
    );
    for (request, case) in [
        (prompt_get(1006), "prompts/get"),
        (
            resource_read(1007, readme.as_str()),
            "resources/read of an exact resource",
        ),
        (
            resource_read(1008, generated.as_str()),
            "resources/read through a template",
        ),
    ] {
        let (result, ctx, _) = session_request(&closed, &session, request).await;
        let (_, body, _) = reject_json(result);
        assert_eq!(body["error"]["code"], json!(-32001), "{case}: {body}");
        assert!(ctx.route_override_backend_host.is_none(), "{case}");
    }
    assert_eq!(
        aggregate_tool_names(&closed, &session, 1009).await,
        vec!["github.create_pr"]
    );

    // Explicit entries open exactly what they name.
    let mut allowed_config = aggregate_config(&upstream);
    let mut policy = deny_tools_only.clone();
    policy["prompts"] = json!({ "github.code_review": { "action": "allow" } });
    policy["resources"] = json!({
        (readme.clone()): { "action": "allow" },
        (template.clone()): { "action": "allow" }
    });
    allowed_config["policy"] = policy;
    let allowed = create_plugin("mcp_gateway", &allowed_config)
        .unwrap()
        .unwrap();
    let session = initialize(&allowed).await;
    assert_eq!(
        sorted_prompt_names(&session_list(&allowed, &session, "prompts/list", 1010).await),
        vec!["github.code_review"]
    );
    assert_eq!(
        sorted_resource_uris(&session_list(&allowed, &session, "resources/list", 1011).await),
        vec![readme.clone()]
    );
    assert_eq!(
        session_list(&allowed, &session, "resources/templates/list", 1012).await["result"]["resourceTemplates"]
            [0]["uriTemplate"],
        json!(template)
    );
    for (request, case) in [
        (prompt_get(1013), "prompts/get"),
        (resource_read(1014, readme.as_str()), "exact resource"),
        (
            resource_read(1015, generated.as_str()),
            "template-generated resource",
        ),
    ] {
        let (result, _, _) = session_request(&allowed, &session, request).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{case}: {result:?}"
        );
    }

    // Deny wins across bindings of one upstream URI: README is denied while
    // its template is allowed, so an alternate public spelling that routes
    // through the template is still refused.
    let mut mixed_config = aggregate_config(&upstream);
    let mut policy = deny_tools_only;
    policy["resources"] = json!({
        (readme.clone()): { "action": "deny" },
        (template.clone()): { "action": "allow" }
    });
    mixed_config["policy"] = policy;
    let mixed = create_plugin("mcp_gateway", &mixed_config)
        .unwrap()
        .unwrap();
    let session = initialize(&mixed).await;
    let _ = session_list(&mixed, &session, "resources/list", 1016).await;
    let _ = session_list(&mixed, &session, "resources/templates/list", 1017).await;
    let alternate = template.replace("{path}", "README.md");
    for (uri, case) in [
        (readme.as_str(), "canonical"),
        (alternate.as_str(), "template spelling"),
    ] {
        let (result, _, _) = session_request(&mixed, &session, resource_read(1018, uri)).await;
        let (_, body, _) = reject_json(result);
        assert_eq!(body["error"]["code"], json!(-32001), "{case}: {body}");
    }
    let (result, _, _) =
        session_request(&mixed, &session, resource_read(1019, generated.as_str())).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
}

#[test]
fn prompt_and_resource_policy_admission() {
    let rejected = |policy: Value| {
        let mut config = aggregate_config("http://127.0.0.1:9/mcp");
        config["policy"] = policy;
        create_plugin("mcp_gateway", &config).is_err()
    };
    assert!(rejected(
        json!({ "prompts": { "github.p": { "action": "hide_from_discovery" } } })
    ));
    assert!(rejected(json!({ "prompts": { "github.p": {} } })));
    assert!(rejected(
        json!({ "prompts": { "github.p": { "action": "allow", "bogus": 1 } } })
    ));
    assert!(rejected(
        json!({ "resources": { "mcp://github/x": "allow" } })
    ));
    assert!(rejected(json!({ "resources": [] })));
    assert!(rejected(
        json!({ "default_prompt_action": "hide_from_discovery" })
    ));
    assert!(rejected(json!({ "default_resource_action": true })));
    assert!(!rejected(json!({
        "default_action": "deny",
        "default_prompt_action": "allow",
        "default_resource_action": "deny",
        "prompts": { "github.p": { "action": "deny" } },
        "resources": { "mcp://github/x": { "action": "allow" } }
    })));

    // Transparent mode has no mediated catalog to apply them to.
    for (field, value) in [
        ("prompts", json!({})),
        ("resources", json!({})),
        ("default_prompt_action", json!("allow")),
        ("default_resource_action", json!("deny")),
    ] {
        let mut config = transparent_config("http://127.0.0.1:9/mcp");
        config["policy"] = json!({ (field): value });
        assert!(create_plugin("mcp_gateway", &config).is_err(), "{field}");
    }
}

/// Answers only once `expected` requests sharing `arrivals` have arrived (or
/// after a generous deadline), recording each response that saw them overlap.
/// Each mock server runs on its own thread, so blocking here holds only that
/// server's single in-flight request.
struct RendezvousResponder {
    arrivals: Arc<AtomicUsize>,
    overlapped: Arc<AtomicUsize>,
    expected: usize,
    body: Value,
}

impl wiremock::Respond for RendezvousResponder {
    fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
        self.arrivals.fetch_add(1, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while self.arrivals.load(Ordering::SeqCst) < self.expected
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if self.arrivals.load(Ordering::SeqCst) >= self.expected {
            self.overlapped.fetch_add(1, Ordering::SeqCst);
        }
        ResponseTemplate::new(200).set_body_json(self.body.clone())
    }
}

/// Two mock upstreams whose `list_method` answers rendezvous with each other.
async fn start_rendezvous_servers(
    list_method: &str,
    bodies: [Value; 2],
    overlapped: &Arc<AtomicUsize>,
) -> [MockServer; 2] {
    let arrivals = Arc::new(AtomicUsize::new(0));
    let mut servers = Vec::with_capacity(2);
    for body in bodies {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .and(body_partial_json(json!({ "method": list_method })))
            .respond_with(RendezvousResponder {
                arrivals: Arc::clone(&arrivals),
                overlapped: Arc::clone(overlapped),
                expected: 2,
                body,
            })
            .mount(&server)
            .await;
        servers.push(server);
    }
    servers
        .try_into()
        .unwrap_or_else(|_| panic!("two rendezvous servers"))
}

/// mcp_gateway-CLAUDE-5: one catalog refresh lists different servers
/// concurrently: both upstream `tools/list` requests are in flight together.
#[tokio::test]
async fn catalog_refresh_lists_servers_concurrently() {
    let overlapped = Arc::new(AtomicUsize::new(0));
    let tools = |name: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": "tools",
            "result": { "tools": [{ "name": name, "inputSchema": { "type": "object" } }] }
        })
    };
    let [github, flaky] = start_rendezvous_servers(
        "tools/list",
        [tools("create_pr"), tools("ping")],
        &overlapped,
    )
    .await;
    let plugin = create_plugin(
        "mcp_gateway",
        &multi_server_tools_config(
            &format!("{}/mcp", github.uri()),
            &format!("{}/mcp", flaky.uri()),
        ),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let mut names = aggregate_tool_names(&plugin, &session_id, 1020).await;
    names.sort();
    assert_eq!(names, vec!["flaky.ping", "github.create_pr"]);
    assert_eq!(
        overlapped.load(Ordering::SeqCst),
        2,
        "both upstream tools/list requests must be in flight at once"
    );
}

/// PR6819-SOL-11: all-server resource-template discovery fans out the same way.
#[tokio::test]
async fn resource_template_refresh_lists_servers_concurrently() {
    let overlapped = Arc::new(AtomicUsize::new(0));
    let templates = |template: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": "templates",
            "result": { "resourceTemplates": [{ "uriTemplate": template, "name": template }] }
        })
    };
    let [one, two] = start_rendezvous_servers(
        "resources/templates/list",
        [
            templates("file:///one/{path}"),
            templates("file:///two/{path}"),
        ],
        &overlapped,
    )
    .await;
    let config = json!({
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_tools": false,
            "aggregate_prompts": false,
            "aggregate_resources": true
        },
        "policy": { "default_action": "allow" },
        "servers": {
            "one": {
                "upstream_url": format!("{}/mcp", one.uri()),
                "namespace": "one",
                "expose_tools": false,
                "expose_resources": true
            },
            "two": {
                "upstream_url": format!("{}/mcp", two.uri()),
                "namespace": "two",
                "expose_tools": false,
                "expose_resources": true
            }
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let body = session_list(&plugin, &session_id, "resources/templates/list", 1021).await;
    assert_eq!(
        body["result"]["resourceTemplates"].as_array().map(Vec::len),
        Some(2),
        "{body}"
    );
    assert_eq!(
        overlapped.load(Ordering::SeqCst),
        2,
        "both upstream resources/templates/list requests must be in flight at once"
    );
}

/// mcp_gateway-CLAUDE-7: an expired session is reclaimed at rest by the
/// instance's background reaper — with its upstream session `DELETE`d — even
/// when no request ever presents that session again and no new `initialize`
/// arrives.
#[tokio::test]
async fn expired_sessions_are_reaped_at_rest_and_upstream_sessions_deleted() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "session_ttl_seconds": 1 });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    // The reaper starts with the installed generation, never at construction.
    plugin.commit_background_tasks();
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1030).await;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    loop {
        let requests = server.received_requests().await.unwrap();
        if let Some(delete) = requests
            .iter()
            .find(|request| request.method.as_str() == "DELETE")
        {
            assert_eq!(
                delete
                    .headers
                    .get("mcp-session-id")
                    .and_then(|value| value.to_str().ok()),
                Some("upstream-session")
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the reaper must reclaim the expired session and delete its upstream session"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    drop(plugin);
}

/// mcp_gateway-CLAUDE-10: an aggregate `DELETE` without a session header
/// terminates nothing, so it answers the POST path's HTTP 400 instead of a
/// success, and leaves every live session alone.
#[tokio::test]
async fn aggregate_delete_without_session_header_returns_400() {
    let server = start_mcp_catalog_server().await;
    let plugin = create_plugin(
        "mcp_gateway",
        &aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;

    let mut ctx = create_test_context();
    ctx.method = "DELETE".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::new();
    let (status, body, _) = reject_json(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], json!(-32600));
    assert_eq!(
        ctx.metadata.get("mcp.route_decision").map(String::as_str),
        Some("deny")
    );
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 1040).await,
        vec!["github.create_pr"],
        "the live session is untouched"
    );
}

/// PR6819-SOL-2: an aggregate-routed call commits an empty backend query, so
/// neither a client query credential nor a later query transform reaches the
/// tool-selected upstream; `forward_client_credentials: true` keeps the
/// ordinary query funnel.
#[tokio::test]
async fn aggregate_routed_calls_commit_an_empty_upstream_query_unless_forwarding_is_opted_in() {
    for forward in [false, true] {
        let server = start_mcp_catalog_server().await;
        let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
        if forward {
            config["servers"]["github"]["forward_client_credentials"] = json!(true);
        }
        let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
        let session_id = initialize(&plugin).await;
        let _ = aggregate_tool_names(&plugin, &session_id, 1050).await;

        let (mut ctx, mut headers) = mcp_ctx(create_pr_tools_call(1051));
        ctx.set_raw_query_string("api_key=client-ferrum-key&trace=1".to_string());
        headers.insert("mcp-session-id".to_string(), session_id);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        // A later generic query rule appends a normal-backend secret.
        ctx.publish_transformed_query(
            "api_key=client-ferrum-key&trace=1&backend_secret=normal".to_string(),
            HashMap::new(),
        );
        let query = ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx);
        if forward {
            assert_eq!(
                query, "api_key=client-ferrum-key&trace=1&backend_secret=normal",
                "the opt-in leaves the ordinary query funnel in charge"
            );
        } else {
            assert_eq!(query, "", "no client or later query reaches the upstream");
        }
    }
}

/// PR6819-SOL-3: the selected server's credential boundary is re-asserted over
/// the FINAL backend header map: a later generic header rule (or a
/// finalized-egress overlay) can neither replace the server's configured
/// credential nor reintroduce client credentials, while unrelated headers and
/// the mediated upstream session survive.
#[tokio::test]
async fn final_backend_header_policy_reasserts_the_selected_servers_credential_boundary() {
    let server = start_mcp_catalog_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["servers"]["github"]["headers"] = json!({ "Authorization": "Bearer github-service" });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    assert!(plugin.enforces_final_backend_header_policy());
    let session_id = initialize(&plugin).await;
    let _ = aggregate_tool_names(&plugin, &session_id, 1060).await;

    let (mut ctx, mut headers) = mcp_ctx(create_pr_tools_call(1061));
    ferrum_edge::_test_support::set_request_headers_to_redact_for_test(
        &mut ctx,
        vec!["x-api-key".to_string()],
    );
    headers.insert("mcp-session-id".to_string(), session_id);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let upstream_session = headers.get("mcp-session-id").cloned();
    assert!(upstream_session.is_some());

    headers.insert(
        "Authorization".to_string(),
        "Bearer normal-backend".to_string(),
    );
    headers.insert("cookie".to_string(), "sid=client".to_string());
    headers.insert("x-api-key".to_string(), "client-key".to_string());
    headers.insert("x-trace-tag".to_string(), "kept".to_string());
    for _ in 0..2 {
        plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
        let authorization: Vec<&String> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value)
            .collect();
        assert_eq!(authorization, vec!["Bearer github-service"]);
        assert!(!headers.contains_key("cookie"), "{headers:?}");
        assert!(!headers.contains_key("x-api-key"), "{headers:?}");
        assert_eq!(headers.get("x-trace-tag").map(String::as_str), Some("kept"));
        assert_eq!(headers.get("mcp-session-id"), upstream_session.as_ref());
    }
}

/// PR6819-SOL-4: a quarantine detected by one session stops the tool in every
/// session that already cached it — on `tools/list`, on `tools/call`, and in
/// the final request-body hook of a call admitted before the drift was seen.
#[tokio::test]
async fn schema_change_quarantine_stops_already_cached_sessions_and_admitted_calls() {
    let server = start_mcp_schema_change_server().await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({"initialize_upstreams": "passthrough"});
    config["discovery"]["aggregate_resources"] = json!(false);
    config["discovery"]["aggregate_prompts"] = json!(false);
    config["discovery"]["cache_ttl_seconds"] = json!(300);
    config["discovery"]["on_new_tool"] = json!("allow");
    config["discovery"]["on_schema_change"] = json!("hide_until_configured");
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config["policy"] = json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } }
    });
    config["validation"] = json!({ "validate_tool_arguments": false });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();

    let first = initialize(&plugin).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &first, 1070).await,
        vec!["github.create_pr"]
    );
    // Admitted in the first session before any drift is known.
    let public_body = create_pr_tools_call(1071);
    let (mut admitted, mut admitted_headers) = mcp_ctx(public_body.clone());
    admitted_headers.insert("mcp-session-id".to_string(), first.clone());
    assert!(matches!(
        plugin
            .before_proxy(&mut admitted, &mut admitted_headers)
            .await,
        PluginResult::Continue
    ));
    let original = serde_json::to_vec(&public_body).unwrap();
    let final_body = plugin
        .transform_request_body_with_context(
            &mut admitted,
            &original,
            Some("application/json"),
            &admitted_headers,
        )
        .await
        .unwrap_or(original);

    // Another session observes the changed schema and quarantines the tool.
    let second = initialize(&plugin).await;
    assert!(
        aggregate_tool_names(&plugin, &second, 1072)
            .await
            .is_empty()
    );

    // The first session's catalog is still fresh, but the tool is stopped.
    assert!(
        aggregate_tool_names(&plugin, &first, 1073).await.is_empty(),
        "a still-fresh cached catalog must not keep listing a quarantined tool"
    );
    let (result, _, _) = session_request(&plugin, &first, create_pr_tools_call(1074)).await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
    let (_, body, _) = reject_json(
        plugin
            .on_final_request_body_with_context(&mut admitted, &admitted_headers, &final_body)
            .await,
    );
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
}

/// PR6819-SOL-5: collision candidates that are never published do not consume
/// the bounded schema-baseline table, so a later healthy tool is admitted.
#[tokio::test]
async fn discarded_collision_candidates_do_not_consume_the_schema_baseline_budget() {
    let generation = Arc::new(AtomicUsize::new(0));
    let one = MockServer::start().await;
    let one_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            let refresh_generation = one_generation.load(Ordering::SeqCst);
            let name = if refresh_generation < 3 {
                format!("b.collision_{refresh_generation}")
            } else {
                "safe".to_string()
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "one-tools",
                "result": {"tools": [{"name": name, "inputSchema": {"type": "object"}}]}
            }))
        })
        .mount(&one)
        .await;
    let two = MockServer::start().await;
    let two_generation = Arc::clone(&generation);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(move |_: &wiremock::Request| {
            let refresh_generation = two_generation.load(Ordering::SeqCst);
            let tools = if refresh_generation < 3 {
                json!([{
                    "name": format!("collision_{refresh_generation}"),
                    "inputSchema": {"type": "object"}
                }])
            } else {
                json!([])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "two-tools",
                "result": {"tools": tools}
            }))
        })
        .mount(&two)
        .await;
    let config = json!({
        "mode": "aggregate_router",
        "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
        "sessions": {"initialize_upstreams": "passthrough"},
        "discovery": {
            "aggregate_resources": false,
            "aggregate_prompts": false,
            "cache_ttl_seconds": 1,
            "on_new_tool": "allow",
            "on_schema_change": "hide_until_configured"
        },
        "policy": {"default_action": "allow"},
        "validation": {"max_catalog_items_per_list": 1},
        "servers": {
            "one": {"upstream_url": format!("{}/mcp", one.uri()), "namespace": "a"},
            "two": {"upstream_url": format!("{}/mcp", two.uri()), "namespace": "a.b"}
        }
    });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    // Two baseline slots (two servers x one item); three distinct colliding
    // names are discarded first.
    for (request_id, refresh_generation) in [(1080, 0), (1081, 1), (1082, 2)] {
        if refresh_generation != 0 {
            generation.store(refresh_generation, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        }
        assert!(
            aggregate_tool_names(&plugin, &session_id, request_id)
                .await
                .is_empty()
        );
    }
    generation.store(3, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        aggregate_tool_names(&plugin, &session_id, 1083).await,
        vec!["a.safe"]
    );
}

/// PR6819-SOL-6: with resources allowed by default, an explicitly denied
/// template also covers the exact resources it matches: neither the template
/// spelling nor the exact resource's own URI reads it, and the exact resource
/// is not listed.
#[tokio::test]
async fn denied_template_covers_exact_resources_allowed_only_by_default() {
    let server = start_mcp_catalog_server().await;
    let upstream = format!("{}/mcp", server.uri());
    let open = create_plugin("mcp_gateway", &aggregate_config(&upstream))
        .unwrap()
        .unwrap();
    let open_session = initialize(&open).await;
    let readme =
        session_list(&open, &open_session, "resources/list", 1090).await["result"]["resources"][0]
            ["uri"]
            .as_str()
            .expect("README is listed")
            .to_string();
    let template = session_list(&open, &open_session, "resources/templates/list", 1091).await
        ["result"]["resourceTemplates"][0]["uriTemplate"]
        .as_str()
        .expect("the project template is listed")
        .to_string();

    let mut config = aggregate_config(&upstream);
    config["policy"]["resources"] = json!({ (template.clone()): { "action": "deny" } });
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session = initialize(&plugin).await;
    assert_eq!(
        session_list(&plugin, &session, "resources/list", 1092).await["result"]["resources"],
        json!([]),
        "an exact resource a denied template covers is not listed"
    );
    for (uri, case) in [
        (readme.clone(), "exact resource URI"),
        (template.replace("{path}", "README.md"), "template spelling"),
        (template.replace("{path}", "notes.txt"), "template-only URI"),
    ] {
        let (result, ctx, _) =
            session_request(&plugin, &session, resource_read(1093, uri.as_str())).await;
        let (_, body, _) = reject_json(result);
        assert_eq!(body["error"]["code"], json!(-32001), "{case}: {body}");
        assert!(ctx.route_override_backend_host.is_none(), "{case}");
    }
}

/// PR6819-SOL-8: a slow upstream `DELETE` does not hold up the reaper: a
/// second expiry wave is still reclaimed — and its upstream session deleted —
/// while the first wave's delete is still pending.
#[tokio::test]
async fn slow_upstream_deletes_do_not_stall_later_expiry_waves() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "upstream-session")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "upstream",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "slow-delete", "version": "1" },
                        "tools": [{ "name": "create_pr", "inputSchema": { "type": "object" } }]
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "session_ttl_seconds": 1 });
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    // The reaper starts with the installed generation, never at construction.
    plugin.commit_background_tasks();

    let delete_arrivals = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "DELETE")
            .count()
    };
    for (wave, request_id) in [(1, 1100), (2, 1101)] {
        let session_id = initialize(&plugin).await;
        let _ = aggregate_tool_names(&plugin, &session_id, request_id).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while delete_arrivals().await < wave {
            assert!(
                std::time::Instant::now() < deadline,
                "wave {wave}: the reaper must reclaim the expired session and send its upstream DELETE promptly"
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
}

/// PR6819-SOL-9: when the reaper removes a session while its upstream
/// `initialize` is still in flight, the late successful result is not orphaned
/// upstream: the gateway deletes that upstream session exactly once.
#[tokio::test]
async fn late_upstream_initialize_after_session_expiry_is_deleted() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "late-upstream-session")
                .set_delay(std::time::Duration::from_millis(3500))
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "late-init", "version": "1" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let mut config = aggregate_config(&format!("{}/mcp", server.uri()));
    config["sessions"] = json!({ "session_ttl_seconds": 1 });
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    // The reaper starts with the installed generation, never at construction.
    plugin.commit_background_tasks();
    let session_id = initialize(&plugin).await;

    // The first tools/list waits on the slow upstream initialize; the reaper
    // removes the idle session meanwhile, so the list cannot succeed.
    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        json!({ "jsonrpc": "2.0", "id": 1110, "method": "tools/list", "params": {} }),
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }), "{result:?}");
    // Removal witness: had the initialize commit won, the session would have
    // just been touched and would still be live.
    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        json!({ "jsonrpc": "2.0", "id": 1111, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        reject_raw(result).0,
        404,
        "the reaper removed the session while initialize was in flight"
    );

    let late_deletes = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                request.method.as_str() == "DELETE"
                    && request
                        .headers
                        .get("mcp-session-id")
                        .and_then(|value| value.to_str().ok())
                        == Some("late-upstream-session")
            })
            .count()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while late_deletes().await == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the late upstream session must be deleted, not orphaned"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(late_deletes().await, 1, "deleted exactly once");
}

/// A mock upstream whose `initialize` mints `upstream_session` immediately and
/// whose `notifications/initialized` answers `notification`; DELETEs succeed.
async fn start_mcp_notification_server(
    upstream_session: &str,
    notification: ResponseTemplate,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", upstream_session)
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": { "name": "notification-test", "version": "1" }
                    }
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(notification)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

async fn deletes_for(server: &MockServer, upstream_session: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            request.method.as_str() == "DELETE"
                && request
                    .headers
                    .get("mcp-session-id")
                    .and_then(|value| value.to_str().ok())
                    == Some(upstream_session)
        })
        .count()
}

async fn await_one_delete(server: &MockServer, upstream_session: &str, case: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while deletes_for(server, upstream_session).await == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "{case}: the minted upstream session must be deleted, not orphaned"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        deletes_for(server, upstream_session).await,
        1,
        "{case}: deleted exactly once"
    );
}

fn tools_only_aggregate_config(upstream_url: &str) -> Value {
    let mut config = aggregate_config(upstream_url);
    config["servers"]["github"]["expose_resources"] = json!(false);
    config["servers"]["github"]["expose_prompts"] = json!(false);
    config
}

/// PR6819-SOL-9 (round 2): an upstream session minted by `initialize` is
/// owned by the call until it is committed, so a failed
/// `notifications/initialized` deletes it instead of leaking it.
#[tokio::test]
async fn failed_initialized_notification_deletes_the_minted_upstream_session() {
    let server =
        start_mcp_notification_server("minted-then-failed", ResponseTemplate::new(503)).await;
    let plugin = create_plugin(
        "mcp_gateway",
        &tools_only_aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        json!({ "jsonrpc": "2.0", "id": 1120, "method": "tools/list", "params": {} }),
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }), "{result:?}");
    await_one_delete(&server, "minted-then-failed", "notification failure").await;
}

/// PR6819-SOL-9 (round 2): cancelling the request future while
/// `notifications/initialized` is pending still deletes the minted upstream
/// session.
#[tokio::test]
async fn cancelled_initialize_deletes_the_minted_upstream_session() {
    let server = start_mcp_notification_server(
        "minted-then-cancelled",
        ResponseTemplate::new(202).set_delay(std::time::Duration::from_secs(30)),
    )
    .await;
    let plugin = create_plugin(
        "mcp_gateway",
        &tools_only_aggregate_config(&format!("{}/mcp", server.uri())),
    )
    .unwrap()
    .unwrap();
    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) =
        mcp_ctx(json!({ "jsonrpc": "2.0", "id": 1121, "method": "tools/list", "params": {} }));
    headers.insert("mcp-session-id".to_string(), session_id);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        plugin.before_proxy(&mut ctx, &mut headers),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the request is cancelled mid-notification"
    );
    await_one_delete(&server, "minted-then-cancelled", "cancellation").await;
}

/// Hold the initialized notification until the downstream session is removed,
/// then hold the lost-owner DELETE until the request is cancelled (or observed
/// still waiting). No expiry timers or response delays select these boundaries.
async fn exercise_lost_owner_cleanup(cancel_request: bool) {
    use crate::port_registry::TestSocket;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let upstream_url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let (notification_seen_tx, notification_seen_rx) = tokio::sync::oneshot::channel();
    let (release_notification_tx, release_notification_rx) = tokio::sync::oneshot::channel();
    let (delete_seen_tx, delete_seen_rx) = tokio::sync::oneshot::channel();
    let (release_delete_tx, release_delete_rx) = tokio::sync::oneshot::channel();
    let upstream = tokio::spawn(async move {
        let mut notification_gate = Some((notification_seen_tx, release_notification_rx));
        let mut delete_gate = Some((delete_seen_tx, release_delete_rx));
        for expected in ["initialize", "notifications/initialized", "DELETE"] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut request_line = String::new();
            socket.read_line(&mut request_line).await.unwrap();
            let http_method = if expected == "DELETE" {
                "DELETE"
            } else {
                "POST"
            };
            assert_eq!(request_line, format!("{http_method} /mcp HTTP/1.1\r\n"));
            let mut headers = HashMap::new();
            loop {
                let mut line = String::new();
                assert!(socket.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
            }
            let length = headers
                .get("content-length")
                .map(|value| value.parse::<usize>().unwrap())
                .unwrap_or(0);
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            if expected != "DELETE" {
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["method"], expected);
            }

            let (status, body) = match expected {
                "initialize" => (
                    200,
                    json!({
                        "jsonrpc": "2.0", "id": "initialize",
                        "result": {
                            "protocolVersion": "2025-06-18", "capabilities": {},
                            "serverInfo": {"name": "gated-cleanup", "version": "1"}
                        }
                    })
                    .to_string(),
                ),
                "notifications/initialized" => {
                    let (seen, release) = notification_gate.take().unwrap();
                    seen.send(()).unwrap();
                    release.await.unwrap();
                    (202, String::new())
                }
                "DELETE" => {
                    assert_eq!(headers["mcp-session-id"], "lost-owner-upstream");
                    assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
                    assert_eq!(headers["x-ferrum-hops"], "7");
                    assert_eq!(headers["x-upstream-credential"], "test-credential");
                    let (seen, release) = delete_gate.take().unwrap();
                    seen.send(()).unwrap();
                    release.await.unwrap();
                    (200, String::new())
                }
                _ => unreachable!(),
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nMcp-Session-Id: lost-owner-upstream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            socket.get_mut().shutdown().await.unwrap();
        }
    });
    let mut config = tools_only_aggregate_config(&upstream_url);
    config["endpoint"]["protocol_versions"] = json!(["2025-11-25", "2025-06-18"]);
    config["servers"]["github"]["headers"] = json!({"x-upstream-credential": "test-credential"});
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let (mut ctx, mut headers) =
        mcp_ctx(json!({"jsonrpc": "2.0", "id": 1122, "method": "tools/list", "params": {}}));
    ctx.outbound_proxy_hops = Some(7);
    let io_ns = Arc::clone(&ctx.plugin_http_call_ns);
    headers.insert("mcp-session-id".to_string(), session_id.clone());
    let request_plugin = Arc::clone(&plugin);
    let request =
        tokio::spawn(async move { request_plugin.before_proxy(&mut ctx, &mut headers).await });
    tokio::time::timeout(Duration::from_secs(5), notification_seen_rx)
        .await
        .expect("initialize reached the notification barrier")
        .unwrap();

    // The upstream has minted its id, but has not committed it to the store.
    // Explicit downstream DELETE deterministically makes this a lost owner.
    let (mut ctx, mut headers) = mcp_ctx(json!({}));
    ctx.method = "DELETE".to_string();
    headers.insert("mcp-session-id".to_string(), session_id);
    assert_eq!(
        reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await).0,
        200
    );
    release_notification_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), delete_seen_rx)
        .await
        .expect("lost-owner cleanup reached the DELETE barrier")
        .unwrap();
    let before_cleanup = io_ns.load(Ordering::Relaxed);
    assert!(
        !request.is_finished(),
        "the request awaits cleanup completion"
    );
    let request = if cancel_request {
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        None
    } else {
        Some(request)
    };
    release_delete_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), upstream)
        .await
        .unwrap()
        .unwrap();
    if let Some(request) = request {
        let result = tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .expect("the request finishes after cleanup")
            .unwrap();
        assert!(matches!(result, PluginResult::Reject { .. }));
    }
    // Arrival alone is insufficient: the original bug already sent DELETE but
    // dropped its future at cancellation. Accounting advances only after the
    // cleanup actually receives the response, proving its task survived.
    tokio::time::timeout(Duration::from_secs(5), async {
        while io_ns.load(Ordering::Relaxed) == before_cleanup {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lost-owner cleanup completes after request cancellation");
}

#[tokio::test]
async fn cancelled_lost_owner_cleanup_completes_the_upstream_delete() {
    exercise_lost_owner_cleanup(true).await;
}

#[tokio::test]
async fn lost_owner_cleanup_awaits_and_accounts_for_the_upstream_delete() {
    exercise_lost_owner_cleanup(false).await;
}

/// A resource upstream listing README and the `file:///project/{path}`
/// template, with each list answering 200 or 500 as requested.
async fn start_mcp_resource_family_server(resources_ok: bool, templates_ok: bool) -> MockServer {
    let server = MockServer::start().await;
    let resources = if resources_ok {
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "resources",
            "result": { "resources": [{
                "uri": "file:///project/README.md",
                "name": "README",
                "mimeType": "text/markdown"
            }] }
        }))
    } else {
        ResponseTemplate::new(500)
    };
    let templates = if templates_ok {
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": "templates",
            "result": { "resourceTemplates": [{
                "uriTemplate": "file:///project/{path}",
                "name": "Project file"
            }] }
        }))
    } else {
        ResponseTemplate::new(500)
    };
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "resources/list"})))
        .respond_with(resources)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "resources/templates/list"}),
        ))
        .respond_with(templates)
        .mount(&server)
        .await;
    server
}

fn resource_policy_config(servers: Value, policy: Value) -> Value {
    json!({
        "mode": "aggregate_router",
        "endpoint": { "path": "/mcp", "protocol_versions": ["2025-11-25"] },
        "sessions": { "initialize_upstreams": "passthrough" },
        "discovery": {
            "aggregate_tools": false,
            "aggregate_prompts": false,
            "aggregate_resources": true
        },
        "policy": policy,
        "servers": servers
    })
}

fn resource_server(url: &str, namespace: &str) -> Value {
    json!({
        "upstream_url": url,
        "namespace": namespace,
        "expose_tools": false,
        "expose_resources": true
    })
}

const PROJECT_README_PUBLIC_URI: &str = "mcp://a/file%3A%2F%2F%2Fproject%2FREADME%2Emd";
const PROJECT_TEMPLATE_PUBLIC_URI: &str = "mcp://a/file%3A%2F%2F%2Fproject%2F{path}";

/// PR6819-SOL-6 (round 2): a configured template deny is enforced from
/// configuration, so it holds even when the owning server's template list has
/// never succeeded while an unrelated server's template list did.
#[tokio::test]
async fn template_deny_holds_when_the_owning_servers_template_list_failed() {
    let a = start_mcp_resource_family_server(true, false).await;
    let b = start_mcp_resource_family_server(true, true).await;
    let config = resource_policy_config(
        json!({
            "a": resource_server(&format!("{}/mcp", a.uri()), "a"),
            "b": resource_server(&format!("{}/mcp", b.uri()), "b")
        }),
        json!({
            "default_action": "allow",
            "resources": { (PROJECT_TEMPLATE_PUBLIC_URI): { "action": "deny" } }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = session_list(&plugin, &session_id, "resources/templates/list", 1129).await;
    let listed =
        sorted_resource_uris(&session_list(&plugin, &session_id, "resources/list", 1130).await);
    assert!(
        listed.iter().any(|uri| uri.starts_with("mcp://b/")),
        "the healthy server's resources stay listed: {listed:?}"
    );
    assert!(
        !listed.iter().any(|uri| uri == PROJECT_README_PUBLIC_URI),
        "a resource a denied template covers is not listed: {listed:?}"
    );
    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        resource_read(1131, PROJECT_README_PUBLIC_URI),
    )
    .await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
}

/// PR6819-SOL-6 (round 2): a configured exact deny is compared with the
/// resolved upstream URI directly, so it holds through an allowed template
/// spelling even when the server's exact-resource list has never succeeded.
#[tokio::test]
async fn exact_deny_holds_through_a_template_when_the_resource_list_failed() {
    let a = start_mcp_resource_family_server(false, true).await;
    let config = resource_policy_config(
        json!({ "a": resource_server(&format!("{}/mcp", a.uri()), "a") }),
        json!({
            "default_action": "allow",
            "resources": {
                (PROJECT_README_PUBLIC_URI): { "action": "deny" },
                (PROJECT_TEMPLATE_PUBLIC_URI): { "action": "allow" }
            }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let alternate = PROJECT_TEMPLATE_PUBLIC_URI.replace("{path}", "README.md");
    let (result, _, _) = session_request(
        &plugin,
        &session_id,
        resource_read(1132, alternate.as_str()),
    )
    .await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32001), "{body}");
}

/// PR6819-SOL-6 (round 2): with a deny default, a template-routed read cannot
/// rule out a default-denied exact resource while this server's resource list
/// has never succeeded, so it fails closed with -32006.
#[tokio::test]
async fn default_deny_template_read_fails_closed_without_a_resource_list() {
    let a = start_mcp_resource_family_server(false, true).await;
    let config = resource_policy_config(
        json!({ "a": resource_server(&format!("{}/mcp", a.uri()), "a") }),
        json!({
            "default_action": "deny",
            "resources": { (PROJECT_TEMPLATE_PUBLIC_URI): { "action": "allow" } }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let generated = PROJECT_TEMPLATE_PUBLIC_URI.replace("{path}", "notes.txt");
    let (result, ctx, _) = session_request(
        &plugin,
        &session_id,
        resource_read(1133, generated.as_str()),
    )
    .await;
    let (_, body, _) = reject_json(result);
    assert_eq!(body["error"]["code"], json!(-32006), "{body}");
    assert!(ctx.route_override_backend_host.is_none());
}

#[test]
fn malformed_template_resource_deny_keys_are_refused() {
    for key in [
        "file:///project/{path}",
        "mcp://a/file%3A%2F%2F%2Fproject%2F{path",
    ] {
        let config = resource_policy_config(
            json!({ "a": resource_server("http://127.0.0.1:9/mcp", "a") }),
            json!({ "resources": { (key): { "action": "deny" } } }),
        );
        assert!(create_plugin("mcp_gateway", &config).is_err(), "{key}");
    }
}

const TEAM_TEMPLATE_PUBLIC_URI: &str = "mcp://docs/docs%3A%2F%2Fteam%2F{name}";

/// An upstream listing `resource_uris` and the `templates` URI templates.
async fn start_mcp_resources_server(resource_uris: &[&str], templates: &[&str]) -> MockServer {
    let server = MockServer::start().await;
    let resources: Vec<Value> = resource_uris
        .iter()
        .map(|uri| json!({ "uri": uri, "name": uri }))
        .collect();
    let templates: Vec<Value> = templates
        .iter()
        .map(|template| json!({ "uriTemplate": template, "name": template }))
        .collect();
    for (list_method, result) in [
        ("resources/list", json!({ "resources": resources })),
        (
            "resources/templates/list",
            json!({ "resourceTemplates": templates }),
        ),
    ] {
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .and(body_partial_json(json!({ "method": list_method })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": "list",
                "result": result
            })))
            .mount(&server)
            .await;
    }
    server
}

/// Reads `uri` and returns the JSON-RPC error code of a refusal, or `None` when
/// the read is routed upstream.
async fn resource_read_error(
    plugin: &Arc<dyn Plugin>,
    session_id: &str,
    uri: &str,
) -> Option<Value> {
    let (result, ctx, _) = session_request(plugin, session_id, resource_read(1140, uri)).await;
    if matches!(result, PluginResult::Continue) {
        assert!(ctx.route_override_backend_host.is_some(), "{uri}");
        return None;
    }
    assert!(ctx.route_override_backend_host.is_none(), "{uri}");
    let (_, body, _) = reject_json(result);
    Some(body["error"]["code"].clone())
}

/// A resource deny holds for the resource: a template value that names the same
/// resource once decoded or resolved gets the decision its plain spelling gets.
#[tokio::test]
async fn resource_denies_hold_for_every_spelling_of_a_template_value() {
    let server = start_mcp_resources_server(
        &["docs://team/salaries", "docs://team/roadmap"],
        &["docs://team/{name}"],
    )
    .await;
    let config = resource_policy_config(
        json!({ "docs": resource_server(&format!("{}/mcp", server.uri()), "docs") }),
        json!({
            "default_action": "deny",
            "resources": {
                (TEAM_TEMPLATE_PUBLIC_URI): { "action": "allow" },
                "mcp://docs/docs%3A%2F%2Fteam%2Fsalaries": { "action": "deny" },
                "mcp://docs/docs%3A%2F%2Fteam%2Fhr%2D{id}": { "action": "deny" }
            }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = session_list(&plugin, &session_id, "resources/list", 1138).await;
    let _ = session_list(&plugin, &session_id, "resources/templates/list", 1139).await;

    let deep = format!("%{}73alaries", "25".repeat(12));
    for name in [
        // The configured exact deny.
        "salaries",
        "%73alaries",
        "%2573alaries",
        "%252573alaries",
        "x%2F..%2Fsalaries",
        "x%2F%252e%252E%2Fsalaries",
        "x%253F%2F..%2Fsalaries",
        "x%5C..%5Csalaries",
        ".%2Fsalaries",
        "%2Fsalaries",
        "salaries%2F",
        "salaries%23top",
        "salaries%2523top",
        "sal%250Aaries",
        // The configured template deny.
        "hr-42",
        "%2568r-42",
        "hr%252D42",
        // A discovered resource the deny default covers.
        "roadmap",
        "%2572oadmap",
        // Percent-encoding nested past the limit.
        deep.as_str(),
    ] {
        let uri = TEAM_TEMPLATE_PUBLIC_URI.replace("{name}", name);
        assert_eq!(
            resource_read_error(&plugin, &session_id, &uri).await,
            Some(json!(-32001)),
            "{name}"
        );
    }
    for name in [
        "handbook",
        "a%2520b",
        "100%25",
        "salaries-faq",
        "roadmap%2Fq1",
    ] {
        let uri = TEAM_TEMPLATE_PUBLIC_URI.replace("{name}", name);
        assert_eq!(
            resource_read_error(&plugin, &session_id, &uri).await,
            None,
            "{name}"
        );
    }
}

/// With a deny default, an allowed template allows the resources below it. A
/// value whose decoded and resolved URI lies elsewhere names a resource no entry
/// allows, so the default decides.
#[tokio::test]
async fn an_allowed_template_covers_only_the_resources_below_it() {
    let server = start_mcp_resources_server(
        &["file:///srv/other/known"],
        &[
            "file:///srv/public/{path}",
            "docs://team/{name}/public",
            "docs://wiki/{name}",
            "search://items?q={q}",
        ],
    )
    .await;
    const FILES: &str = "mcp://docs/file%3A%2F%2F%2Fsrv%2Fpublic%2F{path}";
    const PUBLISHED: &str = "mcp://docs/docs%3A%2F%2Fteam%2F{name}%2Fpublic";
    const WIKI: &str = "mcp://docs/docs%3A%2F%2Fwiki%2F{name}";
    const SEARCH: &str = "mcp://docs/search%3A%2F%2Fitems%3Fq%3D{q}";
    let config = resource_policy_config(
        json!({ "docs": resource_server(&format!("{}/mcp", server.uri()), "docs") }),
        json!({
            "default_action": "deny",
            "resources": {
                (FILES): { "action": "allow" },
                (PUBLISHED): { "action": "allow" },
                (WIKI): { "action": "allow" },
                (SEARCH): { "action": "allow" },
                "mcp://docs/file%3A%2F%2F%2Fsrv%2Fother%2Fknown": { "action": "allow" }
            }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let _ = session_list(&plugin, &session_id, "resources/list", 1142).await;
    let listed = session_list(&plugin, &session_id, "resources/templates/list", 1143).await;
    let mut templates: Vec<&str> = listed["result"]["resourceTemplates"]
        .as_array()
        .expect("the templates are listed")
        .iter()
        .filter_map(|template| template["uriTemplate"].as_str())
        .collect();
    templates.sort_unstable();
    assert_eq!(templates, vec![PUBLISHED, WIKI, FILES, SEARCH]);
    let expand = |template: &str, value: &str| {
        let (before, rest) = template.split_once('{').unwrap();
        format!("{before}{value}{}", rest.split_once('}').unwrap().1)
    };

    for (template, value) in [
        (FILES, "../private/x"),
        (FILES, "..%2Fprivate%2Fx"),
        (FILES, "%252e%252e/private/x"),
        (FILES, "a/../../private/x"),
        // A URL parser and a file system disagree on `//..`; both must hold.
        (FILES, "/../private/x"),
        (FILES, "..%5Cprivate%5Cx"),
        (FILES, "x%3F/../../private/x"),
        (FILES, ".."),
        // The value cuts off the literal end of the template.
        (PUBLISHED, "secret%3F"),
        (PUBLISHED, "secret%23"),
        (PUBLISHED, "secret%253F"),
        (PUBLISHED, "../secret"),
        // A server that opens what follows `scheme://` leaves the authority.
        (WIKI, "../hr/salaries"),
    ] {
        assert_eq!(
            resource_read_error(&plugin, &session_id, &expand(template, value)).await,
            Some(json!(-32001)),
            "{template} {value}"
        );
    }
    for (template, value) in [
        (FILES, ""),
        (FILES, "notes.txt"),
        (FILES, "dir/"),
        (FILES, "dir/notes.txt"),
        (FILES, "dir%2Fnotes.txt"),
        (FILES, "dir//notes.txt"),
        (FILES, "a/../b"),
        (FILES, "a%20b"),
        (FILES, "a%2520b"),
        (FILES, "100%25"),
        (FILES, "..notes"),
        (FILES, "notes%23top"),
        (FILES, "notes%3Fv%3D2"),
        (PUBLISHED, "handbook"),
        (PUBLISHED, "a/b"),
        (WIKI, ""),
        (WIKI, "Home"),
        (SEARCH, ""),
        (SEARCH, "a%2Fb"),
        // Leaves its template for a resource with an allow entry of its own.
        (FILES, "../other/known"),
    ] {
        assert_eq!(
            resource_read_error(&plugin, &session_id, &expand(template, value)).await,
            None,
            "{template} {value}"
        );
    }
}

/// Scheme and authority case, and the local spellings of a `file` URI, do not
/// change which resource a deny covers.
#[tokio::test]
async fn resource_denies_hold_for_every_spelling_of_the_authority() {
    let server = start_mcp_resources_server(&[], &["{+uri}"]).await;
    let config = resource_policy_config(
        json!({ "docs": resource_server(&format!("{}/mcp", server.uri()), "docs") }),
        json!({
            "default_action": "allow",
            "resources": {
                "mcp://docs/docs%3A%2F%2Fteam%2Fsalaries": { "action": "deny" },
                "mcp://docs/file%3A%2F%2F%2Fetc%2F{path}": { "action": "deny" }
            }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    for uri in [
        "DOCS://team/salaries",
        "docs://Team/salaries",
        "file:///etc/hosts",
        "file:/etc/hosts",
        "FILE://localhost/etc/hosts",
        "file:///srv/../etc/hosts",
    ] {
        assert_eq!(
            resource_read_error(&plugin, &session_id, &format!("mcp://docs/{uri}")).await,
            Some(json!(-32001)),
            "{uri}"
        );
    }
    for uri in [
        "docs://team/Salaries",
        "file:///srv/etc/hosts",
        "docs://other/salaries",
    ] {
        assert_eq!(
            resource_read_error(&plugin, &session_id, &format!("mcp://docs/{uri}")).await,
            None,
            "{uri}"
        );
    }
}

/// A deny key may itself be written in another spelling. It then also hides the
/// resource from `resources/list`.
#[tokio::test]
async fn a_resource_deny_key_covers_the_resource_it_names() {
    let server = start_mcp_resources_server(
        &["docs://team/pay%20roll", "docs://team/handbook"],
        &["docs://team/{name}"],
    )
    .await;
    let config = resource_policy_config(
        json!({ "docs": resource_server(&format!("{}/mcp", server.uri()), "docs") }),
        json!({
            "default_action": "allow",
            "resources": {
                "mcp://docs/docs%3A%2F%2Fteam%2Fpay%20roll": { "action": "deny" }
            }
        }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let listed =
        sorted_resource_uris(&session_list(&plugin, &session_id, "resources/list", 1141).await);
    assert_eq!(listed, vec!["mcp://docs/docs%3A%2F%2Fteam%2Fhandbook"]);
    for name in ["pay%20roll", "pay%2520roll"] {
        let uri = TEAM_TEMPLATE_PUBLIC_URI.replace("{name}", name);
        assert_eq!(
            resource_read_error(&plugin, &session_id, &uri).await,
            Some(json!(-32001)),
            "{name}"
        );
    }
}

/// Without any resource deny there is nothing to compare, so no spelling is
/// refused.
#[tokio::test]
async fn an_open_resource_policy_routes_every_spelling() {
    let server = start_mcp_resources_server(&[], &["docs://team/{name}"]).await;
    let config = resource_policy_config(
        json!({ "docs": resource_server(&format!("{}/mcp", server.uri()), "docs") }),
        json!({ "default_action": "allow" }),
    );
    let plugin = create_plugin("mcp_gateway", &config).unwrap().unwrap();
    let session_id = initialize(&plugin).await;
    let deep = format!("%{}73alaries", "25".repeat(12));
    let uri = TEAM_TEMPLATE_PUBLIC_URI.replace("{name}", &deep);
    assert_eq!(resource_read_error(&plugin, &session_id, &uri).await, None);
}

#[test]
fn resource_deny_keys_nested_past_the_limit_are_refused() {
    let nested = format!("%{}41", "25".repeat(12));
    for key in [
        format!("mcp://a/docs%3A%2F%2Fteam%2F{nested}"),
        format!("mcp://a/docs%3A%2F%2Fteam%2F{nested}{{name}}"),
    ] {
        let config = |action: &str| {
            resource_policy_config(
                json!({ "a": resource_server("http://127.0.0.1:9/mcp", "a") }),
                json!({ "resources": { (key.clone()): { "action": action } } }),
            )
        };
        assert!(create_plugin("mcp_gateway", &config("deny")).is_err());
        assert!(create_plugin("mcp_gateway", &config("allow")).is_ok());
    }
}

// ---- aggregate SSE listener under route response-size policy (SOL-2) ----

/// Aggregate plugin with the session `GET` listener enabled and a one-second
/// keepalive, so a cumulative ceiling is reachable without a long wait.
fn mcp_plugin_with_fast_keepalive() -> Arc<dyn ferrum_edge::plugins::Plugin> {
    let mut config = aggregate_config("http://github-mcp.example:8080/mcp");
    config["sessions"] = json!({ "sse_multiplexing": true, "sse_keepalive_seconds": 1 });
    create_plugin("mcp_gateway", &config).unwrap().unwrap()
}

fn response_size_limiter(config: Value) -> Arc<dyn ferrum_edge::plugins::Plugin> {
    create_plugin("response_size_limiting", &config)
        .unwrap()
        .unwrap()
}

/// A strict whole-body policy refuses the gateway-generated listener exactly as
/// it refuses a genuine backend event stream: a fixed `502` before any stream
/// commits, through the finalizer the H1/H2 and native H3 writers share, and
/// the session's single-listener slot is released so the client can reattach.
#[tokio::test]
async fn strict_response_size_limit_refuses_the_aggregate_sse_listener_before_commit() {
    let plugin = mcp_plugin();
    let plugins = vec![
        Arc::clone(&plugin),
        response_size_limiter(json!({"max_bytes": 1024, "require_buffered_check": true})),
    ];
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    let (mut status, body, mut response_headers) =
        reject_raw(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(status, 200);
    assert!(mcp_aggregate_sse_listener_is_staged_for_test(&ctx));
    let mut body = Bytes::from(body);
    ferrum_edge::_test_support::finalize_synthetic_response_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut response_headers,
        &mut body,
    )
    .await;

    assert_eq!(status, 502, "a strict route limit must refuse the listener");
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("Streaming response size cannot be verified") && body.contains("1024"),
        "{body}"
    );
    assert!(
        !reject_headers_select_event_stream_for_test(&response_headers),
        "the refusal must not keep the event-stream representation"
    );
    assert!(
        !mcp_aggregate_sse_listener_is_staged_for_test(&ctx),
        "the refusal must drop the listener lease"
    );

    // The slot is free while the refused request is still alive.
    let (mut retry_ctx, mut retry_headers) = sse_get(&session_id);
    let retried = plugin
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert_eq!(
        reject_raw(retried).0,
        200,
        "the client must be able to reattach"
    );
}

/// A default (non-strict) instance does not refuse the listener; the core
/// instead carries the effective route ceiling into the live body. The 11-byte
/// greeting alone crosses a 5-byte ceiling, so the adopted H1/H2 stream ends
/// with the response-size error before releasing it, and dropping the body
/// frees the listener slot.
#[tokio::test]
async fn route_response_ceiling_bounds_the_adopted_aggregate_sse_body() {
    let plugin = mcp_plugin();
    let plugins = vec![
        Arc::clone(&plugin),
        response_size_limiter(json!({"max_bytes": 5})),
    ];
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    // The H1/H2 and H3 handlers stamp the plugin cache's folded route ceiling
    // on the request before any request hook runs.
    ctx.route_response_body_limit_bytes = plugins[1].enforced_response_body_limit();
    assert_eq!(ctx.route_response_body_limit_bytes, Some(5));
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (parts, mut response_body) =
        ferrum_edge::_test_support::finalize_and_build_plugin_reject_response_for_test(
            &plugins, &mut ctx, result,
        )
        .await;
    assert_eq!(
        parts.status.as_u16(),
        200,
        "a default instance streams the listener"
    );
    assert!(!parts.headers.contains_key("content-length"));

    let window = std::time::Duration::from_secs(2);
    let first = tokio::time::timeout(window, response_body.frame())
        .await
        .expect("the bounded listener must answer promptly");
    match first {
        Some(Err(error)) => assert!(
            error
                .to_string()
                .contains("response body exceeds maximum size"),
            "{error}"
        ),
        other => panic!("the greeting must not cross the 5-byte ceiling: {other:?}"),
    }

    drop(response_body);
    let (mut retry_ctx, mut retry_headers) = sse_get(&session_id);
    let retried = plugin
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert_eq!(
        reject_raw(retried).0,
        200,
        "a size-terminated listener frees its slot"
    );
}

/// The ceiling is cumulative and inclusive: the greeting exactly fills an
/// 11-byte ceiling and is delivered, and the first keepalive comment that would
/// cross it ends the stream instead of being released.
#[tokio::test]
async fn aggregate_sse_ceiling_counts_greeting_and_keepalives_cumulatively() {
    let plugin = mcp_plugin_with_fast_keepalive();
    let plugins = vec![
        Arc::clone(&plugin),
        response_size_limiter(json!({"max_bytes": 11})),
    ];
    let session_id = initialize(&plugin).await;

    let (mut ctx, mut headers) = sse_get(&session_id);
    ctx.route_response_body_limit_bytes = plugins[1].enforced_response_body_limit();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (_, mut response_body) =
        ferrum_edge::_test_support::finalize_and_build_plugin_reject_response_for_test(
            &plugins, &mut ctx, result,
        )
        .await;

    let window = std::time::Duration::from_secs(3);
    let greeting = tokio::time::timeout(window, response_body.frame())
        .await
        .expect("greeting");
    match greeting {
        Some(Ok(frame)) => {
            assert_eq!(frame.into_data().unwrap().as_ref(), b": mcp-sse\n\n");
        }
        other => panic!("the greeting fits the ceiling exactly: {other:?}"),
    }

    let next = tokio::time::timeout(window, response_body.frame())
        .await
        .expect("the keepalive tick must arrive within the window");
    match next {
        Some(Err(error)) => assert!(
            error
                .to_string()
                .contains("response body exceeds maximum size"),
            "{error}"
        ),
        other => panic!("the first keepalive must not cross the ceiling: {other:?}"),
    }
}
