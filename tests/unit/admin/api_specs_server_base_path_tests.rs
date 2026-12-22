//! Server / `basePath` contribution to generated `openapi_validator` matchers.
//!
//! Covers issue #2332: operation `path_regex` / `path_template` must honor the
//! effective OpenAPI Server Object pathname or Swagger 2.0 `basePath`, including
//! Path Item and operation overrides, multiple servers, relative/absolute URLs,
//! and server-variable defaults. Runtime matching must accept the full inbound
//! request path (not only the raw Paths key).

use ferrum_edge::admin::api_specs::{ExtractError, SpecFormat, extract};
use ferrum_edge::plugins::{
    Plugin, PluginResult, RequestContext, openapi_validator::OpenapiValidator,
};
use serde_json::{Value, json};
use std::collections::HashMap;

fn proxy_block() -> &'static str {
    r#"{
    "id": "server-base-proxy",
    "backend_host": "backend.internal",
    "backend_port": 443
  }"#
}

fn extract_validator_config(spec: &str) -> Value {
    let (bundle, _meta) = extract(spec.as_bytes(), Some(SpecFormat::Json), "prod")
        .expect("spec extraction must succeed");
    let plugin = bundle
        .plugins
        .iter()
        .find(|plugin| plugin.plugin_name == "openapi_validator")
        .expect("generated openapi_validator plugin must be present");
    plugin.config.clone()
}

fn extract_err(spec: &str) -> ExtractError {
    extract(spec.as_bytes(), Some(SpecFormat::Json), "prod").expect_err("spec extraction must fail")
}

fn op_templates(config: &Value) -> Vec<(String, String, String)> {
    config["operations"]
        .as_array()
        .expect("operations array")
        .iter()
        .map(|op| {
            (
                op["method"].as_str().unwrap().to_string(),
                op["path_template"].as_str().unwrap().to_string(),
                op["path_regex"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

async fn assert_matches(plugin: &OpenapiValidator, method: &str, path: &str) {
    let mut ctx = RequestContext::new("127.0.0.1".into(), method.into(), path.into());
    let mut headers = HashMap::new();
    match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Continue => {}
        other => panic!("{method} {path} must match generated operation: {other:?}"),
    }
    assert!(
        ctx.metadata
            .contains_key("openapi_validator.matched_operation"),
        "{method} {path} must record matched_operation metadata"
    );
}

async fn assert_rejects_unknown(plugin: &OpenapiValidator, method: &str, path: &str) {
    let mut ctx = RequestContext::new("127.0.0.1".into(), method.into(), path.into());
    let mut headers = HashMap::new();
    match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject { status_code, .. } => {
            assert_eq!(status_code, 400, "unknown operation rejects with 400");
        }
        other => panic!("{method} {path} must be rejected as unknown operation: {other:?}"),
    }
}

#[test]
fn listen_path_prefixes_generated_operations_for_all_spec_versions() {
    for version in ["2.0", "3.0.3", "3.1.0", "3.2.0"] {
        for listen_path in ["/p2/oas2", "/p2/oas2/"] {
            for strip_listen_path in [true, false] {
                let mut spec = json!({
                    "info": {"title": "Mounted API", "version": "1.0.0"},
                    "x-ferrum-validate": true,
                    "x-ferrum-proxy": {
                        "id": "mounted-api",
                        "listen_path": listen_path,
                        "strip_listen_path": strip_listen_path,
                        "backend_host": "backend.internal",
                        "backend_port": 8080
                    },
                    "paths": {
                        "/": {"get": {"responses": {"200": {"description": "ok"}}}},
                        "/items": {"post": {"responses": {"201": {"description": "ok"}}}},
                        "/items/": {"get": {"responses": {"200": {"description": "ok"}}}},
                        "/items/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}
                    }
                });
                let version_key = if version == "2.0" {
                    "swagger"
                } else {
                    "openapi"
                };
                spec[version_key] = json!(version);
                let config = extract_validator_config(&spec.to_string());
                assert_eq!(config["fail_on_unknown_operation"], true);
                let root_path = listen_path.to_string();
                let root_regex = format!("^{listen_path}$");
                assert_eq!(
                    op_templates(&config),
                    vec![
                        ("GET".to_string(), root_path, root_regex),
                        (
                            "POST".to_string(),
                            "/p2/oas2/items".to_string(),
                            "^/p2/oas2/items$".to_string()
                        ),
                        (
                            "GET".to_string(),
                            "/p2/oas2/items/".to_string(),
                            "^/p2/oas2/items/$".to_string()
                        ),
                        (
                            "GET".to_string(),
                            "/p2/oas2/items/{id}".to_string(),
                            "^/p2/oas2/items/[^/]+$".to_string()
                        ),
                    ],
                    "version={version}, listen_path={listen_path}, strip={strip_listen_path}"
                );
            }
        }
    }
}

#[tokio::test]
async fn root_host_only_exact_and_regex_routes_keep_spec_paths() {
    for listen_path in [None, Some("/"), Some("=/items"), Some("~^/items$")] {
        let spec = json!({
            "openapi": "3.1.0",
            "x-ferrum-validate": true,
            "x-ferrum-proxy": {
                "id": "unmounted-api",
                "hosts": ["api.example.com"],
                "listen_path": listen_path,
                "backend_host": "backend.internal",
                "backend_port": 8080
            },
            "paths": {
                "/items": {"post": {"responses": {"201": {"description": "ok"}}}}
            }
        });
        let config = extract_validator_config(&spec.to_string());
        assert_eq!(
            op_templates(&config),
            vec![(
                "POST".to_string(),
                "/items".to_string(),
                "^/items$".to_string()
            )],
            "listen_path={listen_path:?}"
        );
        let plugin = OpenapiValidator::new(&config).unwrap();
        assert_matches(&plugin, "POST", "/items").await;
        assert_rejects_unknown(&plugin, "POST", "/unknown").await;
    }
}

#[tokio::test]
async fn listen_prefix_composes_with_server_bases_and_is_regex_escaped() {
    for version in ["2.0", "3.1.0"] {
        let mut spec = json!({
            "x-ferrum-validate": true,
            "x-ferrum-proxy": {
                "id": "server-mount-api",
                "listen_path": "/p2/oas.v2/",
                "backend_host": "backend.internal",
                "backend_port": 8080
            },
            "paths": {
                "/items/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}
            }
        });
        if version == "2.0" {
            spec["swagger"] = json!(version);
            spec["basePath"] = json!("/v1/");
        } else {
            spec["openapi"] = json!(version);
            spec["servers"] = json!([{"url": "/ignored-root"}]);
            spec["paths"]["/items/{id}"]["servers"] = json!([{"url": "/ignored-path"}]);
            spec["paths"]["/items/{id}"]["get"]["servers"] = json!([
                {"url": "https://api.example.com/v1/"},
                {"url": "/v1"}
            ]);
        }
        let config = extract_validator_config(&spec.to_string());
        assert_eq!(
            op_templates(&config),
            vec![(
                "GET".to_string(),
                "/p2/oas.v2/v1/items/{id}".to_string(),
                r"^/p2/oas\.v2/v1/items/[^/]+$".to_string()
            )]
        );
        let plugin = OpenapiValidator::new(&config).unwrap();
        assert_matches(&plugin, "GET", "/p2/oas.v2/v1/items/42").await;
        for path in [
            "/v1/items/42",
            "/p2/oasXv2/v1/items/42",
            "/p2/oas.v2/ignored-root/items/42",
            "/p2/oas.v2/ignored-path/items/42",
            "/p2/oas.v2/v1/items/42/extra",
        ] {
            assert_rejects_unknown(&plugin, "GET", path).await;
        }
    }
}

#[test]
fn root_server_path_prefixes_generated_matcher() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Root Server", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/v1/pets".to_string(),
            "^/v1/pets$".to_string()
        )]
    );
}

#[tokio::test]
async fn root_server_path_matches_at_runtime() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Root Server Runtime", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v1/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/pets").await;
}

#[test]
fn path_item_servers_override_root() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Path Item Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "servers": [{{"url": "/v2"}}],
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/v2/pets".to_string(),
            "^/v2/pets$".to_string()
        )]
    );
}

#[tokio::test]
async fn path_item_server_override_matches_at_runtime() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Path Item Runtime", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "servers": [{{"url": "/v2"}}],
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v2/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/v1/pets").await;
}

#[test]
fn operation_servers_override_path_item_and_root() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Operation Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "servers": [{{"url": "/v2"}}],
      "get": {{
        "servers": [{{"url": "/v3"}}],
        "responses": {{"200": {{"description": "ok"}}}}
      }},
      "post": {{
        "responses": {{"201": {{"description": "created"}}}}
      }}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let mut ops = op_templates(&config);
    ops.sort();
    assert_eq!(
        ops,
        vec![
            (
                "GET".to_string(),
                "/v3/pets".to_string(),
                "^/v3/pets$".to_string()
            ),
            (
                "POST".to_string(),
                "/v2/pets".to_string(),
                "^/v2/pets$".to_string()
            ),
        ]
    );
}

#[tokio::test]
async fn operation_server_override_matches_at_runtime() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Operation Runtime", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/pets": {{
      "servers": [{{"url": "/v2"}}],
      "get": {{
        "servers": [{{"url": "/v3"}}],
        "responses": {{"200": {{"description": "ok"}}}}
      }}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v3/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/v2/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/v1/pets").await;
}

#[test]
fn swagger_base_path_prefixes_generated_matcher() {
    let spec = format!(
        r##"{{
  "swagger": "2.0",
  "info": {{"title": "Swagger Base", "version": "1.0.0"}},
  "basePath": "/v1",
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/v1/pets".to_string(),
            "^/v1/pets$".to_string()
        )]
    );
}

#[tokio::test]
async fn swagger_base_path_matches_at_runtime() {
    let spec = format!(
        r##"{{
  "swagger": "2.0",
  "info": {{"title": "Swagger Runtime", "version": "1.0.0"}},
  "basePath": "/v1",
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v1/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/pets").await;
}

#[test]
fn multiple_distinct_servers_emit_deterministic_matchers() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Multi Server", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [
    {{"url": "/v1"}},
    {{"url": "https://api.example.com/v2"}},
    {{"url": "/v1"}},
    {{"url": "https://other.example.com/v2/"}}
  ],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![
            (
                "GET".to_string(),
                "/v1/pets".to_string(),
                "^/v1/pets$".to_string()
            ),
            (
                "GET".to_string(),
                "/v2/pets".to_string(),
                "^/v2/pets$".to_string()
            ),
        ],
        "equivalent pathnames must dedupe while preserving first-seen document order"
    );
}

#[tokio::test]
async fn multiple_server_pathnames_match_at_runtime() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Multi Server Runtime", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [
    {{"url": "/v1"}},
    {{"url": "https://api.example.com/v2"}}
  ],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v1/pets").await;
    assert_matches(&plugin, "GET", "/v2/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/pets").await;
}

#[test]
fn relative_and_absolute_urls_use_pathname_only() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "URL Forms", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [
    {{"url": "/v1"}},
    {{"url": "https://api.example.com:8443/v1?x=1#frag"}},
    {{"url": "//cdn.example.com/v3"}}
  ],
  "paths": {{
    "/pets/{{id}}": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![
            (
                "GET".to_string(),
                "/v1/pets/{id}".to_string(),
                "^/v1/pets/[^/]+$".to_string()
            ),
            (
                "GET".to_string(),
                "/v3/pets/{id}".to_string(),
                "^/v3/pets/[^/]+$".to_string()
            ),
        ]
    );
}

#[test]
fn server_variables_use_defaults_only() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Server Vars", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{
    "url": "https://{{host}}/{{basePath}}",
    "variables": {{
      "host": {{"default": "api.example.com", "enum": ["api.example.com", "staging.example.com"]}},
      "basePath": {{"default": "v2"}}
    }}
  }}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/v2/pets".to_string(),
            "^/v2/pets$".to_string()
        )]
    );
}

#[tokio::test]
async fn server_variable_default_matches_at_runtime() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Server Vars Runtime", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{
    "url": "/{{version}}",
    "variables": {{
      "version": {{"default": "v9", "enum": ["v9", "v10"]}}
    }}
  }}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/v9/pets").await;
    assert_rejects_unknown(&plugin, "GET", "/v10/pets").await;
}

#[test]
fn root_path_key_under_server_base_preserves_base() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Root Path Key", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1"}}],
  "paths": {{
    "/": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![("GET".to_string(), "/v1".to_string(), "^/v1$".to_string())]
    );
}

#[tokio::test]
async fn root_only_servers_keep_raw_path_behavior() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Root Only Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [
    {{"url": "https://api.example.com"}},
    {{"url": "https://other.example.com/"}}
  ],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/pets".to_string(),
            "^/pets$".to_string()
        )]
    );
    let plugin = OpenapiValidator::new(&config).expect("admission must succeed");
    assert_matches(&plugin, "GET", "/pets").await;
}

#[test]
fn path_item_ref_with_servers_uses_effective_base() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Ref Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/root"}}],
  "components": {{
    "pathItems": {{
      "Pets": {{
        "servers": [{{"url": "/from-ref"}}],
        "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
      }}
    }}
  }},
  "paths": {{
    "/pets": {{
      "$ref": "#/components/pathItems/Pets",
      "servers": [{{"url": "/from-sibling"}}]
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/from-sibling/pets".to_string(),
            "^/from\\-sibling/pets$".to_string()
        )],
        "sibling Path Item servers must overlay referenced servers"
    );
}

#[test]
fn missing_server_variable_default_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Missing Default", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{
    "url": "/{{version}}",
    "variables": {{
      "version": {{"enum": ["v1"]}}
    }}
  }}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "missing variable default must fail closed: {err}"
    );
}

#[test]
fn default_outside_enum_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Bad Default", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{
    "url": "/{{version}}",
    "variables": {{
      "version": {{"default": "v9", "enum": ["v1", "v2"]}}
    }}
  }}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "default outside enum must fail closed: {err}"
    );
}

#[test]
fn traversal_like_server_pathname_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Traversal", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1/../admin"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "traversal-like pathname must fail closed: {err}"
    );
}

#[test]
fn percent_encoded_traversal_server_pathname_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Encoded Traversal", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "/v1/%2e%2E/admin"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "percent-encoded traversal pathname must fail closed: {err}"
    );
}

#[test]
fn path_parameter_traversal_server_pathname_fails_closed() {
    // `;` is a legal `pchar`, so no URL parser removes `..;`, but a backend
    // that strips path parameters before resolving dot segments does
    // (GHSA-5mrg-vq2h-6j3w). The server base is held to the same rule as the
    // canonical request path, literal and escaped.
    for server in [
        "/v1/..;/admin",
        "/v1/..;jsessionid=1/admin",
        "/v1/.;x/admin",
        "/v1/%2e%2e;/admin",
        "/v1/..%3B/admin",
        "https://api.example.com/v1/..;/admin",
    ] {
        let spec = format!(
            r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Parameter Traversal", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "{server}"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
            proxy = proxy_block()
        );

        let err = extract_err(&spec);
        assert!(
            matches!(
                err,
                ExtractError::MalformedExtension {
                    which: "servers",
                    ..
                }
            ),
            "{server:?}: path-parameter traversal pathname must fail closed: {err}"
        );
    }
}

#[test]
fn non_canonical_server_base_segment_fails_closed() {
    // Operation matchers are compared against the canonical request path, so
    // a base segment the request boundary would refuse or rewrite can never
    // match (GHSA-fcqw-793q-wg5x): an empty segment, a segment that is empty
    // before its `;`, or an escape that survives URL parsing.
    for server in [
        "/v1//admin",
        "https://api.example.com/v1//admin",
        "/v1/;x/admin",
        "/v1/%3Bx/admin",
        "/v1/%61pi",
        "/v1/a b",
    ] {
        let spec = format!(
            r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Non-canonical Base", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "{server}"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
            proxy = proxy_block()
        );

        let err = extract_err(&spec);
        assert!(
            matches!(
                err,
                ExtractError::MalformedExtension {
                    which: "servers",
                    ..
                }
            ),
            "{server:?}: non-canonical server base must fail closed: {err}"
        );
    }
}

#[test]
fn relative_non_absolute_server_url_resolves_from_synthetic_document_root() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Relative Unsafe", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "v1"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/v1/pets".to_string(),
            "^/v1/pets$".to_string()
        )]
    );
}

#[test]
fn malformed_absolute_server_authority_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Malformed Authority", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [{{"url": "https://[::1/v1"}}],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "malformed absolute authority must fail closed: {err}"
    );
}

#[test]
fn swagger_base_path_rejects_absolute_url() {
    let spec = format!(
        r##"{{
  "swagger": "2.0",
  "info": {{"title": "Bad Swagger Base", "version": "1.0.0"}},
  "basePath": "https://api.example.com/v1",
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "basePath",
                ..
            }
        ),
        "Swagger basePath absolute URL must fail closed: {err}"
    );
}

#[test]
fn empty_servers_array_fails_closed() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "Empty Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "servers": [],
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let err = extract_err(&spec);
    assert!(
        matches!(
            err,
            ExtractError::MalformedExtension {
                which: "servers",
                ..
            }
        ),
        "empty servers array must fail closed: {err}"
    );
}

#[test]
fn no_servers_keeps_raw_paths_key_matcher() {
    let spec = format!(
        r##"{{
  "openapi": "3.1.0",
  "info": {{"title": "No Servers", "version": "1.0.0"}},
  "x-ferrum-validate": true,
  "x-ferrum-proxy": {proxy},
  "paths": {{
    "/pets": {{
      "get": {{"responses": {{"200": {{"description": "ok"}}}}}}
    }}
  }}
}}"##,
        proxy = proxy_block()
    );

    let config = extract_validator_config(&spec);
    assert_eq!(
        op_templates(&config),
        vec![(
            "GET".to_string(),
            "/pets".to_string(),
            "^/pets$".to_string()
        )]
    );
}

/// Where a `servers` array may sit in a document.
#[derive(Debug, Clone, Copy)]
enum ServersAt {
    Root,
    PathItem,
    Operation,
}

const SERVER_LEVELS: [ServersAt; 3] = [ServersAt::Root, ServersAt::PathItem, ServersAt::Operation];

/// The extensions whose generators expand server URLs.
const SERVER_CONSUMERS: [&str; 2] = ["x-ferrum-validate", "x-ferrum-mcp"];

fn spec_with_servers(extension: &str, level: ServersAt, servers: Value) -> Value {
    let mut spec = json!({
        "openapi": "3.1.0",
        "info": {"title": "Servers", "version": "1.0.0"},
        "x-ferrum-proxy": {
            "id": "server-base-proxy",
            "listen_path": "/mounted",
            "backend_host": "backend.internal",
            "backend_port": 443
        },
        "paths": {
            "/pets": {
                "get": {
                    "operationId": "listPets",
                    "responses": {"200": {"description": "ok"}}
                }
            }
        }
    });
    spec[extension] = json!(true);
    match level {
        ServersAt::Root => spec["servers"] = servers,
        ServersAt::PathItem => spec["paths"]["/pets"]["servers"] = servers,
        ServersAt::Operation => spec["paths"]["/pets"]["get"]["servers"] = servers,
    }
    spec
}

/// A server whose URL expands to exactly `bytes`, from far less text.
fn server_expanding_to(bytes: usize) -> Value {
    let fixed = "/v1?q=".len();
    let repeated = 64;
    let filler = bytes - fixed - 10 * repeated;
    json!([{
        "url": format!("/v1?q={}{{last}}", "{part}".repeat(10)),
        "variables": {
            "part": {"default": "p".repeat(repeated)},
            "last": {"default": "l".repeat(filler)}
        }
    }])
}

#[test]
fn expanded_server_urls_are_bounded_at_every_level() {
    for extension in SERVER_CONSUMERS {
        for level in SERVER_LEVELS {
            let spec = spec_with_servers(extension, level, server_expanding_to(2048));
            extract(spec.to_string().as_bytes(), Some(SpecFormat::Json), "prod")
                .unwrap_or_else(|error| panic!("{extension} {level:?}: {error}"));

            let spec = spec_with_servers(extension, level, server_expanding_to(2049));
            let error = extract_err(&spec.to_string());
            assert!(
                matches!(
                    error,
                    ExtractError::MalformedExtension {
                        which: "servers",
                        ..
                    }
                ),
                "{extension} {level:?}: {error}"
            );
            assert!(
                error.to_string().contains("must not exceed 2048 bytes"),
                "{extension} {level:?}: {error}"
            );
        }
    }
}

#[test]
fn an_overlong_server_url_error_stays_short() {
    let repeated = json!([{
        "url": format!("/{}", "{a}".repeat(600)),
        "variables": {"a": {"default": "x".repeat(200_000)}}
    }]);
    let literal = json!([{"url": format!("/{}", "x".repeat(200_000))}]);
    for servers in [repeated, literal] {
        for level in SERVER_LEVELS {
            let spec = spec_with_servers("x-ferrum-validate", level, servers.clone());
            let message = extract_err(&spec.to_string()).to_string();
            assert!(message.contains("must not exceed"), "{level:?}");
            assert!(message.len() < 1024, "{level:?}: {} bytes", message.len());
        }
    }

    // Swagger 2.0 has one base path, held to the same length.
    let swagger = json!({
        "swagger": "2.0",
        "info": {"title": "Servers", "version": "1.0.0"},
        "x-ferrum-validate": true,
        "x-ferrum-proxy": {
            "id": "server-base-proxy",
            "backend_host": "backend.internal",
            "backend_port": 443
        },
        "basePath": format!("/{}", "x".repeat(2048)),
        "paths": {"/pets": {"get": {"responses": {"200": {"description": "ok"}}}}}
    });
    let message = extract_err(&swagger.to_string()).to_string();
    assert!(message.contains("must not exceed"), "{message}");
}

#[test]
fn errors_quote_long_document_locations_in_part() {
    let mut spec = spec_with_servers("x-ferrum-validate", ServersAt::PathItem, json!([]));
    let path_item = spec["paths"]["/pets"].take();
    spec["paths"] = json!({ format!("/{}", "x".repeat(100_000)): path_item });
    let message = extract_err(&spec.to_string()).to_string();
    assert!(message.contains("must not be an empty array"));
    assert!(message.len() < 1024, "{} bytes", message.len());

    let error = ExtractError::SchemaTooLarge {
        location: "é".repeat(100_000),
    };
    assert!(error.to_string().len() < 1024);
}

#[test]
fn server_urls_across_a_document_share_one_expansion_budget() {
    let document = |paths: usize| {
        let servers: Vec<Value> = (0..32)
            .map(|_| {
                json!({
                    "url": format!("/v1?q={}", "{a}".repeat(20)),
                    "variables": {"a": {"default": "x".repeat(100)}}
                })
            })
            .collect();
        let mut spec = spec_with_servers("x-ferrum-validate", ServersAt::Root, json!([]));
        spec.as_object_mut().expect("object").remove("servers");
        spec["paths"] = (0..paths)
            .map(|index| {
                (
                    format!("/p{index}"),
                    json!({
                        "servers": servers,
                        "get": {"responses": {"200": {"description": "ok"}}}
                    }),
                )
            })
            .collect::<serde_json::Map<String, Value>>()
            .into();
        spec.to_string()
    };

    let config = extract_validator_config(&document(20));
    assert_eq!(op_templates(&config).len(), 20);

    // Each URL is within its own limit; together they are not.
    let error = extract_err(&document(500));
    assert!(
        matches!(&error, ExtractError::SchemaTooLarge { location } if location.ends_with(".servers")),
        "{error}"
    );
}

#[test]
fn a_repeated_server_variable_is_substituted_everywhere() {
    let servers = json!([{
        "url": "https://{region}.example.com/{version}/{region}",
        "variables": {
            "region": {"default": "eu", "enum": ["eu", "us"]},
            "version": {"default": "v2"}
        }
    }]);
    let spec = spec_with_servers("x-ferrum-validate", ServersAt::Root, servers);
    let config = extract_validator_config(&spec.to_string());
    assert_eq!(
        config["operations"][0]["path_template"],
        "/mounted/v2/eu/pets"
    );
}
