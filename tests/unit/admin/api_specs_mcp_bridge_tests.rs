//! `x-ferrum-mcp` generation (issue #5906): an OpenAPI 3.x document's
//! operations become a proxy-scoped `mcp_gateway` OpenAPI bridge server.

use ferrum_edge::admin::api_specs::{ExtractError, SpecFormat, extract};
use ferrum_edge::config::types::{PluginConfig, PluginScope};
use ferrum_edge::plugins::create_plugin;
use serde_json::{Value, json};

fn spec(extension: Value, paths: Value) -> Value {
    json!({
        "openapi": "3.1.0",
        "info": { "title": "Pets API", "version": "1.0.0" },
        "servers": [{ "url": "https://pets.example.com/v1" }],
        "x-ferrum-mcp": extension,
        "x-ferrum-proxy": {
            "id": "pets-proxy",
            "listen_path": "/pets-api",
            "backend_host": "pets.internal",
            "backend_port": 8080
        },
        "components": {
            "parameters": {
                "PetId": {
                    "name": "petId",
                    "in": "path",
                    "required": true,
                    "schema": { "$ref": "#/components/schemas/Id" }
                }
            },
            "schemas": {
                "Id": { "type": "string", "minLength": 1 },
                "Pet": {
                    "type": "object",
                    "required": ["name"],
                    "properties": { "name": { "type": "string" } }
                }
            }
        },
        "paths": paths
    })
}

fn pet_paths() -> Value {
    json!({
        "/pets/{petId}": {
            "parameters": [{ "$ref": "#/components/parameters/PetId" }],
            "get": {
                "operationId": "getPet",
                "summary": "Get a pet",
                "tags": ["read"],
                "parameters": [
                    { "name": "verbose", "in": "query", "schema": { "type": "boolean" } },
                    { "name": "X-Trace-Tag", "in": "header", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": {
                        "description": "the pet",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/Pet" }
                            }
                        }
                    }
                }
            },
            "delete": {
                "operationId": "deletePet",
                "tags": ["write"],
                "responses": { "204": { "description": "deleted" } }
            },
            "head": {
                "operationId": "headPet",
                "responses": { "200": { "description": "exists" } }
            }
        },
        "/pets": {
            "post": {
                "operationId": "create pet!",
                "tags": ["write"],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/Pet" } }
                    }
                },
                "responses": { "201": { "description": "created" } }
            }
        }
    })
}

fn extract_value(document: &Value) -> Result<Vec<PluginConfig>, ExtractError> {
    let body = serde_json::to_vec(document).unwrap();
    extract(&body, Some(SpecFormat::Json), "prod").map(|(bundle, _)| bundle.plugins)
}

fn generated_gateway(document: &Value) -> Value {
    let plugins = extract_value(document).expect("spec extraction must succeed");
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.plugin_name == "mcp_gateway")
        .expect("a generated mcp_gateway plugin");
    assert_eq!(plugin.scope, PluginScope::Proxy);
    assert_eq!(plugin.proxy_id.as_deref(), Some("pets-proxy"));
    let fields = plugin.validate_fields();
    assert!(fields.is_ok(), "{fields:?}");
    plugin.config.clone()
}

fn has_gateway(plugins: &[PluginConfig]) -> bool {
    plugins.iter().any(|p| p.plugin_name == "mcp_gateway")
}

fn extract_error(document: &Value) -> String {
    match extract_value(document) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("spec extraction must fail"),
    }
}

fn operation<'a>(config: &'a Value, name: &str) -> &'a Value {
    config["servers"]["openapi"]["openapi"]["operations"]
        .as_array()
        .expect("operations array")
        .iter()
        .find(|operation| operation["name"] == name)
        .unwrap_or_else(|| panic!("no generated operation {name}: {config}"))
}

fn operation_names(config: &Value) -> Vec<String> {
    let mut names: Vec<String> = config["servers"]["openapi"]["openapi"]["operations"]
        .as_array()
        .expect("operations array")
        .iter()
        .map(|operation| operation["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn x_ferrum_mcp_generates_a_constructible_proxy_scoped_gateway() {
    let extension = json!({ "namespace": "pets", "include": { "tags": ["read", "write"] } });
    let config = generated_gateway(&spec(extension, pet_paths()));
    assert_eq!(config["mode"], "aggregate_router");
    assert_eq!(config["endpoint"]["path"], "/pets-api/mcp");
    assert_eq!(config["servers"]["openapi"]["namespace"], "pets");
    assert!(config["servers"]["openapi"].get("upstream_url").is_none());
    // HEAD is not selected (and never bridged); the invalid operationId is
    // sanitized.
    assert_eq!(
        operation_names(&config),
        vec!["create_pet", "deletePet", "getPet"]
    );

    let get = operation(&config, "getPet");
    assert_eq!(get["method"], "GET");
    // Listen prefix + first server pathname + Paths key. The server URL's
    // scheme and host never enter the generated config.
    assert_eq!(get["path"], "/pets-api/v1/pets/{petId}");
    assert!(!config.to_string().contains("pets.example.com"));
    assert_eq!(get["title"], "Get a pet");
    let parameters = get["parameters"].as_array().unwrap();
    let path_parameter = parameters
        .iter()
        .find(|parameter| parameter["name"] == "petId")
        .expect("the Path Item parameter is inherited");
    assert_eq!(path_parameter["in"], "path");
    assert_eq!(path_parameter["required"], json!(true));
    let expected = json!({ "type": "string", "minLength": 1 });
    assert_eq!(path_parameter["schema"], expected);
    assert_eq!(get["output_schema"]["type"], "object");
    assert_eq!(get["output_schema"]["required"], json!(["name"]));

    let create = operation(&config, "create_pet");
    assert_eq!(create["method"], "POST");
    assert_eq!(create["request_body"]["required"], json!(true));
    let body_schema = &create["request_body"]["schema"];
    assert_eq!(body_schema["required"], json!(["name"]));
    assert!(create.get("output_schema").is_none());

    let plugin = create_plugin("mcp_gateway", &config).unwrap();
    assert!(plugin.is_some(), "the generated config must construct");
}

#[test]
fn x_ferrum_mcp_selection_honours_include_exclude_and_operation_overrides() {
    let extension = json!({
        "include": { "tags": ["write"] },
        "exclude": { "operations": ["deletePet"] }
    });
    let config = generated_gateway(&spec(extension, pet_paths()));
    assert_eq!(operation_names(&config), vec!["create_pet"]);

    let mut paths = pet_paths();
    paths["/pets/{petId}"]["get"]["x-ferrum-mcp"] = json!({
        "name": "fetch_pet",
        "description": "Fetch one pet",
        "annotations": { "openWorldHint": false }
    });
    paths["/pets/{petId}"]["delete"]["x-ferrum-mcp"] = json!(false);
    let config = generated_gateway(&spec(json!(true), paths));
    // No `include`: only GET operations are published.
    assert_eq!(operation_names(&config), vec!["fetch_pet"]);
    let fetch = operation(&config, "fetch_pet");
    assert_eq!(fetch["description"], "Fetch one pet");
    assert_eq!(fetch["annotations"], json!({ "openWorldHint": false }));

    // An explicit per-operation expose wins over document selection.
    let mut paths = pet_paths();
    paths["/pets/{petId}"]["delete"]["x-ferrum-mcp"] = json!({ "expose": true });
    let extension = json!({ "include": { "operations": ["getPet"] } });
    let config = generated_gateway(&spec(extension, paths));
    assert_eq!(operation_names(&config), vec!["deletePet", "getPet"]);
}

#[test]
fn x_ferrum_mcp_refuses_reserved_header_parameters_at_generation() {
    for name in [
        "Authorization",
        "cookie",
        "Host",
        "X-Forwarded-For",
        "x_consumer_role",
        "Mcp-Session-Id",
        "X-HTTP-Method-Override",
        "X-Original-URL",
        "True-Client-IP",
        "traceparent",
        "Range",
        "X-Envoy-Original-Path",
    ] {
        let mut paths = pet_paths();
        paths["/pets/{petId}"]["get"]["parameters"][1]["name"] = json!(name);
        let error = extract_error(&spec(json!(true), paths));
        assert!(error.contains("reserved request header"), "{name}: {error}");
        assert!(error.contains("x-ferrum-mcp"), "{name}: {error}");
    }
    // Excluding the operation is the documented way to proceed.
    let mut paths = pet_paths();
    paths["/pets/{petId}"]["get"]["parameters"][1]["name"] = json!("Authorization");
    paths["/pets/{petId}"]["get"]["x-ferrum-mcp"] = json!(false);
    paths["/pets"]["post"]["x-ferrum-mcp"] = json!(true);
    let config = generated_gateway(&spec(json!(true), paths));
    assert_eq!(operation_names(&config), vec!["create_pet"]);
}

#[test]
fn x_ferrum_mcp_refuses_unserializable_operations_with_clear_errors() {
    let cases: Vec<(&str, Value)> = vec![
        (
            "serializes only path, query, and header",
            json!({ "name": "session", "in": "cookie", "schema": { "type": "string" } }),
        ),
        (
            "uses `content`",
            json!({ "name": "filter", "in": "query", "content": { "application/json": {} } }),
        ),
        (
            "non-default `style`",
            json!({
                "name": "ids",
                "in": "query",
                "style": "pipeDelimited",
                "schema": { "type": "array" }
            }),
        ),
        (
            "`explode: false`",
            json!({
                "name": "ids",
                "in": "query",
                "explode": false,
                "schema": { "type": "array" }
            }),
        ),
        ("has no `schema`", json!({ "name": "q", "in": "query" })),
    ];
    for (needle, parameter) in cases {
        let mut paths = pet_paths();
        paths["/pets/{petId}"]["get"]["parameters"][1] = parameter;
        let error = extract_error(&spec(json!(true), paths));
        assert!(error.contains(needle), "{needle}: {error}");
    }

    let mut paths = pet_paths();
    paths["/pets"]["post"]["x-ferrum-mcp"] = json!(true);
    paths["/pets"]["post"]["requestBody"]["content"] =
        json!({ "application/xml": { "schema": { "type": "object" } } });
    let error = extract_error(&spec(json!(true), paths));
    assert!(error.contains("sends JSON bodies only"), "{error}");

    let mut paths = pet_paths();
    paths["/pets/{petId}"]["head"]["x-ferrum-mcp"] = json!(true);
    let error = extract_error(&spec(json!(true), paths));
    assert!(
        error.contains("only GET, POST, PUT, PATCH, and DELETE"),
        "{error}"
    );

    let mut paths = pet_paths();
    paths["/pets"]["post"]["x-ferrum-mcp"] = json!({ "name": "getPet", "expose": true });
    let error = extract_error(&spec(json!(true), paths));
    assert!(error.contains("another operation already uses"), "{error}");
}

#[test]
fn x_ferrum_mcp_extension_is_closed_and_validated() {
    let error = extract_error(&spec(json!({ "namespcae": "pets" }), pet_paths()));
    assert!(error.contains("unknown configuration key"), "{error}");
    assert!(
        error.contains("namespace"),
        "a spelling suggestion: {error}"
    );

    let error = extract_error(&spec(json!({ "namespace": "pets.v1" }), pet_paths()));
    assert!(error.contains("`x-ferrum-mcp.namespace`"), "{error}");

    let error = extract_error(&spec(json!("yes"), pet_paths()));
    assert!(
        error.contains("expected true, false, or an object"),
        "{error}"
    );

    let extension = json!({ "endpoint": { "path": "/elsewhere/mcp" } });
    let error = extract_error(&spec(extension, pet_paths()));
    assert!(error.contains("under the proxy's `listen_path`"), "{error}");

    let extension = json!({ "include": { "operations": ["missing"] } });
    let error = extract_error(&spec(extension, pet_paths()));
    assert!(
        error.contains("selected no bridgeable operations"),
        "{error}"
    );
}

#[test]
fn x_ferrum_mcp_absent_or_disabled_generates_nothing() {
    for extension in [json!(false), Value::Null, json!({ "enabled": false })] {
        let plugins = extract_value(&spec(extension, pet_paths())).unwrap();
        assert!(!has_gateway(&plugins));
    }
}

#[test]
fn x_ferrum_mcp_refuses_swagger_2_and_x_ferrum_validate_composition() {
    let mut document = spec(json!(true), pet_paths());
    document["x-ferrum-validate"] = json!(true);
    let error = extract_error(&document);
    assert!(
        error.contains("cannot be combined with `x-ferrum-validate`"),
        "{error}"
    );

    let swagger = json!({
        "swagger": "2.0",
        "info": { "title": "Legacy", "version": "1" },
        "x-ferrum-mcp": true,
        "x-ferrum-proxy": {
            "id": "legacy",
            "listen_path": "/legacy",
            "backend_host": "legacy.internal",
            "backend_port": 8080
        },
        "paths": { "/items": { "get": { "responses": { "200": { "description": "ok" } } } } }
    });
    let error = extract_error(&swagger);
    assert!(error.contains("OpenAPI 3.x"), "{error}");
}

#[test]
fn x_ferrum_mcp_merges_into_an_embedded_mcp_gateway() {
    let mut document = spec(json!({ "namespace": "pets" }), pet_paths());
    document["x-ferrum-plugins"] = json!([{
        "id": "pets-mcp",
        "plugin_name": "mcp_gateway",
        "config": {
            "mode": "aggregate_router",
            "policy": {
                "default_action": "deny",
                "tools": {
                    "pets.getPet": { "action": "allow", "allowed_groups": ["pet-readers"] }
                }
            }
        }
    }]);
    let plugins = extract_value(&document).unwrap();
    let gateways: Vec<_> = plugins
        .iter()
        .filter(|plugin| plugin.plugin_name == "mcp_gateway")
        .collect();
    assert_eq!(gateways.len(), 1, "merged, not duplicated");
    let config = &gateways[0].config;
    assert_eq!(gateways[0].id, "pets-mcp");
    assert_eq!(config["policy"]["default_action"], "deny");
    assert_eq!(config["endpoint"]["path"], "/pets-api/mcp");
    assert!(config["servers"]["openapi"]["openapi"]["operations"].is_array());
    assert!(create_plugin("mcp_gateway", config).unwrap().is_some());

    document["x-ferrum-plugins"][0]["config"]["servers"] = json!({
        "openapi": { "upstream_url": "http://mcp.internal/mcp", "namespace": "other" }
    });
    let error = extract_error(&document);
    assert!(error.contains("reserved"), "{error}");

    document["x-ferrum-plugins"][0]["config"] = json!({ "mode": "transparent_proxy" });
    let error = extract_error(&document);
    assert!(error.contains("`aggregate_router`"), "{error}");
}

#[test]
fn x_ferrum_mcp_publishes_only_get_operations_without_explicit_selection() {
    // `true`, and an object with no `include`, publish GET operations only:
    // route-level method and path policy sees the MCP request, never the
    // bridged one, so a mutating operation needs an explicit opt-in.
    for extension in [json!(true), json!({ "namespace": "pets" })] {
        let config = generated_gateway(&spec(extension, pet_paths()));
        assert_eq!(operation_names(&config), vec!["getPet"]);
    }

    let mut paths = pet_paths();
    paths["/pets/{petId}"]["delete"]["x-ferrum-mcp"] = json!(true);
    let config = generated_gateway(&spec(json!(true), paths));
    assert_eq!(operation_names(&config), vec!["deletePet", "getPet"]);

    let extension = json!({ "include": { "operations": ["create pet!"] } });
    let config = generated_gateway(&spec(extension, pet_paths()));
    assert_eq!(operation_names(&config), vec!["create_pet"]);

    // The generated gateway still allows what it publishes.
    let config = generated_gateway(&spec(json!(true), pet_paths()));
    assert_eq!(config["policy"]["default_action"], "allow");
}

#[test]
fn x_ferrum_mcp_refuses_operations_the_route_does_not_allow() {
    let extension = json!({ "include": { "tags": ["read", "write"] } });
    let mut document = spec(extension.clone(), pet_paths());
    document["x-ferrum-proxy"]["allowed_methods"] = json!(["GET", "POST"]);
    let error = extract_error(&document);
    assert!(error.contains("allowed_methods"), "{error}");
    assert!(error.contains("delete"), "names the operation: {error}");

    let mut document = spec(extension.clone(), pet_paths());
    document["x-ferrum-proxy"]["allowed_methods"] = json!(["GET", "DELETE"]);
    let error = extract_error(&document);
    assert!(error.contains("to allow POST"), "{error}");

    let mut document = spec(extension, pet_paths());
    document["x-ferrum-proxy"]["allowed_methods"] = json!(["get", "post", "delete"]);
    let config = generated_gateway(&document);
    assert_eq!(
        operation_names(&config),
        vec!["create_pet", "deletePet", "getPet"]
    );
}

#[test]
fn x_ferrum_mcp_forward_request_headers_reach_the_generated_bridge() {
    let extension = json!({ "forward_request_headers": ["X-Api-Version"] });
    let config = generated_gateway(&spec(extension, pet_paths()));
    let bridge = &config["servers"]["openapi"]["openapi"];
    assert_eq!(bridge["forward_request_headers"], json!(["X-Api-Version"]));
    assert!(create_plugin("mcp_gateway", &config).unwrap().is_some());

    // A reserved name is refused when the generated plugin is admitted.
    let extension = json!({ "forward_request_headers": ["Authorization"] });
    let config = generated_gateway(&spec(extension, pet_paths()));
    let error = match create_plugin("mcp_gateway", &config) {
        Err(error) => error,
        Ok(_) => panic!("a reserved forwarded header must be refused"),
    };
    assert!(error.contains("reserved request header"), "{error}");

    let extension = json!({ "forward_request_headers": "x-api-version" });
    let error = extract_error(&spec(extension, pet_paths()));
    assert!(error.contains("forward_request_headers"), "{error}");
}

/// One GET operation, bridged or (with `x-ferrum-mcp: false`) left out of the
/// generated catalog.
fn plain_get(operation_id: &str, bridged: bool) -> Value {
    json!({
        "get": {
            "operationId": operation_id,
            "x-ferrum-mcp": bridged,
            "responses": { "200": { "description": "ok" } }
        }
    })
}

#[test]
fn x_ferrum_mcp_endpoint_scope_is_checked_like_the_runtime_claim() {
    // Issue #7406: `mcp_gateway` claims its endpoint subtree ASCII
    // case-insensitively and across `%`-encoded suffixes, and answers 404
    // there, so every operation of the document (bridged or not) whose path
    // falls inside that claim is refused at import.
    let extension = json!({ "endpoint": { "path": "/pets-api/v1/mcp" } });
    for (path, bridged) in [
        ("/MCP", false),
        ("/Mcp/status", false),
        ("/mcp%2Fitems", false),
        // Conservative: an expression inside a segment may be empty for a
        // direct client of an unbridged operation.
        ("/mcp{suffix}", false),
        ("/mcp/", false),
        ("/MCP/status", true),
        // The runtime claim reads the canonical request path.
        ("/%6d%63p", false),
        ("/mc%70/items", false),
        // A path parameter can spell the endpoint segment.
        ("/{name}/status", false),
        ("/m{rest}", false),
        // A literal run that is not a whole segment (the `.` here) does not
        // stop the other runs from being decoded.
        ("/mc%70/{name}.{ext}", false),
    ] {
        let mut paths = pet_paths();
        paths[path] = plain_get("shadowed", bridged);
        let error = extract_error(&spec(extension.clone(), paths));
        assert!(
            error.contains("overlaps an operation path"),
            "{path}: {error}"
        );
    }

    // A bridged operation whose path parameter can spell the endpoint: the
    // tool call `{"name": "MCP"}` would reach a path direct clients get 404 on.
    let mut paths = pet_paths();
    paths["/{name}/status"] = json!({
        "get": {
            "operationId": "status",
            "parameters": [{
                "name": "name",
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }],
            "responses": { "200": { "description": "ok" } }
        }
    });
    let error = extract_error(&spec(extension.clone(), paths));
    assert!(error.contains("overlaps an operation path"), "{error}");

    // Disjoint siblings and an operation above the endpoint stay importable.
    for path in ["/mcpx", "/mcp-tools/items", "/", "/v{n}", "/%41bc"] {
        let mut paths = pet_paths();
        paths[path] = plain_get("sibling", false);
        let config = generated_gateway(&spec(extension.clone(), paths));
        assert_eq!(config["endpoint"]["path"], "/pets-api/v1/mcp", "{path}");
        assert!(create_plugin("mcp_gateway", &config).unwrap().is_some());
    }
}

#[test]
fn x_ferrum_mcp_embedded_gateway_cannot_move_the_validated_endpoint() {
    // GHSA-26x8-8jq5-f73p: the generated `endpoint.path` was checked against
    // the proxy's `listen_path` and the document's operations; an embedded
    // `mcp_gateway` entry may not replace it with an unchecked path.
    for override_path in ["/internal/mcp", "/pets-api/v1/pets", "/PETS-API/mcp"] {
        let mut document = spec(json!({ "namespace": "pets" }), pet_paths());
        document["x-ferrum-plugins"] = json!([{
            "id": "pets-mcp",
            "plugin_name": "mcp_gateway",
            "config": {
                "mode": "aggregate_router",
                "endpoint": { "path": override_path }
            }
        }]);
        let error = extract_error(&document);
        assert!(
            error.contains("may not set a different `endpoint.path`"),
            "{override_path}: {error}"
        );
    }

    let mut document = spec(json!({ "namespace": "pets" }), pet_paths());
    document["x-ferrum-plugins"] = json!([{
        "id": "pets-mcp",
        "plugin_name": "mcp_gateway",
        "config": { "mode": "aggregate_router", "endpoint": "/internal/mcp" }
    }]);
    let error = extract_error(&document);
    assert!(error.contains("`endpoint` must be an object"), "{error}");

    // Other endpoint keys still merge, and restating the validated path is
    // harmless.
    let mut document = spec(json!({ "namespace": "pets" }), pet_paths());
    document["x-ferrum-plugins"] = json!([{
        "id": "pets-mcp",
        "plugin_name": "mcp_gateway",
        "config": {
            "mode": "aggregate_router",
            "endpoint": { "path": "/pets-api/mcp", "protocol_versions": ["2025-11-25"] }
        }
    }]);
    let plugins = extract_value(&document).unwrap();
    let gateway = plugins
        .iter()
        .find(|plugin| plugin.plugin_name == "mcp_gateway")
        .expect("merged gateway");
    assert_eq!(gateway.config["endpoint"]["path"], "/pets-api/mcp");
    assert_eq!(
        gateway.config["endpoint"]["protocol_versions"],
        json!(["2025-11-25"])
    );
    assert!(
        create_plugin("mcp_gateway", &gateway.config)
            .unwrap()
            .is_some()
    );

    let mut document = spec(json!({ "namespace": "pets" }), pet_paths());
    document["x-ferrum-plugins"] = json!([{
        "id": "pets-mcp",
        "plugin_name": "mcp_gateway",
        "config": {
            "mode": "aggregate_router",
            "endpoint": { "protocol_versions": ["2025-11-25"] }
        }
    }]);
    let plugins = extract_value(&document).unwrap();
    let gateway = plugins
        .iter()
        .find(|plugin| plugin.plugin_name == "mcp_gateway")
        .expect("merged gateway");
    assert_eq!(gateway.config["endpoint"]["path"], "/pets-api/mcp");
}

#[test]
fn x_ferrum_mcp_endpoint_overlap_checks_every_server_base() {
    // Every effective server base exposes the operation on this proxy, so an
    // overlap under a non-first base is refused too (the bridge itself
    // dispatches under the first base only), whichever level declares it.
    let servers = json!([
        { "url": "https://pets.example.com/v1" },
        { "url": "https://pets.example.com/mcp" }
    ]);
    let extension = json!({ "endpoint": { "path": "/pets-api/mcp" } });

    let mut document = spec(extension.clone(), pet_paths());
    document["servers"] = servers.clone();
    let error = extract_error(&document);
    assert!(
        error.contains("overlaps an operation path"),
        "root: {error}"
    );

    let mut paths = pet_paths();
    paths["/status"] = plain_get("status", false);
    paths["/status"]["servers"] = servers.clone();
    let error = extract_error(&spec(extension.clone(), paths));
    assert!(
        error.contains("overlaps an operation path"),
        "path item: {error}"
    );

    let mut paths = pet_paths();
    paths["/status"] = plain_get("status", false);
    paths["/status"]["get"]["servers"] = servers.clone();
    let error = extract_error(&spec(extension.clone(), paths));
    assert!(
        error.contains("overlaps an operation path"),
        "operation: {error}"
    );

    // The same document with disjoint bases imports, and the bridge keeps
    // dispatching under the first base.
    let mut paths = pet_paths();
    paths["/status"] = plain_get("status", false);
    paths["/status"]["get"]["servers"] = json!([
        { "url": "https://pets.example.com/v1" },
        { "url": "https://pets.example.com/v2" }
    ]);
    let config = generated_gateway(&spec(extension, paths));
    assert_eq!(
        operation(&config, "getPet")["path"],
        "/pets-api/v1/pets/{petId}"
    );
}

#[test]
fn x_ferrum_mcp_endpoint_overlap_work_is_bounded() {
    // Every operation is checked under every effective server base, so a
    // small document can ask for a large product of paths. Past a fixed
    // budget the import is refused instead of doing unbounded work.
    let servers: Vec<Value> = (0..300)
        .map(|index| json!({ "url": format!("https://pets.example.com/b{index}") }))
        .collect();
    let mut paths = pet_paths();
    for index in 0..220 {
        paths[format!("/unselected{index}").as_str()] = plain_get(&format!("op{index}"), false);
    }
    let mut document = spec(json!({ "namespace": "pets" }), paths);
    document["servers"] = Value::Array(servers);
    let error = extract_error(&document);
    assert!(error.contains("exceeds that budget"), "{error}");

    // The same shape well inside the budget imports.
    let servers: Vec<Value> = (0..20)
        .map(|index| json!({ "url": format!("https://pets.example.com/b{index}") }))
        .collect();
    let mut paths = pet_paths();
    for index in 0..20 {
        paths[format!("/unselected{index}").as_str()] = plain_get(&format!("op{index}"), false);
    }
    let mut document = spec(json!({ "namespace": "pets" }), paths);
    document["servers"] = Value::Array(servers);
    let config = generated_gateway(&document);
    assert_eq!(config["endpoint"]["path"], "/pets-api/mcp");
}

/// The Paths-key root `/` is the literal route key, trailing slash included,
/// exactly as the `x-ferrum-validate` generator maps it. Under a listen path
/// ending in `/`, a trimmed `/orders` would sit outside the route and every
/// call of the tool would be refused (#7683).
#[test]
fn x_ferrum_mcp_root_operation_keeps_the_literal_listen_path() {
    let paths = json!({
        "/": { "get": { "operationId": "root", "responses": { "200": { "description": "ok" } } } },
        "/items": { "get": { "operationId": "items", "responses": { "200": { "description": "ok" } } } }
    });
    for (listen_path, root_path, items_path, endpoint) in [
        ("/orders/", "/orders/", "/orders/items", "/orders/mcp"),
        ("/orders", "/orders", "/orders/items", "/orders/mcp"),
    ] {
        let mut document = spec(json!(true), paths.clone());
        let object = document.as_object_mut().unwrap();
        object.remove("servers");
        object["x-ferrum-proxy"]["listen_path"] = json!(listen_path);
        let config = generated_gateway(&document);
        assert_eq!(
            operation(&config, "root")["path"],
            root_path,
            "{listen_path}"
        );
        assert_eq!(
            operation(&config, "items")["path"],
            items_path,
            "{listen_path}"
        );
        assert_eq!(config["endpoint"]["path"], endpoint, "{listen_path}");
    }

    // A server base still joins without the listen path's trailing slash.
    let mut document = spec(json!(true), paths);
    document["x-ferrum-proxy"]["listen_path"] = json!("/orders/");
    let config = generated_gateway(&document);
    assert_eq!(operation(&config, "root")["path"], "/orders/v1");
}
