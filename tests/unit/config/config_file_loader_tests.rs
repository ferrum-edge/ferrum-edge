use ferrum_edge::config::file_loader::{load_config_from_file, reload_config_from_file};
use ferrum_edge::config::types::{AuthMode, BackendScheme, DispatchKind, PluginScope};
use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn file_admission_rejects_runtime_invalid_graphs_at_load_and_reload() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../fixtures/file_admission_cases.json")).unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut candidate: ferrum_edge::config::types::GatewayConfig =
            serde_json::from_value(case["config"].clone()).unwrap();
        candidate.normalize_fields();
        let shared_errors =
            ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(
                &candidate,
            );
        if let Some(expected) = case["expected_error"].as_str() {
            assert!(
                shared_errors.iter().any(|error| error.contains(expected)),
                "{name}: shared admission: {shared_errors:?}"
            );
        } else {
            assert!(shared_errors.is_empty(), "{name}: {shared_errors:?}");
        }
        for extension in [".json", ".yaml"] {
            let mut file = NamedTempFile::with_suffix(extension).unwrap();
            let contents = if extension == ".json" {
                serde_json::to_string(&case["config"]).unwrap()
            } else {
                serde_yaml::to_string(&case["config"]).unwrap()
            };
            write!(file, "{contents}").unwrap();
            let path = file.path().to_str().unwrap();
            let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
            for (operation, result) in [
                ("load", load_config_from_file(path, 30, &policy, "ferrum")),
                (
                    "reload",
                    reload_config_from_file(path, 30, &policy, "ferrum"),
                ),
            ] {
                if let Some(expected) = case["expected_error"].as_str() {
                    let error = result.expect_err(name).to_string();
                    assert!(
                        error.contains(expected),
                        "{name} {extension} {operation}: {error}"
                    );
                } else {
                    let config = result
                        .unwrap_or_else(|error| panic!("{name} {extension} {operation}: {error}"));
                    assert_eq!(config.proxies.len(), 1, "{name}");
                    assert_eq!(
                        config.plugin_configs.len(),
                        case["config"]["plugin_configs"].as_array().unwrap().len(),
                        "{name}"
                    );
                }
            }
        }
    }
}

#[test]
fn file_and_database_full_loads_keep_the_shared_rejecting_admission_gate() {
    // Behavioral coverage above and in the admin/CLI suites uses the same
    // fixtures. This wiring guard also covers Mongo without requiring a live
    // Mongo service in the unit lane, and prevents a new hand-maintained list
    // from silently dropping future shared rejection rules.
    for (name, source, start, end) in [
        (
            "file",
            include_str!("../../../src/config/file_loader.rs"),
            "fn decode_and_validate_document(",
            "/// Load and validate an owned file-mode candidate",
        ),
        (
            "SQL",
            include_str!("../../../src/config/db_loader.rs"),
            "pub async fn load_full_config_for_purpose(",
            "pub async fn load_namespace_snapshot(",
        ),
        (
            "Mongo",
            include_str!("../../../src/config/mongo_store.rs"),
            "async fn load_full_config_for_purpose(",
            "\n        async fn ",
        ),
    ] {
        let body = source.split_once(start).expect(name).1;
        let body = body.split_once(end).expect(name).0;
        assert!(
            body.contains("collect_rejecting_runtime_config_errors(&config)"),
            "{name} full load must inherit the shared rejecting-validator set"
        );
        if name == "file" {
            // The gate closes the shared decode core, so both the file loader
            // and the in-memory (fuzz) decode inherit it; the file loader
            // commits the MMDB handoff only after the core accepted the graph.
            assert!(
                !body.contains(".validate_plugin_file_dependencies("),
                "node-local MMDB checks stay out of the shared core"
            );
            let loader = source
                .split_once("pub fn load_config_from_file(")
                .unwrap()
                .1
                .split_once("/// Decode and validate a config document from in-memory bytes.")
                .unwrap()
                .0;
            let decoded = loader.find("decode_and_validate_document(").unwrap();
            let local_files = loader.find(".validate_plugin_file_dependencies(").unwrap();
            assert!(
                decoded < local_files,
                "a rejected graph must not publish an MMDB validation handoff"
            );
        }
    }
}

/// The production loader and the in-memory (fuzz) decode share ONE
/// decode-and-validate core. The fuzz copy was once a hand-maintained replica
/// and silently missed a later admission fix; this pins that neither entry
/// point grows its own parse/version/validator chain again, and that the core
/// keeps its load-bearing step order.
#[test]
fn file_and_in_memory_decode_share_one_decode_and_validate_core() {
    let source = include_str!("../../../src/config/file_loader.rs");
    let section = |start: &str, end: &str| -> &str {
        let body = source.split_once(start).expect(start).1;
        body.split_once(end).expect(end).0
    };
    let production = section(
        "pub fn load_config_from_file(",
        "/// Decode and validate a config document from in-memory bytes.",
    );
    let in_memory = section(
        "pub fn decode_and_validate_config_document(",
        "/// The decode-and-validate core shared by",
    );
    let core = section(
        "fn decode_and_validate_document(",
        "/// Load and validate an owned file-mode candidate",
    );

    for (name, wrapper, scope) in [
        (
            "file",
            production,
            "DocumentNamespaceScope::Filter(namespace)",
        ),
        ("in-memory", in_memory, "DocumentNamespaceScope::Unfiltered"),
    ] {
        assert!(
            wrapper.contains("decode_and_validate_document(") && wrapper.contains(scope),
            "{name} entry point must decode through the shared core with {scope}"
        );
        for owned_by_core in [
            "take_resource_counts_from_json",
            "migrate_in_memory",
            "from_yaml_value",
            "validate_all_fields_with_ip_policy",
            "validate_operator_provided_fields",
            "validate_unique_listen_paths",
        ] {
            assert!(
                !wrapper.contains(owned_by_core),
                "{name} entry point must not re-implement core step `{owned_by_core}`"
            );
        }
    }

    // Load-bearing order inside the core: the seal is checked against the
    // pre-filter document, field-level validators run on every namespace, and
    // the namespace filter runs before the cross-resource validators.
    let mut last = 0;
    for step in [
        "take_resource_counts_from_json",
        "migrate_in_memory",
        "validate_resource_counts(",
        "validate_all_fields_with_ip_policy",
        "plaintext_basic_auth_consumers",
        "validate_operator_provided_fields",
        "DocumentNamespaceScope::Filter(namespace) = namespace_scope",
        "config.known_namespaces = known",
        "config.proxies.retain(",
        "validate_unique_listen_paths",
        "validate_stream_proxies",
    ] {
        let at = core
            .find(step)
            .unwrap_or_else(|| panic!("core step `{step}` missing"));
        assert!(at >= last, "core step `{step}` moved out of order");
        last = at;
    }
}

// ============================================================================
// Basic Loading Tests
// ============================================================================

/// Issue #7218: file mode is fatal on invalid local config, so the CORS-style
/// `allowed_ws_origins: ["*"]` footgun and non-origin entries fail startup and
/// SIGHUP reload (database/CP/DP loads keep #5454's warn-only grandfathering).
#[test]
fn file_mode_refuses_star_and_non_origin_allowed_ws_origins_at_load_and_reload() {
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
    let document = |namespace: &str, origins: serde_json::Value| {
        serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "ws-proxy",
                "namespace": namespace,
                "listen_path": "/ws",
                "backend_scheme": "http",
                "backend_host": "localhost",
                "backend_port": 3000,
                "allowed_ws_origins": origins
            }],
            "consumers": [],
            "plugin_configs": []
        })
    };
    let cases = [
        ("star", "ferrum", serde_json::json!(["*"]), "is '*'"),
        (
            "star among literal origins",
            "ferrum",
            serde_json::json!(["https://app.example.com", " * "]),
            "allowed_ws_origins[1] is '*'",
        ),
        (
            "origin with a path",
            "ferrum",
            serde_json::json!(["https://app.example.com/path"]),
            "scheme://host[:port]",
        ),
        (
            "opaque null origin",
            "ferrum",
            serde_json::json!(["null"]),
            "scheme://host[:port]",
        ),
        // Every namespace in the file is checked, like the other field-level
        // validators, not only the namespace this gateway serves.
        (
            "star in another namespace",
            "tenant-b",
            serde_json::json!(["*"]),
            "is '*'",
        ),
    ];
    for (name, namespace, origins, expected) in cases {
        for extension in [".json", ".yaml"] {
            let doc = document(namespace, origins.clone());
            let mut file = NamedTempFile::with_suffix(extension).unwrap();
            let contents = if extension == ".json" {
                serde_json::to_string(&doc).unwrap()
            } else {
                serde_yaml::to_string(&doc).unwrap()
            };
            write!(file, "{contents}").unwrap();
            let path = file.path().to_str().unwrap();
            for (operation, result) in [
                ("load", load_config_from_file(path, 30, &policy, "ferrum")),
                (
                    "reload",
                    reload_config_from_file(path, 30, &policy, "ferrum"),
                ),
            ] {
                let error = format!("{:#}", result.expect_err(name));
                assert!(
                    error.contains("invalid `allowed_ws_origins` entry(ies)")
                        && error.contains(expected)
                        && error
                            .contains(ferrum_edge::config::types::ALLOWED_WS_ORIGINS_STAR_GUIDANCE),
                    "{name} {extension} {operation}: {error}"
                );
            }
        }
    }

    // Literal origins (and the empty allow-all list) still load.
    for origins in [
        serde_json::json!(["https://app.example.com", "wss://ws.example.com:8443"]),
        serde_json::json!([]),
    ] {
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(
            file,
            "{}",
            serde_json::to_string(&document("ferrum", origins.clone())).unwrap()
        )
        .unwrap();
        let config = load_config_from_file(file.path().to_str().unwrap(), 30, &policy, "ferrum")
            .unwrap_or_else(|error| panic!("{origins}: {error:#}"));
        assert_eq!(
            serde_json::to_value(&config.proxies[0].allowed_ws_origins).unwrap(),
            origins
        );
    }
}

#[test]
fn test_load_yaml_without_consumers_key() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
    assert!(config.consumers.is_empty());
}

#[test]
fn documented_file_mode_configuration_loads_and_validates() {
    let docs = include_str!("../../../docs/configuration.md");
    let section = docs
        .split("## File Mode Configuration Format")
        .nth(1)
        .expect("File Mode Configuration Format section exists");
    let yaml = section
        .split("```yaml")
        .nth(1)
        .and_then(|tail| tail.split("```").next())
        .expect("section contains a YAML example");
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("the documented file-mode YAML loads and validates");
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.consumers.len(), 1);
    assert_eq!(config.plugin_configs.len(), 2);
}

#[test]
fn documented_backend_mtls_mixed_configuration_loads_and_validates() {
    // docs/backend_mtls.md "Example 2: Mixed Configuration" writes a complete
    // file-mode config with a heredoc and starts the gateway on it unchanged.
    let docs = include_str!("../../../docs/backend_mtls.md");
    let section = docs
        .split("### Example 2: Mixed Configuration")
        .nth(1)
        .expect("Example 2: Mixed Configuration section exists");
    let yaml = section
        .split("cat > config.yaml << EOF\n")
        .nth(1)
        .and_then(|tail| tail.split("\nEOF\n").next())
        .expect("section writes config.yaml with a heredoc");
    // Point the documented certificate paths at real test material so source
    // validation runs against readable files. Each documented double-quoted
    // scalar is replaced with a single-quoted one, which YAML reads without
    // backslash escapes (Windows canonical paths contain backslashes).
    let single_quoted = |path: &str| {
        let path = std::fs::canonicalize(path).unwrap();
        format!("'{}'", path.to_str().unwrap().replace('\'', "''"))
    };
    let yaml = yaml
        .replace(
            "\"/etc/ssl/certs/secure-client.pem\"",
            &single_quoted("tests/certs/server.crt"),
        )
        .replace(
            "\"/etc/ssl/private/secure-client-key.pem\"",
            &single_quoted("tests/certs/server.key"),
        );
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("the documented backend mTLS mixed configuration loads and validates");
    assert_eq!(config.proxies.len(), 2);
    let secure = config
        .proxies
        .iter()
        .find(|proxy| proxy.id == "secure-api")
        .expect("secure-api proxy loads");
    assert!(secure.backend_tls_client_cert_path.is_some());
    assert!(secure.backend_tls_client_key_path.is_some());
}

/// First YAML block after `anchor` in `docs`, unchanged.
fn documented_yaml_example<'a>(docs: &'a str, anchor: &str) -> &'a str {
    docs.split_once(anchor)
        .and_then(|(_, section)| section.split_once("```yaml"))
        .and_then(|(_, tail)| tail.split_once("```"))
        .map(|(yaml, _)| yaml)
        .unwrap_or_else(|| panic!("a YAML example follows {anchor:?}"))
}

/// A partial example completed with the required top-level file-mode keys it
/// leaves out. Complete examples must be loaded without this.
fn complete_partial_example(yaml: &str) -> String {
    let mut document = yaml.to_string();
    for (key, line) in [
        ("version", "version: \"1\"\n"),
        ("proxies", "proxies: []\n"),
        ("plugin_configs", "plugin_configs: []\n"),
    ] {
        if !yaml.contains(&format!("\n{key}:")) {
            document.push_str(line);
        }
    }
    document
}

fn load_documented_yaml(yaml: &str) -> ferrum_edge::config::types::GatewayConfig {
    // The loader reads the compression admission policy from the process
    // environment, which parallel tests set to invalid values.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{yaml}").unwrap();
    load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap_or_else(|error| panic!("the documented example must load: {error:#}\n{yaml}"))
}

#[test]
fn documented_websocket_origin_example_loads_and_validates() {
    let config = load_documented_yaml(&complete_partial_example(documented_yaml_example(
        include_str!("../../../docs/routing.md"),
        "\n## WebSocket Origin admission\n",
    )));
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].backend_port, 443);
    assert_eq!(
        config.proxies[0].allowed_ws_origins,
        ["https://app.example.com"]
    );
    assert_eq!(config.plugin_configs.len(), 1);
}

#[test]
fn documented_functional_testing_basic_structure_loads_and_validates() {
    // This is a complete document, so it must load exactly as written.
    let config = load_documented_yaml(documented_yaml_example(
        include_str!("../../../docs/functional_testing_file_mode.md"),
        "\n### Basic YAML Structure\n",
    ));
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.consumers.len(), 1);
    assert_eq!(config.plugin_configs.len(), 1);
}

#[test]
fn documented_mesh_service_discovery_examples_load_and_validate() {
    for (docs, anchor, upstream_id) in [
        (
            include_str!("../../../docs/configuration.md"),
            "\n**Ferrum Mesh**:\n",
            "mesh-payments",
        ),
        (
            include_str!("../../../docs/mesh.md"),
            "\n### Gateway Mesh Service Discovery\n",
            "reviews-mesh",
        ),
    ] {
        let config = load_documented_yaml(&complete_partial_example(documented_yaml_example(
            docs, anchor,
        )));
        assert_eq!(config.upstreams.len(), 1);
        assert_eq!(config.upstreams[0].id, upstream_id);
        assert!(config.upstreams[0].targets.is_empty());
        assert!(config.upstreams[0].service_discovery.is_some());
    }
}

#[test]
fn documented_custom_plugin_examples_have_valid_scopes() {
    // `my_plugin` is a placeholder that no build registers, so this checks
    // everything except plugin construction.
    let guide = include_str!("../../../CUSTOM_PLUGINS.md");
    for (anchor, scope) in [
        ("\n## Plugin Configuration\n", PluginScope::Global),
        (
            "\nTo run the plugin for one proxy only,",
            PluginScope::Proxy,
        ),
    ] {
        let config: ferrum_edge::config::types::GatewayConfig = serde_yaml::from_str(
            &complete_partial_example(documented_yaml_example(guide, anchor)),
        )
        .unwrap_or_else(|error| panic!("the example after {anchor:?} parses: {error}"));
        assert_eq!(config.plugin_configs.len(), 1);
        assert_eq!(config.plugin_configs[0].scope, scope);
        assert_eq!(config.validate_all_fields(30), Ok(()));
        assert_eq!(config.validate_plugin_references(), Ok(()));
        if scope == PluginScope::Proxy {
            // Validation permits an unattached config, but the plugin only
            // runs when its target proxy lists it.
            let plugin = &config.plugin_configs[0];
            let proxy = config
                .proxies
                .iter()
                .find(|proxy| Some(&proxy.id) == plugin.proxy_id.as_ref())
                .expect("the example contains the target proxy");
            assert!(
                proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin.id),
                "the target proxy must list the proxy-scoped plugin config"
            );
        }
    }
}

#[test]
fn test_load_yaml_config() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].listen_path.as_deref(), Some("/api/v1"));
}

#[test]
fn test_load_json_config() {
    let json = r#"{
  "version": "1",
  "proxies": [{
    "id": "proxy-1",
    "listen_path": "/api/v1",
    "backend_scheme": "http",
    "backend_host": "localhost",
    "backend_port": 3000
  }],
  "consumers": [],
  "plugin_configs": []
}"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", json).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
}

#[test]
fn test_load_config_rejects_invalid_host_label_shapes() {
    let yaml = r#"
version: "1"
proxies:
  - id: "bad-host-proxy"
    hosts:
      - "api..example.com"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file-mode config loading must reject invalid host labels");
    let msg = err.to_string();
    assert!(
        msg.contains("invalid host"),
        "error should mention host validation, got: {msg}"
    );
}

#[test]
fn test_duplicate_listen_path_rejected() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
  - id: "proxy-2"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3001
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let result = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    );
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    assert!(error_msg.contains("duplicate") || error_msg.contains("Duplicate"));
}

// ============================================================================
// Full Configuration with All Components
// ============================================================================

#[test]
fn test_load_full_config_yaml() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-httpbin"
    name: "HTTPBin Proxy"
    listen_path: "/httpbin"
    backend_scheme: https
    backend_host: "httpbin.org"
    backend_port: 443
    strip_listen_path: true
    preserve_host_header: false
    backend_connect_timeout_ms: 5000
    backend_read_timeout_ms: 30000
    backend_write_timeout_ms: 30000
    backend_tls_verify_server_cert: true
    pool_idle_timeout_seconds: 120
    pool_tcp_keepalive_seconds: 45
    pool_http2_keep_alive_interval_seconds: 20
    pool_http2_keep_alive_timeout_seconds: 30
    auth_mode: single
    plugins: []

  - id: "proxy-multi-auth"
    listen_path: "/multi-auth"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3002
    auth_mode: multi
    plugins: []

consumers:
  - id: "consumer-alice"
    username: "alice"
    custom_id: "alice-001"
    credentials:
      keyauth:
        - key: "alice-secret-api-key-12345"
      jwt:
        - secret: "alice-jwt-secret-key-1234567890ab"
      basicauth:
        - password_hash: "hmac_sha256:0000000000000000000000000000000000000000000000000000000000000000"

  - id: "consumer-bob"
    username: "bob"
    custom_id: "bob-002"
    credentials:
      keyauth:
        - key: "bob-secret-api-key-67890"

plugin_configs:
  - id: "plugin-stdout"
    plugin_name: "stdout_logging"
    config: {}
    scope: global
    enabled: true

  - id: "plugin-keyauth"
    plugin_name: "key_auth"
    config:
      key_location: "header:X-API-Key"
    scope: proxy
    proxy_id: "proxy-multi-auth"
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    // Verify proxies
    assert_eq!(config.proxies.len(), 2);
    assert_eq!(config.proxies[0].id, "proxy-httpbin");
    assert_eq!(config.proxies[0].name, Some("HTTPBin Proxy".to_string()));
    assert_eq!(config.proxies[0].backend_scheme, Some(BackendScheme::Https));
    assert_eq!(config.proxies[0].backend_port, 443);
    assert!(config.proxies[0].strip_listen_path);
    assert!(!config.proxies[0].preserve_host_header);
    assert_eq!(config.proxies[0].backend_connect_timeout_ms, 5000);
    assert_eq!(config.proxies[0].auth_mode, AuthMode::Single);
    assert_eq!(config.proxies[0].pool_idle_timeout_seconds, Some(120));
    assert_eq!(config.proxies[0].pool_tcp_keepalive_seconds, Some(45));
    assert_eq!(config.proxies[1].auth_mode, AuthMode::Multi);

    // Verify consumers
    assert_eq!(config.consumers.len(), 2);
    assert_eq!(config.consumers[0].id, "consumer-alice");
    assert_eq!(config.consumers[0].username, "alice");
    assert_eq!(config.consumers[0].custom_id, Some("alice-001".to_string()));
    assert!(config.consumers[0].credentials.contains_key("keyauth"));
    assert!(config.consumers[0].credentials.contains_key("jwt"));
    assert!(config.consumers[0].credentials.contains_key("basicauth"));

    // Verify consumers have credentials
    assert_eq!(config.consumers[1].username, "bob");
    assert!(config.consumers[1].credentials.contains_key("keyauth"));

    // Verify plugin configs
    assert_eq!(config.plugin_configs.len(), 2);
    assert_eq!(config.plugin_configs[0].id, "plugin-stdout");
    assert_eq!(config.plugin_configs[0].plugin_name, "stdout_logging");
    assert_eq!(config.plugin_configs[0].scope, PluginScope::Global);
    assert!(config.plugin_configs[0].enabled);
    assert_eq!(config.plugin_configs[1].scope, PluginScope::Proxy);
    assert_eq!(
        config.plugin_configs[1].proxy_id,
        Some("proxy-multi-auth".to_string())
    );
}

#[test]
fn test_load_shared_example_config_fixture() {
    let config = load_config_from_file(
        "tests/config.yaml",
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert!(!config.proxies.is_empty());
    assert!(
        config
            .plugin_configs
            .iter()
            .any(|plugin| plugin.scope == PluginScope::Global)
    );
    assert!(
        config
            .plugin_configs
            .iter()
            .any(|plugin| plugin.scope == PluginScope::Proxy)
    );
}

// ============================================================================
// Backend Scheme Tests
// ============================================================================
//
// After the BackendProtocol -> BackendScheme refactor, the wire format only
// accepts canonical schemes (http, https, tcp, tcps, udp, dtls). Former
// protocol values (ws, wss, grpc, grpcs) are detected per-request from the
// incoming traffic (`HttpFlavor`). Backend H3 selection is runtime capability-
// driven for HTTPS backends. Serde rejects unknown enum values, so old
// protocol spellings are not accepted via file loading.

#[test]
fn test_all_backend_schemes() {
    let schemes = vec![
        ("http", BackendScheme::Http),
        ("https", BackendScheme::Https),
    ];

    for (scheme_str, expected) in schemes {
        let yaml = format!(
            r#"
version: "1"
proxies:
  - id: "test-proxy"
    listen_path: "/test"
    backend_scheme: {}
    backend_host: "localhost"
    backend_port: 8080
consumers: []
plugin_configs: []
"#,
            scheme_str
        );

        let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
        write!(file, "{}", yaml).unwrap();
        let config = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .unwrap();

        assert_eq!(
            config.proxies[0].backend_scheme,
            Some(expected),
            "Failed to parse backend_scheme: {}",
            scheme_str
        );
    }
}

#[test]
fn test_backend_scheme_defaults_to_https_for_http_family_proxy() {
    let yaml = r#"
version: "1"
proxies:
  - id: "test-proxy"
    listen_path: "/test"
    backend_host: "localhost"
    backend_port: 8443
consumers: []
plugin_configs: []
"#;

    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.proxies[0].backend_scheme, Some(BackendScheme::Https));
    assert_eq!(config.proxies[0].dispatch_kind, DispatchKind::HttpsPool);
}

/// A `listen_path` marks an HTTP proxy, so a `listen_port` next to it does not
/// turn off the default.
#[test]
fn test_backend_scheme_defaults_to_https_for_port_scoped_http_proxy() {
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let yaml = r#"
version: "1"
proxies:
  - id: "test-proxy"
    listen_path: "/test"
    listen_port: 18443
    backend_host: "localhost"
    backend_port: 8443
consumers: []
plugin_configs: []
"#;

    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.proxies[0].listen_port, Some(18443));
    assert_eq!(config.proxies[0].backend_scheme, Some(BackendScheme::Https));
    assert_eq!(config.proxies[0].dispatch_kind, DispatchKind::HttpsPool);
}

#[test]
fn test_h3_scheme_rejected_by_file_loader() {
    let yaml = r#"
version: "1"
proxies:
  - id: "h3-scheme"
    listen_path: "/v1"
    backend_scheme: h3
    backend_host: "localhost"
    backend_port: 8443
consumers: []
plugin_configs: []
"#;

    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    );
    let err = config.expect_err("h3 scheme should be rejected by serde file loading");
    assert!(
        err.to_string().contains("unknown variant") || err.to_string().contains("h3"),
        "error should mention the unsupported scheme: {}",
        err
    );
}

#[test]
fn test_unknown_fields_rejected_on_each_resource_type() {
    // `Proxy`, `Consumer`, `Upstream`, `PluginConfig`, and `GatewayConfig` all
    // carry `#[serde(deny_unknown_fields)]`. A typo or removed field anywhere
    // in the tree must surface as a clear deserialize error rather than being
    // silently dropped.
    let cases: &[(&str, &str, &str)] = &[
        (
            "GatewayConfig top-level",
            r#"
version: "1"
extra_top_level_key: 1
proxies: []
consumers: []
plugin_configs: []
"#,
            "extra_top_level_key",
        ),
        (
            "Proxy entry",
            r#"
version: "1"
proxies:
  - id: "p1"
    listen_path: "/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 8080
    backend_protocol: http
consumers: []
plugin_configs: []
"#,
            "backend_protocol",
        ),
        (
            "Consumer entry",
            r#"
version: "1"
proxies: []
consumers:
  - id: "c1"
    username: "alice"
    not_a_consumer_field: "x"
plugin_configs: []
"#,
            "not_a_consumer_field",
        ),
        (
            "PluginConfig entry",
            r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "pc1"
    plugin_name: "key_auth"
    config: {}
    scope: global
    bogus_plugin_field: true
"#,
            "bogus_plugin_field",
        ),
        (
            "Upstream entry",
            r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "u1"
    targets:
      - host: "localhost"
        port: 8080
    bogus_upstream_field: "x"
"#,
            "bogus_upstream_field",
        ),
    ];

    for (label, yaml, expected_field) in cases {
        let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
        write!(file, "{}", yaml).unwrap();
        let result = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        );
        let err = result.expect_err(&format!(
            "{label}: unknown field {expected_field:?} should be rejected"
        ));
        let msg = err.to_string();
        assert!(
            msg.contains(expected_field) || msg.contains("unknown field"),
            "{label}: error should mention the unknown field {expected_field:?}: {msg}"
        );
    }
}

// ============================================================================
// Mesh-projected upstream fields rejected on operator-provided file loads
// ============================================================================

/// Regression for codex F7.3 round-3 (Finding A): file mode runs
/// `validate_all_fields_with_ip_policy` but NOT the projected-field rejection, so
/// before the fix an operator-authored file could enable strict locality LB by
/// setting `locality_lb_strict` directly. The rejection must apply to ALL
/// operator-provided loads (admin API AND file mode). The mesh slice-apply path
/// still projects these fields (covered by `validate_fields().is_ok()` in
/// field_validation_tests.rs), so it must keep applying cleanly.
#[test]
fn test_file_load_rejects_mesh_projected_locality_lb_strict() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "u1"
    targets:
      - host: "localhost"
        port: 8080
    locality_lb_strict: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject an operator-set locality_lb_strict");
    let msg = err.to_string();
    assert!(
        msg.contains("locality_lb_strict") && msg.contains("FERRUM_MESH_LOCALITY_LB_STRICT"),
        "error should name the projected field + its canonical env surface: {msg}"
    );
}

/// Companion to the above: a file-mode upstream that sets `source_locality`
/// (another mesh-projected field) is also rejected.
#[test]
fn test_file_load_rejects_mesh_projected_source_locality() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "u1"
    targets:
      - host: "localhost"
        port: 8080
    source_locality: "us-west/us-west-1/a"
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject an operator-set source_locality");
    assert!(
        err.to_string().contains("source_locality"),
        "error should name the projected field: {err}"
    );
}

#[test]
fn test_file_load_rejects_reserved_mesh_target_tags() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "forged-unix-upstream"
    targets:
      - host: "allowed.example.com"
        port: 8080
        tags:
          mesh.unix_socket: "/run/containerd/containerd.sock"
          mesh.unix_socket_h2c: "false"
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject operator-forged mesh transport tags");
    let message = err.to_string();
    assert!(
        message.contains("targets[0].tags") && message.contains("reserved mesh.* namespace"),
        "error should identify the affected target without echoing tag content: {message}"
    );
    assert!(!message.contains("mesh.unix_socket"), "{message}");
}

/// A mixed upstream with a complete same-cluster Ambient HBONE member is still
/// operator-forged `mesh.*` material when it arrives as file YAML. File mode
/// must refuse it the same way it refuses a Unix-socket tag: the live
/// CONNECT-UDP mixed-upstream case feeds this shape through trusted
/// projection, not the operator loader.
#[test]
fn test_file_load_rejects_hand_authored_mesh_hbone_target_in_a_mixed_upstream() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "masque-pool"
    targets:
      - host: "127.0.0.1"
        port: 1
      - host: "127.0.0.1"
        port: 2
        tags:
          mesh.hbone: "true"
          mesh.spiffe_id: "spiffe://cluster.local/ns/ferrum/sa/udp-echo"
          mesh.trust_domain: "cluster.local"
          mesh.namespace: "ferrum"
          mesh.protocol: "udp"
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject a hand-authored mesh.hbone mixed upstream");
    let message = err.to_string();
    assert!(
        message.contains("targets[1].tags") && message.contains("reserved mesh.* namespace"),
        "error should identify the HBONE member without echoing tag content: {message}"
    );
    assert!(!message.contains("mesh.hbone"), "{message}");
    assert!(!message.contains("spiffe://"), "{message}");
}

/// A clean operator file (no mesh-projected fields) still loads — the rejection
/// must not be over-broad.
#[test]
fn test_file_load_accepts_upstream_without_projected_fields() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
upstreams:
  - id: "u1"
    targets:
      - host: "localhost"
        port: 8080
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("a clean operator upstream must still load");
    assert_eq!(config.upstreams.len(), 1);
}

// ============================================================================
// Auth Mode Tests
// ============================================================================

#[test]
fn test_auth_mode_single() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
    auth_mode: single
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies[0].auth_mode, AuthMode::Single);
}

#[test]
fn test_auth_mode_multi() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
    auth_mode: multi
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies[0].auth_mode, AuthMode::Multi);
}

#[test]
fn test_auth_mode_defaults_to_single() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies[0].auth_mode, AuthMode::Single);
}

// ============================================================================
// Consumer Credential Parsing Tests
// ============================================================================

#[test]
fn test_consumer_keyauth_credential() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "consumer-1"
    username: "user1"
    credentials:
      keyauth:
        - key: "my-api-key-12345"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.consumers.len(), 1);
    assert!(config.consumers[0].credentials.contains_key("keyauth"));
    let keyauth = &config.consumers[0].credentials["keyauth"][0];
    assert_eq!(keyauth["key"].as_str(), Some("my-api-key-12345"));
}

#[test]
fn test_consumer_jwt_credential() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "consumer-1"
    username: "user1"
    credentials:
      jwt:
        - secret: "jwt-secret-key-padding-1234567890"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.consumers.len(), 1);
    assert!(config.consumers[0].credentials.contains_key("jwt"));
    let jwt = &config.consumers[0].credentials["jwt"][0];
    assert_eq!(
        jwt["secret"].as_str(),
        Some("jwt-secret-key-padding-1234567890")
    );
}

#[test]
fn test_consumer_basicauth_credential() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "consumer-1"
    username: "user1"
    credentials:
      basicauth:
        - password_hash: "hmac_sha256:0000000000000000000000000000000000000000000000000000000000000000"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.consumers.len(), 1);
    assert!(config.consumers[0].credentials.contains_key("basicauth"));
    let basicauth = &config.consumers[0].credentials["basicauth"][0];
    assert_eq!(
        basicauth["password_hash"].as_str(),
        Some("hmac_sha256:0000000000000000000000000000000000000000000000000000000000000000")
    );
}

#[test]
fn test_consumer_multiple_credentials() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "consumer-1"
    username: "user1"
    credentials:
      keyauth:
        - key: "api-key-123-0123456789"
      jwt:
        - secret: "jwt-secret-padding-12345678901234"
      basicauth:
        - password_hash: "hmac_sha256:0000000000000000000000000000000000000000000000000000000000000000"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.consumers.len(), 1);
    let creds = &config.consumers[0].credentials;
    assert_eq!(creds.len(), 3);
    assert!(creds.contains_key("keyauth"));
    assert!(creds.contains_key("jwt"));
    assert!(creds.contains_key("basicauth"));
}

// ============================================================================
// Plugin Config Scope Tests
// ============================================================================

#[test]
fn test_plugin_config_global_scope() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "plugin-1"
    plugin_name: "stdout_logging"
    config: {}
    scope: global
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.plugin_configs.len(), 1);
    assert_eq!(config.plugin_configs[0].scope, PluginScope::Global);
    assert_eq!(config.plugin_configs[0].proxy_id, None);
}

#[test]
fn test_file_config_rejects_unknown_jwt_auth_policy_keys() {
    for (id, config) in [
        (
            "jwt-audience-typo",
            serde_json::json!({"audience": ["payments-api"]}),
        ),
        (
            "jwt-issuer-typo",
            serde_json::json!({"expected_issue": "https://issuer.example"}),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "jwt_auth",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file-mode load must reject unknown jwt_auth config keys");
        let message = format!("{err:#}");
        assert!(
            message.contains("1 plugin config error(s)"),
            "unexpected file-load error: {message}"
        );
    }
}

#[test]
fn test_file_config_rejects_unknown_load_testing_keys() {
    let document = serde_json::json!({
        "version": "1",
        "proxies": [],
        "consumers": [],
        "plugin_configs": [{
            "id": "load-testing-typo",
            "plugin_name": "load_testing",
            "config": {
                "key": "test-load-key-0123456789abcdef!!",
                "concurrent_clients": 5,
                "duration_seconds": 10,
                "request_timeot_ms": 5000
            },
            "scope": "global",
            "enabled": true
        }]
    });
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{document}").unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file-mode load must reject unknown load_testing config keys");
    let message = format!("{err:#}");
    assert!(
        message.contains("1 plugin config error(s)"),
        "unexpected file-load error: {message}"
    );
}

#[test]
fn test_file_config_rejects_unknown_ai_semantic_cache_keys() {
    for (id, config) in [
        ("ai-cache-ttl-typo", serde_json::json!({"ttl_second": 60})),
        (
            "ai-cache-multimodal-typo",
            serde_json::json!({"cache_multimoda": "reject"}),
        ),
        (
            "ai-cache-redis-typo",
            serde_json::json!({
                "sync_mod": "redis",
                "redis_url": "redis://127.0.0.1:6379/0"
            }),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "ai_semantic_cache",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file-mode load must reject unknown ai_semantic_cache config keys");
        let message = format!("{err:#}");
        assert!(
            message.contains("1 plugin config error(s)"),
            "unexpected file-load error: {message}"
        );
    }
}

#[test]
fn test_file_config_admits_invalid_optional_proxy_alerts_configs_for_cache_omission() {
    for (id, config) in [
        (
            "proxy-alerts-enabled-typo",
            serde_json::json!({
                "enabledd": false,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
        ),
        (
            "proxy-alerts-cross-variant",
            serde_json::json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x",
                        "channel_overide": "#alerts"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "threshold_count": 10,
                    "channels": ["ops"]
                }]
            }),
        ),
        (
            "proxy-alerts-enabled-wrong-type",
            serde_json::json!({
                "enabled": "false",
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
        ),
        (
            "proxy-alerts-max-concurrent-zero",
            serde_json::json!({
                "max_concurrent_dispatches": 0,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
        ),
        (
            "proxy-alerts-quiet-hours-null",
            serde_json::json!({
                "quiet_hours_utc": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
        ),
        (
            "proxy-alerts-unused-default-window-out-of-range",
            serde_json::json!({
                "default_window_seconds": 4,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "window_seconds": 60,
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "proxy_alerts",
                "config": config.clone(),
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let loaded = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect("OptionalFailOpen proxy_alerts validation must not abort file-mode loading");
        assert_eq!(loaded.plugin_configs.len(), 1);
        assert_eq!(loaded.plugin_configs[0].id, id);
        assert_eq!(loaded.plugin_configs[0].plugin_name, "proxy_alerts");
        assert_eq!(
            loaded.plugin_configs[0].config, config,
            "file loading must preserve the invalid config for PluginCache to warn and omit"
        );
    }
}

#[test]
fn test_file_config_rejects_unknown_mesh_route_dispatch_nested_policy_keys() {
    for (id, config) in [
        (
            "mesh-route-reject-typo",
            serde_json::json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"}
                }],
                "reject_unmtached": true
            }),
        ),
        (
            "mesh-route-retry-typo",
            serde_json::json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {"max_retry": 2}
                }]
            }),
        ),
        (
            "mesh-route-backend-tls-typo",
            serde_json::json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"client_certpath": "/tls/client.pem"}
                    }
                }]
            }),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "mesh_route_dispatch",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file-mode load must reject unknown mesh_route_dispatch nested keys");
        let message = format!("{err:#}");
        assert!(
            message.contains("1 plugin config error(s)") || message.contains("unknown field"),
            "unexpected file-load error: {message}"
        );
    }
}

#[test]
fn test_file_config_rejects_unknown_ai_prompt_compressor_policy_keys() {
    for (id, config) in [
        (
            "prompt-compressor-role-typo",
            serde_json::json!({"compress_role": ["system"]}),
        ),
        (
            "prompt-compressor-ratio-typo",
            serde_json::json!({"target_rato": 0.9}),
        ),
        (
            "prompt-compressor-floor-typo",
            serde_json::json!({"min_content_token": 10}),
        ),
        (
            "prompt-compressor-cap-typo",
            serde_json::json!({"max_scan_byte": 4096}),
        ),
        (
            "prompt-compressor-marker-typo",
            serde_json::json!({"preserve_tags": "keep"}),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "ai_prompt_compressor",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file mode must reject unknown compressor config keys");
        assert!(
            format!("{err:#}").contains("1 plugin config error(s)"),
            "unexpected file-load error: {err:#}"
        );
    }
}

#[test]
fn test_file_config_rejects_unknown_ai_stream_router_policy_keys() {
    for (id, config, needle) in [
        (
            "stream-router-enabled-typo",
            serde_json::json!({
                "enabeld": false,
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }]
            }),
            "config.enabeld",
        ),
        (
            "stream-router-provider-tls-typo",
            serde_json::json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"],
                    "inherit_backend_tl": true
                }]
            }),
            "config.providers[0].inherit_backend_tl",
        ),
        // Issue #3328: a well-formed fallback policy is refused at file-mode
        // startup, not stored inert.
        (
            "stream-router-fallback-block",
            serde_json::json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }],
                "fallback": {
                    "enabled": true,
                    "on_connect_error": true,
                    "on_5xx_before_first_byte": true,
                    "max_attempts": 2
                }
            }),
            "unsupported field 'fallback'",
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "ai_stream_router",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file mode must reject unknown ai_stream_router keys");
        let message = format!("{err:#}");
        assert!(
            message.contains("1 plugin config error(s)"),
            "unexpected file-load error for {id}/{needle}: {message}"
        );
    }
}

#[test]
fn test_file_config_rejects_unknown_adaptive_concurrency_policy_keys() {
    let document = serde_json::json!({
        "version": "1",
        "proxies": [],
        "consumers": [],
        "plugin_configs": [{
            "id": "adaptive-limit-typo",
            "plugin_name": "adaptive_concurrency",
            "config": {"max_limt": 32},
            "scope": "global",
            "enabled": true
        }]
    });
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{document}").unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file-mode load must reject unknown adaptive_concurrency keys");
    let message = format!("{err:#}");
    assert!(
        message.contains("1 plugin config error(s)"),
        "unexpected file-load error: {message}"
    );
}

#[test]
fn test_file_config_rejects_unknown_compression_config_keys() {
    for (id, config) in [
        (
            "compression-length-typo",
            serde_json::json!({"min_content_lenght": 4096}),
        ),
        (
            "compression-gzip-typo",
            serde_json::json!({"gzip_leveel": 1}),
        ),
        (
            "compression-multi-typo",
            serde_json::json!({"zzz_extra": true, "aaa_extra": false}),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "compression",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file-mode load must reject unknown compression keys");
        let message = format!("{err:#}");
        assert!(
            message.contains("1 plugin config error(s)"),
            "unexpected file-load error: {message}"
        );
    }
}

#[test]
fn test_file_config_rejects_ip_restriction_typos_and_null_lists() {
    for (id, config) in [
        (
            "ip-allow-typo",
            serde_json::json!({
                "alow": ["10.0.0.0/8"],
                "deny": ["192.0.2.0/24"]
            }),
        ),
        (
            "ip-null-allow",
            serde_json::json!({
                "allow": null,
                "deny": ["192.0.2.0/24"]
            }),
        ),
    ] {
        let document = serde_json::json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [{
                "id": id,
                "plugin_name": "ip_restriction",
                "config": config,
                "scope": "global",
                "enabled": true
            }]
        });
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{document}").unwrap();

        let error = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("file-mode load must reject broadened ip_restriction policy");
        let message = format!("{error:#}");
        assert!(message.contains("1 plugin config error(s)"), "{message}");
    }
}

#[test]
fn test_optional_fail_open_plugin_validation_is_non_fatal_in_file_mode() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "plugin-optional-bad-config"
    plugin_name: "transaction_debugger"
    config: "not-an-object"
    scope: global
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("optional fail-open plugin config errors must not reject file-mode config load");

    assert_eq!(config.plugin_configs.len(), 1);
    assert_eq!(config.plugin_configs[0].id, "plugin-optional-bad-config");
    assert_eq!(config.plugin_configs[0].plugin_name, "transaction_debugger");
}

/// `stdout_logging` is the access log (an audit trail), registered
/// `KeepLastKnownGood`: a typo'd config must fail file-mode load rather than
/// start a gateway that silently logs nothing.
#[test]
fn test_invalid_stdout_logging_config_rejects_file_mode_load() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "access-log-typo"
    plugin_name: "stdout_logging"
    config:
      filtr:
        errors_only: true
    scope: global
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let error = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("an unconstructible stdout_logging config must reject file-mode load");
    let message = format!("{error:#}");
    assert!(message.contains("1 plugin config error(s)"), "{message}");
}

/// Issue #7144: `ws_frame_logging` is a log sink and therefore
/// `KeepLastKnownGood`: an invalid config fails file-mode load.
#[test]
fn test_invalid_ws_frame_logging_config_rejects_file_mode_load() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "plugin-ws-frame-bad-keys"
    plugin_name: "ws_frame_logging"
    config:
      log_levle: debug
      payload_preview_bytes: 999999999
    scope: global
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let error = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("an unconstructible ws_frame_logging config must reject file-mode load");
    let message = format!("{error:#}");
    assert!(message.contains("1 plugin config error(s)"), "{message}");
}

#[test]
fn test_plugin_config_proxy_scope() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-protected"
    listen_path: "/protected"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs:
  - id: "plugin-1"
    plugin_name: "key_auth"
    config:
      key_location: "header:X-API-Key"
    scope: proxy
    proxy_id: "proxy-protected"
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.plugin_configs.len(), 1);
    assert_eq!(config.plugin_configs[0].scope, PluginScope::Proxy);
    assert_eq!(
        config.plugin_configs[0].proxy_id,
        Some("proxy-protected".to_string())
    );
}

#[test]
fn test_plugin_config_with_complex_config() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs:
  - id: "plugin-rate-limit"
    plugin_name: "rate_limiting"
    config:
      limit_by: "consumer"
      limits:
        - scope: "default"
          requests_per_second: 10
          requests_per_minute: 100
    scope: global
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.plugin_configs.len(), 1);
    let plugin_cfg = &config.plugin_configs[0];
    assert_eq!(plugin_cfg.config["limit_by"].as_str(), Some("consumer"));
    let default_limit = &plugin_cfg.config["limits"][0];
    assert_eq!(default_limit["scope"].as_str(), Some("default"));
    assert_eq!(default_limit["requests_per_second"].as_i64(), Some(10));
    assert_eq!(default_limit["requests_per_minute"].as_i64(), Some(100));
}

// ============================================================================
// Proxy Optional Fields Tests
// ============================================================================

#[test]
fn test_proxy_with_all_optional_fields() {
    // Use real test cert files so TLS file validation passes
    let cert_path = std::fs::canonicalize("tests/certs/server.crt")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let key_path = std::fs::canonicalize("tests/certs/server.key")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let yaml = format!(
        r#"
version: "1"
proxies:
  - id: "proxy-full"
    listen_path: "/api"
    backend_scheme: https
    backend_host: "example.com"
    backend_port: 443
    name: "Full Featured Proxy"
    backend_path: "/v1/gateway"
    strip_listen_path: true
    preserve_host_header: true
    backend_connect_timeout_ms: 8000
    backend_read_timeout_ms: 45000
    backend_write_timeout_ms: 45000
    backend_tls_client_cert_path: "{cert_path}"
    backend_tls_client_key_path: "{key_path}"
    backend_tls_verify_server_cert: false
    backend_tls_server_ca_cert_path: "{cert_path}"
    dns_override: "192.168.1.1"
    dns_cache_ttl_seconds: 300
    pool_idle_timeout_seconds: 180
    pool_enable_http_keep_alive: true
    pool_enable_http2: true
    pool_tcp_keepalive_seconds: 60
    pool_http2_keep_alive_interval_seconds: 30
    pool_http2_keep_alive_timeout_seconds: 45
    auth_mode: multi
consumers: []
plugin_configs: []
"#
    );
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    let proxy = &config.proxies[0];
    assert_eq!(proxy.backend_path, Some("/v1/gateway".to_string()));
    assert_eq!(proxy.backend_tls_client_cert_path, Some(cert_path.clone()));
    assert_eq!(proxy.backend_tls_client_key_path, Some(key_path.clone()));
    assert!(!proxy.backend_tls_verify_server_cert);
    assert_eq!(
        proxy.backend_tls_server_ca_cert_path,
        Some(cert_path.clone())
    );
    assert_eq!(proxy.dns_override, Some("192.168.1.1".to_string()));
    assert_eq!(proxy.dns_cache_ttl_seconds, Some(300));

    assert_eq!(proxy.pool_idle_timeout_seconds, Some(180));
    assert_eq!(proxy.pool_enable_http_keep_alive, Some(true));
    assert_eq!(proxy.pool_enable_http2, Some(true));
    assert_eq!(proxy.pool_tcp_keepalive_seconds, Some(60));
    assert_eq!(proxy.pool_http2_keep_alive_interval_seconds, Some(30));
    assert_eq!(proxy.pool_http2_keep_alive_timeout_seconds, Some(45));
}

#[test]
fn test_proxy_minimal_optional_fields() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-minimal"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 8080
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    let proxy = &config.proxies[0];
    assert_eq!(proxy.name, None);
    assert_eq!(proxy.backend_path, None);
    assert_eq!(proxy.dns_override, None);
    assert_eq!(proxy.dns_cache_ttl_seconds, None);

    assert_eq!(proxy.pool_idle_timeout_seconds, None);
}

// ============================================================================
// Reload Configuration Tests
// ============================================================================

#[test]
fn test_reload_config_from_file() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let file_path = file.path().to_str().unwrap();

    // Initial load
    let config1 = reload_config_from_file(
        file_path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config1.proxies.len(), 1);

    // Modify file and reload
    let yaml_updated = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
  - id: "proxy-2"
    listen_path: "/api/v2"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3001
consumers: []
plugin_configs: []
"#;
    write!(file.reopen().unwrap(), "{}", yaml_updated).unwrap();

    // Reload should get new config
    let config2 = reload_config_from_file(
        file_path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config2.proxies.len(), 2);
}

#[test]
fn test_reload_rejects_case_ambiguous_mtls_dns_policy_candidate() {
    let exact_policy = r#"
version: "1"
proxies: []
consumers:
  - id: "upper"
    username: "alice"
    credentials:
      mtls_auth:
        - identity: "API.Example.COM"
  - id: "lower"
    username: "bob"
    credentials:
      mtls_auth:
        - identity: "api.example.com"
plugin_configs:
  - id: "mtls-policy"
    plugin_name: "mtls_auth"
    scope: "global"
    enabled: true
    config:
      cert_field: "subject_cn"
"#;
    let dns_policy = exact_policy.replace("subject_cn", "san_dns");
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", exact_policy).unwrap();
    let file_path = file.path().to_str().unwrap();

    let accepted = reload_config_from_file(
        file_path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("exact-match mTLS identities remain case-sensitive");
    assert_eq!(
        accepted.plugin_configs[0].config["cert_field"],
        "subject_cn"
    );

    std::fs::write(file.path(), dns_policy).unwrap();
    let error = reload_config_from_file(
        file_path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("reload must fail closed before publishing a case-ambiguous DNS index");
    let message = format!("{error:#}");
    assert!(message.contains("duplicate consumer credential(s)"));
    assert_eq!(
        accepted.plugin_configs[0].config["cert_field"], "subject_cn",
        "the caller's last accepted snapshot remains usable"
    );
}

// ============================================================================
// Error Cases
// ============================================================================

#[test]
fn test_missing_config_file() {
    let result = load_config_from_file(
        "/nonexistent/path/config.yaml",
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    );
    assert!(result.is_err());
    let error = result.unwrap_err().to_string();
    assert!(error.contains("Configuration file not found") || error.contains("not found"));
}

#[test]
fn test_malformed_yaml() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: invalid_port_number
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let result = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    );
    assert!(result.is_err());
}

#[test]
fn test_malformed_json() {
    let json = r#"{
  "version": "1",
  "proxies": [{
    "id": "proxy-1",
    "listen_path": "/api/v1",
    invalid json here
  }],
}"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", json).unwrap();
    let result = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    );
    assert!(result.is_err());
}

#[test]
fn test_empty_config() {
    let yaml = r#"
version: "1"
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.proxies.len(), 0);
    assert_eq!(config.consumers.len(), 0);
    assert_eq!(config.plugin_configs.len(), 0);
}

// ============================================================================
// Extension-only format selection tests
// ============================================================================

#[test]
fn test_unknown_extension_selects_yaml() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".conf").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
}

#[test]
fn test_unknown_extension_accepts_json_through_yaml_superset() {
    let json = r#"{
  "version": "1",
  "proxies": [{
    "id": "proxy-1",
    "listen_path": "/api/v1",
    "backend_scheme": "http",
    "backend_host": "localhost",
    "backend_port": 3000
  }],
  "consumers": [],
  "plugin_configs": []
}"#;
    let mut file = NamedTempFile::with_suffix(".config").unwrap();
    write!(file, "{}", json).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();
    assert_eq!(config.proxies.len(), 1);
}

// ============================================================================
// Proxy Plugin Association Tests
// ============================================================================

#[test]
fn test_proxy_with_multiple_plugins() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 8080
    plugins:
      - plugin_config_id: "plugin-auth"
      - plugin_config_id: "plugin-ratelimit"
      - plugin_config_id: "plugin-logging"
consumers: []
plugin_configs:
  - id: "plugin-auth"
    plugin_name: "key_auth"
    config:
      key_location: "header:X-API-Key"
    scope: proxy
    proxy_id: "proxy-1"
    enabled: true
  - id: "plugin-ratelimit"
    plugin_name: "rate_limiting"
    config:
      limits:
        - scope: "default"
          requests_per_second: 10
    scope: proxy
    proxy_id: "proxy-1"
    enabled: true
  - id: "plugin-logging"
    plugin_name: "stdout_logging"
    config: {}
    scope: proxy
    proxy_id: "proxy-1"
    enabled: true
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.proxies[0].plugins.len(), 3);
    assert_eq!(config.proxies[0].plugins[0].plugin_config_id, "plugin-auth");
    assert_eq!(
        config.proxies[0].plugins[1].plugin_config_id,
        "plugin-ratelimit"
    );
    assert_eq!(
        config.proxies[0].plugins[2].plugin_config_id,
        "plugin-logging"
    );
}

#[test]
fn test_proxy_with_no_plugins() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 8080
    plugins: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(config.proxies[0].plugins.len(), 0);
}

// ============================================================================
// Namespace filtering happens before cross-resource uniqueness checks
// ============================================================================

/// Two proxies in different namespaces that share a `listen_path` must load
/// cleanly — only the active namespace's proxies participate in
/// `validate_unique_listen_paths`. Prior to moving the namespace filter above
/// the cross-resource validators in `load_config_from_file`, this would fail
/// with "Duplicate listen_path" even though both the admin API and the SQL
/// unique index allow it.
#[test]
fn test_load_config_multi_namespace_shared_listen_path() {
    let yaml = r#"
version: "1"
proxies:
  - id: "prod-proxy"
    namespace: "prod"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3001
  - id: "staging-proxy"
    namespace: "staging"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3002
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "prod",
    )
    .expect("multi-namespace config with shared listen_path must load");
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].namespace, "prod");
    // `known_namespaces` is captured before filtering so /namespaces can
    // report the full set.
    assert!(config.known_namespaces.iter().any(|n| n == "prod"));
    assert!(config.known_namespaces.iter().any(|n| n == "staging"));
}

/// File mode keeps only its own namespace before the cross-resource
/// validators, so another namespace's dangling `upstream_id` does not block
/// the load. The in-memory (fuzz) decode is unfiltered and refuses the same
/// document (`fuzz/tests/smoke_properties.rs`
/// `config_decode_validates_every_namespace_together`).
#[test]
fn file_mode_skips_cross_resource_checks_for_other_namespaces() {
    let json = r#"{
        "version":"1",
        "proxies":[
            {"id":"prod-proxy","namespace":"prod","listen_path":"/prod",
             "backend_scheme":"http","backend_host":"localhost","backend_port":3001},
            {"id":"staging-proxy","namespace":"staging","listen_path":"/staging",
             "backend_scheme":"http","backend_host":"localhost","backend_port":3002,
             "upstream_id":"missing-upstream"}
        ],
        "consumers":[],
        "plugin_configs":[],
        "upstreams":[]
    }"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{json}").unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "prod",
    )
    .expect("another namespace's dangling upstream reference must not block file mode");
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].id, "prod-proxy");
    assert!(config.known_namespaces.iter().any(|n| n == "staging"));
}

/// Same listen_path within a single namespace must still be rejected.
#[test]
fn test_load_config_same_namespace_duplicate_listen_path_rejected() {
    let yaml = r#"
version: "1"
proxies:
  - id: "prod-a"
    namespace: "prod"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3001
  - id: "prod-b"
    namespace: "prod"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3002
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "prod",
    )
    .expect_err("duplicate listen_path within same namespace must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("listen_path") || msg.contains("Duplicate"),
        "expected listen_path uniqueness error, got: {msg}"
    );
}

/// Stream proxy `listen_port` collision across namespaces must also load
/// cleanly (same rationale as listen_path). Stream proxies must NOT set
/// listen_path — omit the field entirely.
#[test]
fn test_load_config_multi_namespace_shared_listen_port() {
    let yaml = r#"
version: "1"
proxies:
  - id: "prod-tcp"
    namespace: "prod"
    backend_scheme: tcp
    backend_host: "127.0.0.1"
    backend_port: 3001
    listen_port: 15000
  - id: "staging-tcp"
    namespace: "staging"
    backend_scheme: tcp
    backend_host: "127.0.0.1"
    backend_port: 3002
    listen_port: 15000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "staging",
    )
    .expect("multi-namespace stream proxies sharing listen_port must load");
    assert_eq!(config.proxies.len(), 1);
    assert_eq!(config.proxies[0].namespace, "staging");
    assert_eq!(config.proxies[0].listen_port, Some(15000));
}

/// Consumer username collision is per-namespace.
#[test]
fn test_load_config_multi_namespace_shared_consumer_username() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "prod-alice"
    namespace: "prod"
    username: "alice"
  - id: "staging-alice"
    namespace: "staging"
    username: "alice"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "prod",
    )
    .expect("multi-namespace consumers sharing username must load");
    assert_eq!(config.consumers.len(), 1);
    assert_eq!(config.consumers[0].username, "alice");
    assert_eq!(config.consumers[0].namespace, "prod");
}

#[test]
fn test_file_config_rejects_plaintext_basicauth_password() {
    let yaml = r#"
version: "1"
proxies: []
consumers:
  - id: "plaintext-basic"
    username: "alice"
    credentials:
      basicauth:
        - password: "must-not-enter-runtime-config"
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();

    let error = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject plaintext Basic-auth passwords");
    let message = format!("{error:#}");
    assert!(message.contains("file-mode Basic-auth credentials"));
    assert!(!message.contains("must-not-enter-runtime-config"));
}

// ============================================================================
// Config version field typing (#2980)
// ============================================================================

#[test]
fn test_load_yaml_accepts_unquoted_integer_version() {
    let yaml = r#"
version: 1
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("unquoted integer version: 1 must load");
    assert_eq!(config.version, "1");
}

#[test]
fn test_load_json_accepts_numeric_integer_version() {
    let json = r#"{
  "version": 1,
  "proxies": [],
  "consumers": [],
  "plugin_configs": []
}"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", json).unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("JSON integer version must load");
    assert_eq!(config.version, "1");
}

#[test]
fn test_load_yaml_rejects_float_version_with_type_diagnostic() {
    let yaml = r#"
version: 1.5
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("float version must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("must be a string or non-negative integer"),
        "expected type diagnostic, got: {msg}"
    );
    assert!(
        !msg.contains("missing required"),
        "must not misreport a present float as missing: {msg}"
    );
}

#[test]
fn test_load_json_rejects_bool_version_with_type_diagnostic() {
    let json = r#"{
  "version": true,
  "proxies": [],
  "consumers": [],
  "plugin_configs": []
}"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", json).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("bool version must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("must be a string or non-negative integer"),
        "expected type diagnostic, got: {msg}"
    );
    assert!(
        !msg.contains("missing required"),
        "must not misreport a present bool as missing: {msg}"
    );
}

#[test]
fn test_load_yaml_rejects_null_version_with_type_diagnostic() {
    let yaml = r#"
version: null
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("null version must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("must be a string or non-negative integer"),
        "expected type diagnostic, got: {msg}"
    );
    assert!(
        !msg.contains("missing required"),
        "must not misreport a present null as missing: {msg}"
    );
}

#[test]
fn test_invalid_version_diagnostic_reports_type_without_echoing_value() {
    let yaml = r#"
version:
  credential: must-not-appear
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("object version must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("got object"),
        "expected type diagnostic: {msg}"
    );
    assert!(
        !msg.contains("must-not-appear") && !msg.contains("credential"),
        "invalid version values must not be echoed: {msg}"
    );
}

#[test]
fn test_load_config_missing_version_still_reports_missing() {
    let yaml = r#"
proxies: []
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{}", yaml).unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("absent version must still fail");
    let msg = err.to_string();
    assert!(
        msg.contains("missing required `version` field"),
        "expected missing-field diagnostic, got: {msg}"
    );
}

// ============================================================================
// File stability / atomicity contract (issue #2978)
// ============================================================================

fn two_plugin_config_yaml(include_second_plugin: bool, declare_counts: Option<usize>) -> String {
    let mut yaml = String::from(
        r#"
version: "1"
"#,
    );
    if let Some(plugin_count) = declare_counts {
        yaml.push_str(&format!(
            r#"resource_counts:
  proxies: 1
  consumers: 0
  plugin_configs: {plugin_count}
  upstreams: 0
"#
        ));
    }
    yaml.push_str(
        r#"proxies:
  - id: "proxy-1"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
    plugins:
      - plugin_config_id: "log-plugin"
"#,
    );
    if include_second_plugin {
        yaml.push_str(
            r#"      - plugin_config_id: "key-auth"
"#,
        );
    }
    yaml.push_str(
        r#"consumers: []
plugin_configs:
  - id: "log-plugin"
    plugin_name: "stdout_logging"
    config: {}
    scope: proxy
    proxy_id: "proxy-1"
    enabled: true
"#,
    );
    if include_second_plugin {
        yaml.push_str(
            r#"  - id: "key-auth"
    plugin_name: "key_auth"
    config: {}
    scope: proxy
    proxy_id: "proxy-1"
    enabled: true
"#,
        );
    }
    yaml
}

#[test]
fn test_torn_trailing_plugin_configs_rejected_by_resource_counts() {
    // Truncation at the list-item boundary after plugin N-1 still parses as
    // valid YAML with N-1 plugins. resource_counts near the top of the file
    // survives that truncation and fails closed before admission.
    let truncated = two_plugin_config_yaml(false, Some(2));
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{truncated}").unwrap();

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("truncated trailing plugin_configs must fail resource_counts seal");
    let message = format!("{err:#}");
    assert!(
        message.contains("resource_counts mismatch"),
        "expected resource_counts diagnostic, got: {message}"
    );
    assert!(
        message.contains(r#"plugin_configs="2""#) && message.contains("plugin_configs=1"),
        "diagnostic should show declared vs observed plugin counts: {message}"
    );
}

#[test]
fn test_resource_counts_matching_full_document_accepted() {
    let full = two_plugin_config_yaml(true, Some(2));
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{full}").unwrap();

    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("matching resource_counts must admit the candidate");
    assert_eq!(config.plugin_configs.len(), 2);
    assert_eq!(config.plugin_configs[1].id, "key-auth");
}

#[test]
fn test_stable_atomic_rename_replacement_accepted() {
    let dir = tempfile::TempDir::new().unwrap();
    let live_path = dir.path().join("config.yaml");
    std::fs::write(&live_path, two_plugin_config_yaml(false, Some(1))).unwrap();

    let initial = load_config_from_file(
        live_path.to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("initial stable snapshot must load");
    assert_eq!(initial.plugin_configs.len(), 1);

    let staging = dir.path().join("config.yaml.staging");
    std::fs::write(&staging, two_plugin_config_yaml(true, Some(2))).unwrap();
    std::fs::rename(&staging, &live_path).unwrap();

    let reloaded = load_config_from_file(
        live_path.to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("atomic rename replacement must be admitted");
    assert_eq!(reloaded.plugin_configs.len(), 2);
    assert_eq!(reloaded.plugin_configs[1].plugin_name, "key_auth");
}

#[cfg(unix)]
#[test]
fn test_reload_keeps_caller_snapshot_when_candidate_is_torn() {
    let dir = tempfile::TempDir::new().unwrap();
    let live_path = dir.path().join("config.yaml");
    let path = live_path.to_str().unwrap();
    std::fs::write(&live_path, two_plugin_config_yaml(true, Some(2))).unwrap();

    let accepted = reload_config_from_file(
        path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("full document must reload");
    assert_eq!(accepted.plugin_configs.len(), 2);

    // Simulate a paused torn write: truncate at the trailing plugin_configs
    // list-item boundary while leaving resource_counts declaring two plugins.
    std::fs::write(&live_path, two_plugin_config_yaml(false, Some(2))).unwrap();
    let error = reload_config_from_file(
        path,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("torn truncation must fail closed");
    let message = format!("{error:#}");
    assert!(
        message.contains("resource_counts mismatch"),
        "reload must reject the torn candidate: {message}"
    );
    assert_eq!(
        accepted.plugin_configs.len(),
        2,
        "caller retains the last known-good snapshot when reload fails closed"
    );
}

#[cfg(unix)]
#[test]
fn test_non_regular_fifo_config_path_rejected() {
    let dir = tempfile::TempDir::new().unwrap();
    let fifo_path = dir.path().join("config.yaml");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo must be available on Unix CI images");
    assert!(status.success(), "mkfifo failed: {status}");

    let err = load_config_from_file(
        fifo_path.to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("FIFO config paths must fail closed");
    let message = format!("{err:#}");
    assert!(
        message.contains("not a regular file"),
        "expected regular-file diagnostic, got: {message}"
    );
}

#[test]
fn test_oversized_config_rejected_before_read_and_parse() {
    let file = NamedTempFile::with_suffix(".yaml").unwrap();
    file.as_file()
        .set_len(64 * 1024 * 1024 + 1)
        .expect("create sparse oversized config fixture");

    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("oversized config must fail before parsing");
    let message = format!("{err:#}");
    assert!(
        message.contains("maximum supported size is 67108864 bytes"),
        "expected bounded-size diagnostic, got: {message}"
    );
}

#[cfg(unix)]
#[test]
fn test_in_place_content_churn_fails_closed_or_never_admits_torn_plugin_list() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let dir = tempfile::TempDir::new().unwrap();
    let live_path = dir.path().join("config.yaml");
    // resource_counts seals the paused-torn case where both stable-read probes
    // could otherwise observe identical truncated bytes with unchanged metadata.
    let full = two_plugin_config_yaml(true, Some(2));
    let torn = two_plugin_config_yaml(false, Some(2));
    std::fs::write(&live_path, &full).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let writer_path = live_path.clone();
    let writer = std::thread::spawn(move || {
        let mut flip = false;
        while !writer_stop.load(Ordering::Relaxed) {
            let body = if flip { &full } else { &torn };
            // In-place rewrite without rename — the hazard surface for editors
            // and shell redirection. Ignore transient errors from concurrent readers.
            let _ = std::fs::write(&writer_path, body);
            flip = !flip;
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    let path = live_path.to_str().unwrap();
    // Two clocks: a minimum churn window so healthy machines still exercise
    // many read/write interleavings, and an evidence deadline so a starved CI
    // runner (parallel libtest threads on a paging host) gets time to observe
    // at least one classified outcome. A read that lands inside the writer's
    // truncate window fails YAML parsing — that is also fail-closed, but it
    // matches none of the loader's churn-defense messages below, so a slow
    // runner could otherwise spend the whole fixed window on unclassified
    // parse errors and fail the final liveness assert spuriously.
    let min_churn_window = Instant::now() + Duration::from_secs(2);
    let evidence_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_reject = false;
    let mut successes = 0usize;
    while {
        let now = Instant::now();
        now < min_churn_window || (now < evidence_deadline && !saw_reject && successes == 0)
    } {
        match load_config_from_file(
            path,
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        ) {
            Ok(config) => {
                successes += 1;
                assert_eq!(
                    config.plugin_configs.len(),
                    2,
                    "must never admit the torn one-plugin truncation while an \
                     in-place writer is churning the path"
                );
            }
            Err(error) => {
                let message = format!("{error:#}");
                if message.contains("unstable")
                    || message.contains("changed between")
                    || message.contains("resource_counts mismatch")
                {
                    saw_reject = true;
                }
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().expect("writer thread");

    assert!(
        saw_reject || successes > 0,
        "churn test must observe either fail-closed rejects or only full two-plugin successes"
    );
}

#[test]
fn file_loader_normalizes_mixed_case_hosts_sni_san_and_blank_optional_ids() {
    // Parity seam for issue #2402: after file-mode normalize_fields(), mixed-case
    // hosts/SNI/DNS-SAN and blank consumer custom_id match the canonical forms
    // restore persists.
    //
    // File mode intentionally validates fields BEFORE normalize_fields() (see
    // file_loader::load_config_from_file and Proxy::validate_fields_inner). A
    // wire `proxy_id: ""` on a global plugin is therefore Some("") at field
    // validation and fails with "scope `global` must not have proxy_id" before
    // PluginConfig::normalize_fields can clear blank → None. Omit proxy_id here
    // (the admitted form); blank custom_id still proves optional-id clearing
    // because validate_string_field accepts whitespace-only values.
    let yaml = r#"
version: "1"
consumers:
  - id: "norm-consumer"
    username: "norm_user"
    custom_id: "   "
proxies:
  - id: "norm-proxy"
    hosts: ["API.Example.COM"]
    listen_path: "/norm"
    backend_scheme: http
    backend_host: "Backend.Example.COM"
    backend_port: 8080
    strip_listen_path: true
    upstream_id: "norm-upstream"
upstreams:
  - id: "norm-upstream"
    name: "norm_upstream"
    targets:
      - host: "Reviews.Mesh.Internal"
        port: 8080
        weight: 100
    backend_tls_sni: "Reviews.Mesh.Internal"
    backend_tls_san_allow_list:
      - "Reviews.Mesh.Internal"
      - "spiffe://Cluster.Local/ns/Default/sa/Reviews"
plugin_configs:
  - id: "norm-plugin"
    plugin_name: "rate_limiting"
    scope: global
    enabled: true
    config:
      limits:
        - scope: default
          window_seconds: 60
          max_requests: 100
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{yaml}").unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("file load must admit the mixed-case fixture");

    assert_eq!(config.proxies[0].hosts, vec!["api.example.com".to_string()]);
    assert_eq!(config.proxies[0].backend_host, "backend.example.com");
    assert_eq!(config.consumers[0].custom_id, None);
    assert_eq!(config.upstreams[0].targets[0].host, "reviews.mesh.internal");
    assert_eq!(
        config.upstreams[0].backend_tls_sni.as_deref(),
        Some("reviews.mesh.internal")
    );
    assert_eq!(
        config.upstreams[0].backend_tls_san_allow_list,
        vec![
            "reviews.mesh.internal".to_string(),
            "spiffe://Cluster.Local/ns/Default/sa/Reviews".to_string(),
        ]
    );
    assert_eq!(config.plugin_configs[0].proxy_id, None);
}

#[test]
fn yaml_alias_bomb_is_rejected_without_echoing_payload() {
    let yaml = concat!(
        "version: \"1\"\n",
        "a: &a [1,2,3,4,5,6,7,8]\n",
        "b: &b [*a,*a,*a,*a,*a,*a,*a,*a]\n",
        "c: &c [*b,*b,*b,*b,*b,*b,*b,*b]\n",
        "d: &d [*c,*c,*c,*c,*c,*c,*c,*c]\n",
        "e: &e [*d,*d,*d,*d,*d,*d,*d,*d]\n",
        "f: &f [*e,*e,*e,*e,*e,*e,*e,*e]\n",
        "g: &g [*f,*f,*f,*f,*f,*f,*f,*f]\n",
        "proxies:\n",
        "  - id: bomb\n",
        "    listen_path: /x\n",
        "    backend_scheme: http\n",
        "    backend_host: *g\n",
        "    backend_port: 80\n",
        "consumers: []\n",
        "plugin_configs: []\n",
    );
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{yaml}").unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("alias bomb must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("exceeds") || msg.contains("limit"),
        "got {msg}"
    );
    assert!(
        !msg.contains("[1,2,3") && !msg.contains("*g"),
        "file-loader diagnostics must not echo the hostile graph: {msg}"
    );
}

#[test]
fn yaml_comments_with_ampersands_and_stars_do_not_trip_alias_admission() {
    let yaml = r#"
# operator note: reuse &host and *host only as documentation
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{yaml}").unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("comment text must not fail alias admission");
    assert_eq!(config.proxies[0].backend_host, "localhost");
}

#[test]
fn yaml_modest_anchor_reuse_still_loads() {
    let yaml = r#"
version: "1"
proxies:
  - id: "proxy-1"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: &host "localhost"
    backend_port: 3000
  - id: "proxy-2"
    listen_path: "/api/v2"
    backend_scheme: http
    backend_host: *host
    backend_port: 3001
consumers: []
plugin_configs: []
"#;
    let mut file = NamedTempFile::with_suffix(".yaml").unwrap();
    write!(file, "{yaml}").unwrap();
    let config = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("finite alias reuse is in budget");
    assert_eq!(config.proxies.len(), 2);
    assert_eq!(config.proxies[0].backend_host, "localhost");
    assert_eq!(config.proxies[1].backend_host, "localhost");
}

#[test]
fn unknown_extension_loader_rejects_alias_before_later_malformation() {
    let yaml = concat!(
        "version: &private-version \"1\"\n",
        "copy: *private-version\n",
        "broken: [loader-secret\n",
    );
    let mut file = NamedTempFile::with_suffix(".conf").unwrap();
    write!(file, "{yaml}").unwrap();
    let err = load_config_from_file(
        file.path().to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("unknown extensions must use guarded YAML without fallback");
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        "YAML document containing aliases is malformed or unsupported"
    );
    assert!(!rendered.contains("private-version"));
    assert!(!rendered.contains("loader-secret"));
}

#[test]
fn file_wrong_type_version_keeps_schema_name_when_rendered() {
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
    for extension in [".json", ".yaml"] {
        let content = if extension == ".json" {
            "{\"version\":false}"
        } else {
            "version: false\n"
        };
        let mut file = NamedTempFile::with_suffix(extension).unwrap();
        write!(file, "{content}").unwrap();
        let path = file.path().to_str().unwrap();
        let error = load_config_from_file(path, 30, &policy, "ferrum").unwrap_err();
        let rendered = ferrum_edge::startup::render_startup_error(error, &[]);
        assert!(rendered.contains("field `version` must be a string or non-negative integer"));
        assert!(rendered.contains("got boolean"), "{rendered}");
    }
}

#[test]
fn json_config_rejects_duplicate_object_keys() {
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
    let json = r#"{
        "version": "1",
        "proxies": [],
        "proxies": [],
        "consumers": [],
        "plugin_configs": [],
        "upstreams": []
    }"#;
    let mut file = NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{json}").unwrap();
    let err = load_config_from_file(file.path().to_str().unwrap(), 30, &policy, "ferrum")
        .expect_err("duplicate JSON object keys must be rejected");
    assert!(
        err.to_string().contains("duplicate")
            || err.to_string().contains("JSON configuration rejected"),
        "expected duplicate-key rejection, got: {err}"
    );
}

#[cfg(feature = "fuzzing")]
#[test]
fn memory_wrong_type_version_keeps_schema_name_when_rendered() {
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
    for content in ["{\"version\":false}", "version: false\n"] {
        let error = ferrum_edge::config::file_loader::decode_and_validate_config_document(
            content, 30, &policy,
        )
        .unwrap_err();
        let rendered = ferrum_edge::startup::render_startup_error(error, &[]);
        assert!(rendered.contains("field `version` must be a string or non-negative integer"));
        assert!(rendered.contains("got boolean"), "{rendered}");
    }
}

/// Issue #7737: a host-only overlap is still rejected, but the final summary
/// must not call it a duplicate listen_path. Both a host-only overlap and two
/// genuinely duplicate listen paths fail with the general route-conflict
/// summary that names every conflict kind.
#[test]
fn route_conflict_summary_names_every_conflict_kind() {
    let host_only = r#"{"version":"1","consumers":[],"upstreams":[],"plugin_configs":[],"proxies":[
{"id":"exact","hosts":["api.test"],"backend_host":"127.0.0.1","backend_port":8081,"backend_scheme":"http"},
{"id":"wild","hosts":["*.test"],"backend_host":"127.0.0.1","backend_port":8081,"backend_scheme":"http"}]}"#;
    let duplicate_paths = r#"{"version":"1","consumers":[],"upstreams":[],"plugin_configs":[],"proxies":[
{"id":"a","listen_path":"/api","backend_host":"127.0.0.1","backend_port":8081,"backend_scheme":"http"},
{"id":"b","listen_path":"/api","backend_host":"127.0.0.1","backend_port":8081,"backend_scheme":"http"}]}"#;
    for (label, json) in [
        ("host-only overlap", host_only),
        ("duplicate listen paths", duplicate_paths),
    ] {
        let mut file = NamedTempFile::with_suffix(".json").unwrap();
        write!(file, "{json}").unwrap();
        let err = load_config_from_file(
            file.path().to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .expect_err("a route conflict must fail validation");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("1 route conflict(s) found"),
            "{label}: got {msg}"
        );
        assert!(
            msg.contains("overlapping host-only proxies") && msg.contains("duplicate listen_path"),
            "{label}: the summary names every conflict kind: {msg}"
        );
        assert!(
            !msg.contains("duplicate listen_path(s) found"),
            "{label}: the summary must not blame only listen paths: {msg}"
        );
    }
}
