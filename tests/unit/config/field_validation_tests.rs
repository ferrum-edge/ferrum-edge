use ferrum_edge::config::types::{
    ALLOWED_WS_ORIGINS_STAR_GUIDANCE, ActiveHealthCheck, AuthMode, BackendScheme, BackoffStrategy,
    CircuitBreakerConfig, ConsulConfig, Consumer, DispatchKind, GatewayConfig, HealthCheckConfig,
    KubernetesConfig, LoadBalancerAlgorithm, MAX_BACKEND_HOST_LENGTH, MAX_BACKEND_PATH_LENGTH,
    MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES, MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH,
    MAX_CREDENTIAL_VALUE_LENGTH, MAX_CREDENTIALS_SIZE, MAX_FILE_PATH_LENGTH, MAX_HOSTS_PER_PROXY,
    MAX_HTTP2_MAX_FRAME_SIZE, MAX_HTTP3_CONNECTIONS_PER_BACKEND, MAX_LISTEN_PATH_LENGTH,
    MAX_NAME_LENGTH, MAX_PLUGIN_CONFIG_SIZE, MAX_POOL_SQL_INTEGER_VALUE, MAX_SD_STRING_LENGTH,
    MAX_TARGETS_PER_UPSTREAM, MAX_TIMEOUT_MS, MAX_USERNAME_LENGTH, MAX_WEBSOCKET_IDLE_TIMEOUT,
    MIN_HTTP2_MAX_FRAME_SIZE, MIN_HTTP2_WINDOW_SIZE, MeshSdConfig, PassiveHealthCheck,
    PluginConfig, PluginScope, Proxy, RetryConfig, SdProvider, ServiceDiscoveryConfig,
    SubsetDefinition, SubsetTrafficPolicy, Upstream, UpstreamTarget,
    validate_basic_auth_hmac_secret, validate_pem_ca_file, validate_pem_cert_file,
};
use ferrum_edge::modes::mesh::config::MeshTrafficPolicyTls;
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Helper to create a minimal valid proxy.
fn make_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "localhost".into(),
        backend_port: 3000,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: 30000,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: Default::default(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: AuthMode::Single,
        plugins: vec![],
        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        pool_http1_max_pending_requests: None,
        pool_tcp_keepalive_seconds: None,
        upstream_id: None,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: Default::default(),
        listen_port: None,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        tcp_idle_timeout_seconds: Some(300),
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters: false,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        pending_limit_scope: None,
    }
}

fn make_consumer(id: &str, username: &str) -> Consumer {
    Consumer {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.into(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn make_upstream(id: &str) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        targets: vec![UpstreamTarget {
            host: "localhost".into(),
            port: 3000,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn make_plugin_config(id: &str) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "cors".into(),
        config: serde_json::json!({"allowed_origins": ["*"]}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

// ---- Proxy field validation tests ----

#[test]
fn test_proxy_valid_fields_passes() {
    let proxy = make_proxy("test", "/api");
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_stream_proxy_protocol_rejected_on_http_proxy() {
    // Per-proxy admin writes (POST/PUT /proxies) validate via
    // `validate_fields`; the TCP-only PROXY protocol check must run there
    // too, or a bad row persists and wedges the next full-config load.
    let mut proxy = make_proxy("test", "/api");
    proxy.stream_proxy_protocol = Some(true);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("stream_proxy_protocol") && e.contains("tcp")),
        "expected TCP-only rejection, got: {errs:?}"
    );
}

/// Outbound PROXY protocol is written ahead of a TCP byte stream only. Accepting
/// it on another scheme would let an operator believe the backend receives the
/// client address when it does not.
#[test]
fn test_config_backend_proxy_protocol_is_accepted_only_on_tcp_stream_proxies() {
    use ferrum_edge::config::types::BackendProxyProtocol;

    for (scheme, accepted) in [
        (BackendScheme::Http, false),
        (BackendScheme::Https, false),
        (BackendScheme::Tcp, true),
        (BackendScheme::Tcps, true),
        (BackendScheme::Udp, false),
        (BackendScheme::Dtls, false),
    ] {
        let mut proxy = make_proxy("test", "/api");
        proxy.backend_scheme = Some(scheme);
        if !matches!(scheme, BackendScheme::Http | BackendScheme::Https) {
            proxy.listen_path = None;
            proxy.listen_port = Some(5353);
        }
        proxy.dispatch_kind = DispatchKind::from(scheme);
        proxy.backend_proxy_protocol = Some(BackendProxyProtocol::V2);

        // Config loads check the whole set, with a rule of their own. The
        // per-proxy rule has separate tests below for http, udp and tcp.
        let config = GatewayConfig {
            proxies: vec![proxy.clone()],
            ..Default::default()
        };
        let mut results = vec![("validate_stream_proxies", config.validate_stream_proxies())];
        if matches!(
            scheme,
            BackendScheme::Https | BackendScheme::Tcps | BackendScheme::Dtls
        ) {
            results.push(("validate_fields", proxy.validate_fields()));
        }
        for (path, result) in results {
            assert_eq!(result.is_ok(), accepted, "{scheme:?} {path}: {result:?}");
            if let Err(errs) = result {
                assert!(
                    errs.iter().any(|e| e.contains("backend_proxy_protocol")),
                    "{scheme:?} {path}: {errs:?}"
                );
            }
        }
    }
}

#[test]
fn test_proxy_stream_proxy_protocol_accepted_on_udp_and_dtls_proxies() {
    // Issue #3289: `stream_proxy_protocol` selects the per-datagram PROXY v2
    // DGRAM envelope on udp/dtls (the connection header on tcp/tcps). It is a
    // stream-family control, not a TCP-only one.
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut proxy = make_proxy("test", "/api");
        proxy.listen_path = None;
        proxy.backend_scheme = Some(scheme);
        proxy.listen_port = Some(5353);
        proxy.stream_proxy_protocol = Some(true);
        assert!(
            proxy.validate_fields().is_ok(),
            "{scheme:?} stream proxy must accept stream_proxy_protocol: {:?}",
            proxy.validate_fields()
        );
    }
}

#[test]
fn test_proxy_stream_proxy_protocol_update_and_clear_are_both_admitted_on_udp() {
    // Update/delete semantics, not just first-start construction: the admin
    // write path revalidates the whole proxy on every mutation, so enabling and
    // later clearing the field must each be admitted on their own.
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Udp);
    proxy.listen_port = Some(5353);

    proxy.stream_proxy_protocol = Some(true);
    assert!(proxy.validate_fields().is_ok(), "enable must be admitted");

    proxy.stream_proxy_protocol = Some(false);
    assert!(proxy.validate_fields().is_ok(), "disable must be admitted");

    proxy.stream_proxy_protocol = None;
    assert!(proxy.validate_fields().is_ok(), "clear must be admitted");
}

#[test]
fn test_proxy_stream_proxy_protocol_accepted_on_tcp_proxy() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    proxy.stream_proxy_protocol = Some(true);
    assert!(
        proxy.validate_fields().is_ok(),
        "tcp stream proxy must accept stream_proxy_protocol: {:?}",
        proxy.validate_fields()
    );
}

#[test]
fn test_proxy_backend_proxy_protocol_rejected_on_http_proxy() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_proxy_protocol = Some(ferrum_edge::config::types::BackendProxyProtocol::V2);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_proxy_protocol") && e.contains("tcp")),
        "expected TCP-only rejection, got: {errs:?}"
    );
}

#[test]
fn test_proxy_backend_proxy_protocol_rejected_on_udp_proxy() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Udp);
    proxy.listen_port = Some(5353);
    proxy.backend_proxy_protocol = Some(ferrum_edge::config::types::BackendProxyProtocol::V2);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_proxy_protocol") && e.contains("TCP-borne")),
        "expected TCP-borne rejection, got: {errs:?}"
    );
}

#[test]
fn test_proxy_backend_proxy_protocol_accepted_on_tcp_proxy() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    proxy.backend_proxy_protocol = Some(ferrum_edge::config::types::BackendProxyProtocol::V2);
    assert!(
        proxy.validate_fields().is_ok(),
        "tcp stream proxy must accept backend_proxy_protocol: {:?}",
        proxy.validate_fields()
    );
}

#[test]
fn test_proxy_name_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.name = Some("a".repeat(MAX_NAME_LENGTH + 1));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("name") && e.contains("exceed"))
    );
}

#[test]
fn test_proxy_backend_host_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_host = "a".repeat(MAX_BACKEND_HOST_LENGTH + 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_host") && e.contains("exceed"))
    );
}

#[test]
fn test_proxy_backend_host_contains_scheme() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_host = "http://example.com".into();
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("scheme")));
}

/// Issue #7678: the proxy appends the forwarded path to `backend_path` as
/// text, so `?`, `#` or whitespace would move the forwarded path into the
/// backend query, drop it, or break the request line. Operator entry points
/// refuse such a value; database/CP/DP loads keep loading a stored one.
#[test]
fn test_backend_path_must_be_a_path_prefix_on_operator_entry_points() {
    for bad in [
        "/base?k=v",
        "/base#frag",
        "/ba se",
        "/base\u{a0}x",
        "?",
        "#",
    ] {
        let mut proxy = make_proxy("p", "/p");
        proxy.backend_path = Some(bad.to_string());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("backend_path must be a path prefix")),
            "{bad:?}: {errs:?}"
        );
        // Stored-row loads are not refused.
        let loaded = GatewayConfig {
            proxies: vec![proxy.clone()],
            ..Default::default()
        };
        assert!(loaded.validate_all_fields(30).is_ok(), "{bad:?}");
        // File mode refuses it through the operator-provided pass.
        let errs = loaded.validate_operator_provided_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.starts_with("Proxy \"p\":")
                && e.contains("backend_path must be a path prefix")),
            "{bad:?}: {errs:?}"
        );

        let mut upstream = make_upstream("u");
        upstream.targets[0].path = Some(bad.to_string());
        assert!(upstream.validate_fields().is_ok(), "{bad:?}");
        let errs = upstream.validate_operator_provided_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("targets[0].path must be a path prefix")),
            "{bad:?}: {errs:?}"
        );
    }

    for good in ["/base", "/base/", "base", "/a/b%3Fc", "/"] {
        let mut proxy = make_proxy("p", "/p");
        proxy.backend_path = Some(good.to_string());
        assert!(proxy.validate_fields().is_ok(), "{good:?}");
        let mut upstream = make_upstream("u");
        upstream.targets[0].path = Some(good.to_string());
        assert!(
            upstream.validate_operator_provided_fields().is_ok(),
            "{good:?}"
        );
    }

    // Restore and `validate --backup` re-admit each stored API spec document;
    // its embedded proxy and upstream get the same checks as a submission.
    let extractor = include_str!("../../../src/admin/api_specs/extractor.rs");
    let stored = extractor
        .split("pub(crate) fn admit_stored_spec_extensions(")
        .nth(1)
        .and_then(|tail| tail.split("\n}\n").next())
        .expect("stored-spec admission");
    assert!(stored.contains("proxy.backend_path_admission_error()"));
    assert!(stored.contains("upstream.validate_operator_provided_fields()"));
}

/// Issue #7678: file mode refuses a backend path that is not a path prefix
/// before the validation pipeline runs, so a refused document never logs the
/// stored-row warning ("the stored value is still loaded"), on load or reload.
#[test]
fn test_file_mode_refusal_of_backend_path_does_not_log_stored_row_warning() {
    use std::io::Write;

    let document = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "path-proxy",
            "listen_path": "/p",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 3000,
            "backend_path": "/base?token=zz9"
        }],
        "upstreams": [{
            "id": "path-upstream",
            "targets": [{"host": "localhost", "port": 3001, "path": "/x#frg"}]
        }],
        "consumers": [],
        "plugin_configs": []
    });
    let mut file = tempfile::NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", serde_json::to_string(&document).unwrap()).unwrap();
    let path = file.path().to_str().unwrap();
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();

    let (logs, guard) = capture_ws_origin_logs();
    let load = ferrum_edge::config::file_loader::load_config_from_file(path, 30, &policy, "ferrum");
    let reload =
        ferrum_edge::config::file_loader::reload_config_from_file(path, 30, &policy, "ferrum");
    drop(guard);
    for (operation, result) in [("load", load), ("reload", reload)] {
        let error = format!("{:#}", result.expect_err(operation));
        assert!(
            error.contains("2 backend path(s) are not a path prefix")
                && error.contains("backend_path must be a path prefix")
                && error.contains("targets[0].path must be a path prefix"),
            "{operation}: {error}"
        );
    }
    let output = logs.contents();
    assert!(
        !output.contains("stored proxy `backend_path`")
            && !output.contains("stored upstream target `path`")
            && !output.contains("still loaded"),
        "a refused file-mode document must not log the stored-row warning: {output}"
    );
}

/// Issue #7678: the refusal's rule text must survive the startup / `validate`
/// diagnostic sanitizer, which withholds every quoted span (issue #7720).
#[test]
fn test_backend_path_prefix_rule_survives_the_startup_sanitizer() {
    let mut proxy = make_proxy("p", "/p");
    proxy.backend_path = Some("/base?k=v".to_string());
    let config = GatewayConfig {
        proxies: vec![proxy],
        ..Default::default()
    };
    let errors = config.validate_operator_provided_fields().unwrap_err();
    let rendered = ferrum_edge::util::deserialization::sanitize_custom_message(&errors.join("; "));
    assert!(
        rendered.contains(
            "backend_path must be a path prefix: it must not contain `?`, `#` or whitespace"
        ),
        "{rendered}"
    );
}

/// Issue #7678: database, CP and DP loads keep loading a stored row whose
/// `backend_path` / target `path` admission now refuses, and warn once per
/// resource per validation pass, naming the resource and field but never the path value
/// (a query string can carry a token). Restore (the admission variant) and
/// clean paths do not warn.
#[test]
fn test_stored_backend_path_not_a_prefix_warns_on_load() {
    let secret_path = "/hook?token=s3cr3t-value";

    let mut proxy = make_proxy("bad-path-proxy", "/p");
    proxy.backend_path = Some(secret_path.to_string());
    let mut upstream = make_upstream("bad-path-upstream");
    upstream.targets[0].path = Some("/ok".to_string());
    for port in [3001, 3002] {
        let mut target = upstream.targets[0].clone();
        target.port = port;
        target.path = Some("/x#frg-zz9".to_string());
        upstream.targets.push(target);
    }
    let mut clean_proxy = make_proxy("clean-proxy", "/c");
    clean_proxy.backend_path = Some("/a/b%3Fc".to_string());
    let config = GatewayConfig {
        proxies: vec![proxy.clone(), clean_proxy.clone()],
        upstreams: vec![upstream.clone()],
        ..Default::default()
    };

    // The load path warns and still accepts the rows.
    let (logs, guard) = capture_ws_origin_logs();
    assert!(config.validate_all_fields(30).is_ok());
    drop(guard);
    let output = logs.contents();
    let proxy_warnings = output
        .lines()
        .filter(|line| line.contains("stored proxy `backend_path`"))
        .count();
    let upstream_warnings = output
        .lines()
        .filter(|line| line.contains("stored upstream target `path`"))
        .count();
    assert_eq!(proxy_warnings, 1, "one warning per proxy: {output}");
    assert_eq!(upstream_warnings, 1, "one warning per upstream: {output}");
    assert!(
        output.contains("bad-path-proxy"),
        "names the proxy: {output}"
    );
    assert!(
        output.contains("bad-path-upstream"),
        "names the upstream: {output}"
    );
    assert!(
        output.contains("field=\"backend_path\"") || output.contains("field=backend_path"),
        "names the proxy field: {output}"
    );
    assert!(
        output.contains("targets[1].path") && output.contains("affected_targets=2"),
        "names the first affected target and the count: {output}"
    );
    assert!(
        output.contains("next Admin API write"),
        "says the next write is refused: {output}"
    );
    assert!(!output.contains("clean-proxy"), "clean path: {output}");
    assert!(
        !output.contains("s3cr3t") && !output.contains("frg-zz9"),
        "the path value is never logged: {output}"
    );

    // Direct triggers: exactly the values admission refuses.
    for (path, warns) in [
        ("/base?k=v", true),
        ("/base#frag", true),
        ("/ba se", true),
        ("/base", false),
        ("/a/b%3Fc", false),
    ] {
        let mut proxy = make_proxy("p", "/p");
        proxy.backend_path = Some(path.to_string());
        assert_eq!(
            proxy.warn_stored_backend_path_not_a_prefix(),
            warns,
            "{path:?}"
        );
        assert_eq!(
            proxy.backend_path_admission_error().is_some(),
            warns,
            "{path:?}"
        );
        let mut upstream = make_upstream("u");
        upstream.targets[0].path = Some(path.to_string());
        assert_eq!(
            upstream.warn_stored_target_paths_not_a_prefix(),
            warns,
            "{path:?}"
        );
    }
    let mut no_path = make_proxy("p", "/p");
    no_path.backend_path = None;
    assert!(!no_path.warn_stored_backend_path_not_a_prefix());

    // Restore validates through the admission variant, which refuses these
    // values elsewhere and must not claim they are still loaded.
    let (logs, guard) = capture_ws_origin_logs();
    let _ = config.validate_all_fields_for_admission_with_ip_policy(
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
    );
    drop(guard);
    let output = logs.contents();
    assert!(
        !output.contains("stored proxy `backend_path`")
            && !output.contains("stored upstream target `path`"),
        "restore must not warn: {output}"
    );
}

#[test]
fn test_proxy_backend_path_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_path = Some("a".repeat(MAX_BACKEND_PATH_LENGTH + 1));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_path") && e.contains("exceed"))
    );
}

#[test]
fn test_proxy_listen_path_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = Some(format!("/{}", "a".repeat(MAX_LISTEN_PATH_LENGTH)));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("listen_path") && e.contains("exceed"))
    );
}

#[test]
fn test_proxy_listen_path_control_chars() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = Some("/api\x00test".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("listen_path") && e.contains("control"))
    );
}

#[test]
fn test_proxy_http_listen_path_must_start_with_slash_or_regex_prefix() {
    let proxy = make_proxy("test", "api");
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("listen_path must start with `/`, `~` (regex), or `=/` (exact)"))
    );
    // Issue #7720: the allowed prefixes are fixed text and must survive the
    // startup diagnostic sanitizer used by `validate` and startup.
    for errors in [
        errs,
        make_proxy("test", "=api").validate_fields().unwrap_err(),
    ] {
        for error in errors
            .iter()
            .filter(|e| e.contains("listen_path must start"))
        {
            let rendered = ferrum_edge::util::deserialization::sanitize_custom_message(error);
            assert_eq!(&rendered, error, "nothing in the rule is withheld");
        }
    }
}

#[test]
fn test_proxy_listen_path_rejects_non_canonical_policy_paths() {
    const MARKER: &str = "canonical policy path";

    // Prefix form, uppercase / lowercase single-encoded separator.
    let mut proxy = make_proxy("test", "/api");
    for path in ["/api%2Fadmin", "/api%2fadmin"] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains(MARKER)),
            "expected encoded-separator rejection for {path:?}, got {errs:?}"
        );
    }

    // Prefix form, uppercase / lowercase double-encoded.
    for path in ["/api%252Fadmin", "/api%252fadmin"] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains(MARKER)),
            "expected double-encoding rejection for {path:?}, got {errs:?}"
        );
    }

    // Escapes of characters that are legal literally in a path decode during
    // canonicalization, so `/%61dmin` is a different (unreachable) spelling of
    // `/admin` rather than a stricter one. Admission must refuse it.
    proxy.listen_path = Some("/%61dmin".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains(MARKER)),
        "expected ordinary-single-encoding rejection, got {errs:?}"
    );

    // Encoded backslash, encoded dot segment, encoded NUL, and a truncated
    // escape are all refused for the same reason.
    for path in ["/api%5Cadmin", "/api/%2e%2e/admin", "/api%00", "/api%2"] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains(MARKER)),
            "expected non-canonical rejection for {path:?}, got {errs:?}"
        );
    }

    // Exact (`=/…`) form is also rejected.
    proxy.listen_path = Some("=/api%2Fadmin".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains(MARKER)),
        "expected exact-form rejection, got {errs:?}"
    );

    // Regex (`~…`) form is also rejected — request paths are canonicalized
    // before regex evaluation, so a pattern with `%2F` could never match.
    proxy.listen_path = Some("~/api%2F.*".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains(MARKER)),
        "expected regex-form rejection, got {errs:?}"
    );

    // An escape of a byte outside the `pchar` decode set (`%20` for space,
    // `%7B` for a brace, `%C3%A9` for `é`) can neither be retained nor decoded
    // into the forwarded target, so the runtime refuses those request paths
    // outright and such a listen_path is dead config.
    for path in ["/api%20name", "/api/%7Bid%7D", "/caf%C3%A9"] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains(MARKER)),
            "expected unrepresentable-escape rejection for {path:?}, got {errs:?}"
        );
    }

    // A literal dot segment or backslash is refused too: every RFC 3986 /
    // WHATWG normalizer removes dot segments and the `url` parser treats `\`
    // as a separator, so neither can appear in a canonical request path and
    // neither is reachable as a literal listen_path.
    for path in [
        "/api/../admin",
        "/api/./admin",
        "/api/..",
        // A `;` path parameter does not stop a segment being a dot segment
        // (GHSA-5mrg-vq2h-6j3w), literal or with an escaped delimiter.
        "/api/..;/admin",
        "/api/.;x/admin",
        "/api/..%3B/admin",
        "/api\\admin",
        "=/api/../admin",
    ] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains(MARKER)),
            "expected literal-structure rejection for {path:?}, got {errs:?}"
        );
    }

    // Negative: a `~regex` listen_path is a pattern, not a literal path. `\`
    // and `.` are regex syntax there, and the canonical path it is matched
    // against already cannot contain a dot segment or a backslash, so holding
    // the pattern to the literal rules would kill a working route without
    // closing anything.
    for path in [r"~^/v1\.0/.*", "~^/api/v[0-9]+", "~(?i:/Api.*)"] {
        proxy.listen_path = Some(path.into());
        if let Err(errs) = proxy.validate_fields() {
            assert!(
                !errs.iter().any(|e| e.contains(MARKER)),
                "did not expect a canonical-path rejection for pattern {path:?}, got {errs:?}"
            );
        }
    }

    // A `.` inside a segment is an ordinary path character and stays valid.
    proxy.listen_path = Some("/v1.0/reports".into());
    if let Err(errs) = proxy.validate_fields() {
        assert!(
            !errs.iter().any(|e| e.contains(MARKER)),
            "did not expect a canonical-path rejection for `/v1.0/reports`, got {errs:?}"
        );
    }

    // A non-final empty segment, or one empty before its first `;`, never
    // survives request canonicalization (GHSA-fcqw-793q-wg5x). A trailing
    // slash is still fine.
    for path in ["//api", "/api//admin", "/api/;x/admin", "=/api//admin"] {
        proxy.listen_path = Some(path.into());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains(MARKER) && e.contains("empty_segment")),
            "expected empty-segment rejection for {path:?}, got {errs:?}"
        );
    }
    proxy.listen_path = Some("/api/".into());
    assert!(
        proxy.validate_fields().is_ok(),
        "a trailing slash is not an empty segment: {:?}",
        proxy.validate_fields()
    );
}

#[test]
fn test_proxy_listen_path_with_path_parameter_requires_opt_in() {
    // A `;` in the request path is refused unless the routed proxy opts in
    // (GHSA-fcqw-793q-wg5x), so a literal listen_path carrying one is
    // unreachable without `allow_path_parameters`.
    let mut proxy = make_proxy("test", "/api;v=1");
    assert!(!proxy.allow_path_parameters, "the opt-in defaults to false");
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("allow_path_parameters")),
        "expected an opt-in rejection, got {errs:?}"
    );

    proxy.allow_path_parameters = true;
    assert!(
        proxy.validate_fields().is_ok(),
        "an opted-in proxy may route on a path parameter: {:?}",
        proxy.validate_fields()
    );

    // A `~regex` is a pattern: `;` there need not require a parameter.
    proxy.allow_path_parameters = false;
    proxy.listen_path = Some("~^/api(;.*)?$".into());
    if let Err(errs) = proxy.validate_fields() {
        assert!(
            !errs.iter().any(|e| e.contains("allow_path_parameters")),
            "a regex listen_path must not require the opt-in: {errs:?}"
        );
    }
}

#[test]
fn test_proxy_allow_path_parameters_rejected_on_stream_proxy() {
    let mut proxy = make_proxy("test", "/api");
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    proxy.allow_path_parameters = true;
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("allow_path_parameters")),
        "expected a stream-proxy rejection, got {errs:?}"
    );

    proxy.allow_path_parameters = false;
    assert!(
        proxy.validate_fields().is_ok(),
        "the default stays valid on a stream proxy: {:?}",
        proxy.validate_fields()
    );
}

#[test]
fn test_proxy_allow_path_parameters_serde_default_is_false() {
    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 8080
    }))
    .expect("proxy without the field deserializes");
    assert!(!proxy.allow_path_parameters);

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 8080,
        "allow_path_parameters": true
    }))
    .expect("proxy with the field deserializes");
    assert!(proxy.allow_path_parameters);
    assert_eq!(
        serde_json::to_value(&proxy).expect("serialize")["allow_path_parameters"],
        serde_json::json!(true)
    );
}

#[test]
fn test_stream_proxy_requires_listen_path_none() {
    // Stream proxies route on listen_port and must have listen_path == None.
    // A populated listen_path is now a hard error (breaking change).
    let mut proxy = make_proxy("test", "/ignored");
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("stream") && e.contains("listen_path")),
        "Expected error about stream proxy not setting listen_path, got: {:?}",
        errs
    );

    // With listen_path = None it validates.
    proxy.listen_path = None;
    assert!(
        proxy.validate_fields().is_ok(),
        "Stream proxy with listen_path=None and listen_port set should be valid: {:?}",
        proxy.validate_fields()
    );
}

#[test]
fn test_stream_proxy_rejects_empty_string_listen_path() {
    // Empty-string listen_path is invalid input — stream proxies must use
    // None, not "". This catches mis-written fixtures loudly.
    let mut proxy = make_proxy("test", "");
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_port = Some(5432);
    let result = proxy.validate_fields();
    assert!(
        result.is_err(),
        "Stream proxy with listen_path=Some(\"\") should be rejected"
    );
}

#[test]
fn test_proxy_backend_host_control_chars() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_host = "localhost\x00evil".into();
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_host") && e.contains("control"))
    );
}

#[test]
fn test_proxy_too_many_hosts() {
    let mut proxy = make_proxy("test", "/api");
    proxy.hosts = (0..MAX_HOSTS_PER_PROXY + 1)
        .map(|i| format!("host{}.example.com", i))
        .collect();
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("hosts")));
}

#[test]
fn test_proxy_overlong_unicode_host_reports_error_without_panicking() {
    let mut proxy = make_proxy("test", "/api");
    proxy.hosts = vec!["€".repeat(90)];

    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("host entry") && e.contains("must not exceed"))
    );
}

#[test]
fn test_proxy_timeout_zero_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_connect_timeout_ms = 0;
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_connect_timeout_ms"))
    );
}

#[test]
fn test_proxy_timeout_too_large_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_read_timeout_ms = MAX_TIMEOUT_MS + 1;
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("backend_read_timeout_ms")));
}

#[test]
fn test_proxy_backend_rw_timeout_zero_allowed() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_read_timeout_ms = 0;
    proxy.backend_write_timeout_ms = 0;
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_pool_timeout_validated() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_idle_timeout_seconds = Some(0);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("pool_idle_timeout_seconds")));
}

#[test]
fn test_proxy_circuit_breaker_validated() {
    let mut proxy = make_proxy("test", "/api");
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 0, // Invalid: must be >= 1
        success_threshold: 3,
        timeout_seconds: 30,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("`circuit_breaker.failure_threshold`"))
    );
}

#[test]
fn test_proxy_retry_validated() {
    let mut proxy = make_proxy("test", "/api");
    proxy.retry = Some(RetryConfig {
        max_retries: 200, // Invalid: exceeds MAX_RETRIES (100)
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".into()],
        backoff: BackoffStrategy::Fixed { delay_ms: 100 },
        retry_on_connect_failure: true,
    });
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("`retry.max_retries`")));
}

#[test]
fn test_proxy_retry_backoff_base_exceeds_max() {
    let mut proxy = make_proxy("test", "/api");
    proxy.retry = Some(RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".into()],
        backoff: BackoffStrategy::Exponential {
            base_ms: 5000,
            max_ms: 1000, // Invalid: base > max
        },
        retry_on_connect_failure: true,
    });
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("base_ms") && e.contains("must not exceed"))
    );
}

#[test]
fn test_proxy_circuit_breaker_invalid_status_codes() {
    let mut proxy = make_proxy("test", "/api");
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 5,
        success_threshold: 3,
        timeout_seconds: 30,
        failure_status_codes: vec![999], // Invalid HTTP status code
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("failure_status_codes") && e.contains("999"))
    );
}

// ---- Consumer field validation tests ----

#[test]
fn test_consumer_valid_fields_passes() {
    let consumer = make_consumer("test", "alice");
    assert!(consumer.validate_fields().is_ok());
}

#[test]
fn test_consumer_username_too_long() {
    let consumer = make_consumer("test", &"a".repeat(MAX_USERNAME_LENGTH + 1));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("username")));
}

/// Issue #7666: resource string limits are UTF-8 byte bounds, and the
/// diagnostic says so. 200 two-byte characters are 400 bytes.
#[test]
fn test_consumer_username_limit_is_reported_in_utf8_bytes() {
    let consumer = make_consumer("test", &"\u{e9}".repeat(200));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e
            == &format!(
                "username must not exceed {MAX_USERNAME_LENGTH} bytes (UTF-8) (got 400 bytes)"
            )),
        "unexpected diagnostics: {errs:?}"
    );
    assert!(
        !errs.iter().any(|e| e.contains("characters")),
        "a byte bound must not be reported as characters: {errs:?}"
    );

    // Exactly at the byte bound is accepted, whatever the character count.
    let at_bound = "\u{e9}".repeat(MAX_USERNAME_LENGTH / 2);
    assert!(make_consumer("test", &at_bound).validate_fields().is_ok());

    // Proxy host entries: 90 x `€` is 90 characters but 270 UTF-8 bytes.
    let mut proxy = make_proxy("test", "/api");
    proxy.hosts = vec!["\u{20ac}".repeat(90)];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.starts_with("host entry") && e.ends_with("bytes (UTF-8) (got 270 bytes)")),
        "unexpected diagnostics: {errs:?}"
    );
    assert!(
        !errs.iter().any(|e| e.contains("characters")),
        "a byte bound must not be reported as characters: {errs:?}"
    );
}

#[test]
fn test_consumer_username_control_chars() {
    let consumer = make_consumer("test", "alice\x00evil");
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("username") && e.contains("control"))
    );
}

#[test]
fn test_consumer_custom_id_too_long() {
    let mut consumer = make_consumer("test", "alice");
    consumer.custom_id = Some("a".repeat(256));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("custom_id")));
}

#[test]
fn test_consumer_username_empty_rejected() {
    let consumer = make_consumer("test", "   ");
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("username must not be empty"))
    );
}

// ── Issue #5009: a colon-bearing username cannot present Basic credentials ──
//
// RFC 7617 §2 splits the decoded `user-id ":" password` at the FIRST colon, so
// no `Authorization: Basic` value can carry a user-id containing one. Such a
// consumer used to start fine and then fail every login with 401.

#[test]
fn test_consumer_colon_username_with_basicauth_is_rejected() {
    let mut consumer = make_consumer("test", "alice:admin");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": format!("hmac_sha256:{}", "a".repeat(64))}]),
    );
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("username must not contain ':'") && e.contains("basicauth")),
        "unusable Basic user-id must be refused at admission: {errs:?}"
    );
}

/// Issue #7217: a credential type key that fails the path-safe name rule is
/// reported once, by that rule, which Debug-quotes it. The per-entry checks
/// that render the key bare in a `credentials.<type>[<n>]` path must not run.
#[test]
fn test_consumer_unsafe_credential_type_is_not_rendered_in_entry_paths() {
    let mut consumer = make_consumer("test", "alice");
    consumer
        .credentials
        .insert("bad key'".into(), serde_json::json!([]));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("credential type")),
        "the name rule must report the key: {errs:?}"
    );
    assert!(
        errs.iter().all(|e| !e.contains("credentials.bad key")),
        "an unsafe key must not be interpolated bare: {errs:?}"
    );
}

#[test]
fn test_consumer_colon_username_without_basicauth_is_admitted() {
    // The restriction is Basic-specific: other credential types represent a
    // colon-bearing identity perfectly well.
    let mut consumer = make_consumer("test", "alice:admin");
    consumer.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "the-key-0123456789"}]),
    );
    assert!(
        consumer.validate_fields().is_ok(),
        "{:?}",
        consumer.validate_fields()
    );
}

#[test]
fn test_consumer_basicauth_password_may_contain_a_colon() {
    // Only the user-id is delimiter-constrained; colons in the password are
    // valid RFC 7617 and must keep working.
    let mut consumer = make_consumer("test", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password": "audit:password"}]),
    );
    assert!(
        consumer.validate_fields().is_ok(),
        "{:?}",
        consumer.validate_fields()
    );
}

#[test]
fn test_consumer_colon_username_with_empty_basicauth_array_is_still_reported() {
    // An empty credential array is already refused; the username rule must not
    // be the only thing keeping this configuration out, but it must not crash
    // or silently pass either.
    let mut consumer = make_consumer("test", "alice:admin");
    consumer
        .credentials
        .insert("basicauth".into(), serde_json::json!([]));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("must not be empty")),
        "{errs:?}"
    );
}

#[test]
fn test_consumer_credential_value_too_long() {
    let mut consumer = make_consumer("test", "alice");
    consumer.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "a".repeat(MAX_CREDENTIAL_VALUE_LENGTH + 1)}]),
    );
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("credentials.keyauth[0].key") && e.contains("exceed"))
    );
}

#[test]
fn test_consumer_credential_control_chars() {
    let mut consumer = make_consumer("test", "alice");
    consumer
        .credentials
        .insert("keyauth".into(), serde_json::json!([{"key": "abc\x00def"}]));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("credentials.keyauth[0].key") && e.contains("control"))
    );
}

#[test]
fn test_consumer_basicauth_accepts_one_plaintext_or_canonical_hash() {
    for credential in [
        serde_json::json!({"password": "admin-write-password"}),
        serde_json::json!({"password_hash": format!("hmac_sha256:{}", "a".repeat(64))}),
    ] {
        let mut consumer = make_consumer("test", "alice");
        consumer
            .credentials
            .insert("basicauth".into(), serde_json::json!([credential]));
        assert!(consumer.validate_fields().is_ok());
    }
}

#[test]
fn test_consumer_basicauth_rejects_unusable_entries() {
    let invalid_credentials = [
        serde_json::json!({}),
        serde_json::json!({"password": "secret", "password_hash": format!("hmac_sha256:{}", "a".repeat(64))}),
        serde_json::json!({"password": "secret", "unexpected": true}),
        serde_json::json!({"password": ""}),
        serde_json::json!({"password": "embedded\0null"}),
        serde_json::json!({"password": 42}),
        serde_json::json!({"password_hash": "hmac_sha256:not-hex"}),
        serde_json::json!({"password_hash": format!("hmac_sha256:{}", "A".repeat(64))}),
        serde_json::json!({"password_hash": 42}),
    ];

    for credential in invalid_credentials {
        let mut consumer = make_consumer("test", "alice");
        consumer
            .credentials
            .insert("basicauth".into(), serde_json::json!([credential]));
        let errors = consumer.validate_fields().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("credentials.basicauth[0]")),
            "unexpected errors: {errors:?}"
        );
    }
}

#[test]
fn test_basic_auth_hmac_secret_requires_32_bytes() {
    assert!(validate_basic_auth_hmac_secret(&"x".repeat(31)).is_err());
    assert!(validate_basic_auth_hmac_secret(&"x".repeat(32)).is_ok());
}

#[test]
fn test_consumer_keyauth_requires_nonempty_string_key() {
    for credential in [
        serde_json::json!({}),
        serde_json::json!({"kee": "misspelled"}),
        serde_json::json!({"key": 42}),
        serde_json::json!({"key": ""}),
        serde_json::json!({"key": "   "}),
    ] {
        let mut consumer = make_consumer("test", "alice");
        consumer
            .credentials
            .insert("keyauth".into(), serde_json::json!([credential]));

        let errors = consumer
            .validate_fields()
            .expect_err("malformed keyauth credentials must fail closed");
        assert!(
            errors
                .iter()
                .any(|error| error.contains("credentials.keyauth[0].key")),
            "unexpected errors: {errors:?}"
        );
    }
}

#[test]
fn test_consumer_keyauth_accepts_valid_rotation_array() {
    let mut consumer = make_consumer("test", "alice");
    consumer.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "current-key-0123456789"}, {"key": "next-key-0123456789"}]),
    );

    assert!(consumer.validate_fields().is_ok());
}

#[test]
fn test_consumer_credentials_total_size_limit() {
    let mut consumer = make_consumer("test", "alice");
    // Create a single credential value that exceeds 64KB
    let big_value = "a".repeat(MAX_CREDENTIALS_SIZE + 1);
    consumer
        .credentials
        .insert("keyauth".into(), serde_json::json!([{"key": big_value}]));
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("credentials JSON") && e.contains("exceed"))
    );
}

#[test]
fn test_consumer_acl_groups_valid() {
    let mut consumer = make_consumer("test", "alice");
    consumer.acl_groups = vec!["engineering".into(), "platform".into()];
    assert!(consumer.validate_fields().is_ok());
}

#[test]
fn test_consumer_acl_groups_empty_entry_rejected() {
    let mut consumer = make_consumer("test", "alice");
    consumer.acl_groups = vec!["engineering".into(), "".into()];
    let errs = consumer.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("acl_groups[1]")));
}

#[test]
fn test_consumer_acl_groups_too_many_rejected() {
    let mut consumer = make_consumer("test", "alice");
    consumer.acl_groups = (0..501).map(|i| format!("group-{}", i)).collect();
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("acl_groups") && e.contains("500"))
    );
}

#[test]
fn test_consumer_acl_groups_entry_too_long_rejected() {
    let mut consumer = make_consumer("test", "alice");
    consumer.acl_groups = vec!["a".repeat(256)];
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("acl_groups entry") && e.contains("255"))
    );
}

#[test]
fn test_consumer_acl_groups_control_chars_rejected() {
    let mut consumer = make_consumer("test", "alice");
    consumer.acl_groups = vec!["group\x00evil".into()];
    let errs = consumer.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("acl_groups entry") && e.contains("control"))
    );
}

// ---- Upstream field validation tests ----

#[test]
fn test_upstream_valid_fields_passes() {
    let upstream = make_upstream("test");
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_upstream_backend_tls_sni_validated() {
    let mut upstream = make_upstream("test");
    upstream.backend_tls_sni = Some("http://reviews.mesh.internal".into());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_sni") && e.contains("scheme"))
    );

    let mut upstream = make_upstream("test");
    upstream.backend_tls_sni = Some("*.mesh.internal".into());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_sni") && e.contains("exact hostname"))
    );
}

#[test]
fn test_upstream_backend_tls_sni_rejects_ip_literals() {
    // RFC 6066 §3: SNI host_name must not be an IP address.
    let mut upstream = make_upstream("test");
    upstream.backend_tls_sni = Some("10.0.0.8".into());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_sni") && e.contains("IP address")),
        "got: {errs:?}"
    );

    upstream.backend_tls_sni = Some("2001:db8::1".into());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_sni") && e.contains("IP address")),
        "got: {errs:?}"
    );
}

#[test]
fn test_upstream_backend_tls_san_allow_list_validated() {
    let mut upstream = make_upstream("test");
    upstream.backend_tls_san_allow_list = vec![
        "reviews.mesh.internal".into(),
        "spiffe://cluster.local/ns/default/sa/reviews".into(),
        "10.0.0.8".into(),
    ];
    assert!(upstream.validate_fields().is_ok());

    upstream.backend_tls_san_allow_list.push(String::new());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_san_allow_list[3]") && e.contains("empty"))
    );
}

#[test]
fn test_upstream_backend_tls_san_allow_list_limit() {
    let mut upstream = make_upstream("test");
    upstream.backend_tls_san_allow_list = (0..=MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES)
        .map(|i| format!("san-{i}.mesh.internal"))
        .collect();
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_san_allow_list") && e.contains("more than"))
    );
}

#[test]
fn test_upstream_backend_tls_san_allow_list_entry_length_limit() {
    let mut upstream = make_upstream("test");
    upstream.backend_tls_san_allow_list = vec![format!(
        "{}.mesh.internal",
        "a".repeat(MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRY_LENGTH)
    )];
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_san_allow_list[0]") && e.contains("must not exceed"))
    );
}

#[test]
fn test_upstream_backend_tls_san_allow_list_rejects_spiffe_without_path() {
    let mut upstream = make_upstream("test");
    upstream.backend_tls_san_allow_list = vec!["spiffe://cluster.local".into()];
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_san_allow_list[0]") && e.contains("non-empty path"))
    );

    upstream.backend_tls_san_allow_list = vec!["spiffe://cluster.local/".into()];
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_san_allow_list[0]") && e.contains("non-empty path"))
    );

    upstream.backend_tls_san_allow_list =
        vec!["spiffe://cluster.local/ns/default/sa/reviews".into()];
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_upstream_requires_targets_or_service_discovery() {
    let mut upstream = make_upstream("test");
    upstream.targets.clear();
    upstream.service_discovery = None;
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("must have at least one target or service_discovery"))
    );
}

#[test]
fn test_upstream_name_too_long() {
    let mut upstream = make_upstream("test");
    upstream.name = Some("a".repeat(MAX_NAME_LENGTH + 1));
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("name") && e.contains("exceed"))
    );
}

#[test]
fn test_upstream_too_many_targets() {
    let mut upstream = make_upstream("test");
    upstream.targets = (0..MAX_TARGETS_PER_UPSTREAM + 1)
        .map(|i| UpstreamTarget {
            host: format!("host{}.example.com", i),
            port: 3000,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        })
        .collect();
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("targets")));
}

#[test]
fn test_upstream_target_empty_host() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].host = "".into();
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targets[0].host") && e.contains("empty"))
    );
}

#[test]
fn test_upstream_target_host_too_long() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].host = "a".repeat(MAX_BACKEND_HOST_LENGTH + 1);
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targets[0].host") && e.contains("exceed"))
    );
}

#[test]
fn test_upstream_target_port_zero() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].port = 0;
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("targets[0].port")));
}

#[test]
fn test_upstream_target_weight_zero() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].weight = 0;
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("targets[0].weight")));
}

#[test]
fn test_upstream_target_weight_too_large() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].weight = 70000;
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("targets[0].weight")));
}

#[test]
fn test_upstream_target_path_too_long() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].path = Some("a".repeat(MAX_BACKEND_PATH_LENGTH + 1));
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targets[0].path") && e.contains("exceed"))
    );
}

#[test]
fn test_upstream_target_path_control_chars() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].path = Some("/api\x00evil".into());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targets[0].path") && e.contains("control"))
    );
}

#[test]
fn test_upstream_target_path_valid() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].path = Some("/api/v1/service".into());
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_upstream_target_locality_valid_forms_accepted() {
    for value in [
        "us-west",
        "us-west/us-west-1",
        "us-west/us-west-1/a",
        " us-west / us-west-1 / a ",
    ] {
        let mut upstream = make_upstream("test");
        upstream.targets[0].locality = Some(value.into());
        assert!(
            upstream.validate_fields().is_ok(),
            "valid locality '{value}' should pass validation"
        );
    }
}

#[test]
fn test_upstream_target_locality_rejects_malformed() {
    for bad in ["", "   ", "/zone/a", "/", "  /  "] {
        let mut upstream = make_upstream("test");
        upstream.targets[0].locality = Some(bad.into());
        let errs = upstream
            .validate_fields()
            .expect_err("malformed locality must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("targets[0].locality")),
            "expected locality rejection for '{bad}', got: {errs:?}"
        );
    }
}

#[test]
fn test_upstream_target_locality_too_long() {
    use ferrum_edge::config::types::MAX_LOCALITY_LENGTH;

    let mut upstream = make_upstream("test");
    upstream.targets[0].locality = Some("a".repeat(MAX_LOCALITY_LENGTH + 1));
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("targets[0].locality") && e.contains("exceed"))
    );
}

#[test]
fn test_upstream_source_locality_rejected_by_admin_api() {
    let mut upstream = make_upstream("test");
    upstream.source_locality = Some("us-west/us-west-1/a".into());
    // The projected-field rejection is scoped to the admin write path
    // (`validate_operator_provided_fields`), NOT `validate_fields` (which also runs on
    // the runtime mesh-apply path, where the field is legitimately projected).
    let errs = upstream
        .validate_operator_provided_fields()
        .expect_err("source_locality must be rejected on the admin write path");
    assert!(
        errs.iter().any(|e| e.contains("source_locality")
            && e.contains("cannot be set directly via the admin API")),
        "expected source_locality admin-API rejection, got: {errs:?}"
    );
    // Runtime apply must NOT reject (no false "misconfigured" warning).
    assert!(
        upstream.validate_fields().is_ok(),
        "validate_fields must not reject a mesh-projected source_locality on the runtime path"
    );
}

#[test]
fn test_upstream_mesh_target_tags_rejected_in_operator_config() {
    let mut upstream = make_upstream("test");
    upstream.targets[0].tags = HashMap::from([
        ("environment".to_string(), "production".to_string()),
        (
            "mesh.unix_socket".to_string(),
            "/run/containerd/containerd.sock".to_string(),
        ),
        ("mesh.future_transport".to_string(), "enabled".to_string()),
    ]);

    let errors = upstream
        .validate_operator_provided_fields()
        .expect_err("operator-provided targets must not forge reserved mesh tags");
    assert_eq!(errors.len(), 1, "ordinary target tags must remain allowed");
    assert!(
        errors[0].contains("targets[0].tags") && errors[0].contains("reserved mesh.* namespace"),
        "expected a redacted reserved-tag rejection, got: {errors:?}"
    );
    assert!(!errors[0].contains("mesh.unix_socket"), "{errors:?}");
    assert!(!errors[0].contains("mesh.future_transport"), "{errors:?}");

    assert!(
        upstream.validate_fields().is_ok(),
        "mesh materialization must continue accepting its trusted transport tags"
    );
}

#[test]
fn test_upstream_reserved_srv_priority_tags_rejected_in_operator_config() {
    // Issue #4291: `ferrum.srv.*` is the internal DNS-SD RFC 2782 priority
    // contract between the discoverer and the load balancer's candidate
    // filter. A static target must not be able to claim a DNS tier.
    let prefix = ferrum_edge::_test_support::reserved_srv_tag_prefix_for_test();
    let tag = ferrum_edge::_test_support::srv_priority_tag_for_test();

    let mut upstream = make_upstream("test");
    upstream.targets[0].tags = HashMap::from([
        ("environment".to_string(), "production".to_string()),
        ("srv.priority".to_string(), "0".to_string()),
        (tag.to_string(), "0".to_string()),
        (format!("{prefix}future"), "x".to_string()),
    ]);

    let errors = upstream
        .validate_operator_provided_fields()
        .expect_err("operator-provided targets must not forge reserved ferrum.srv.* tags");
    assert_eq!(
        errors.len(),
        1,
        "ordinary target tags (including the unreserved `srv.priority`) must remain allowed: \
         {errors:?}"
    );
    assert!(
        errors[0].contains("targets[0].tags") && errors[0].contains(prefix),
        "expected a reserved ferrum.srv.* rejection, got: {errors:?}"
    );
    assert!(
        !errors[0].contains("future"),
        "the rejection must not echo the forged key's value space: {errors:?}"
    );

    // Discovery materialization legitimately stamps the tag, so the runtime
    // path must keep accepting it.
    assert!(
        upstream.validate_fields().is_ok(),
        "validate_fields must not reject a discovery-stamped SRV priority tag"
    );
}

#[test]
fn test_upstream_subset_labels_cannot_select_reserved_srv_namespace() {
    let tag = ferrum_edge::_test_support::srv_priority_tag_for_test();
    let prefix = ferrum_edge::_test_support::reserved_srv_tag_prefix_for_test();

    let mut upstream = make_upstream("test");
    upstream.subsets = Some(vec![ferrum_edge::config::types::SubsetDefinition {
        name: "tier-10".to_string(),
        labels: HashMap::from([(tag.to_string(), "10".to_string())]),
        traffic_policy: None,
    }]);

    let errors = upstream
        .validate_operator_provided_fields()
        .expect_err("a subset must not be able to select on internal SRV tier state");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("subsets[0].labels") && e.contains(prefix)),
        "expected a reserved ferrum.srv.* subset-selector rejection, got: {errors:?}"
    );
}

#[test]
fn test_upstream_locality_lb_strict_rejected_by_admin_api() {
    let mut upstream = make_upstream("test");
    upstream.locality_lb_strict = true;
    let errs = upstream
        .validate_operator_provided_fields()
        .expect_err("locality_lb_strict must be rejected on the admin write path");
    assert!(
        errs.iter().any(|e| e.contains("locality_lb_strict")
            && e.contains("cannot be set directly via the admin API")),
        "expected locality_lb_strict admin-API rejection, got: {errs:?}"
    );
    // Runtime apply (mesh slice prep SETS this) must NOT reject.
    assert!(
        upstream.validate_fields().is_ok(),
        "validate_fields must not reject a mesh-projected locality_lb_strict on the runtime path"
    );
}

#[test]
fn test_upstream_source_labels_rejected_by_admin_api() {
    let mut upstream = make_upstream("test");
    upstream.source_labels = HashMap::from([("version".to_string(), "v1".to_string())]);
    let errs = upstream
        .validate_operator_provided_fields()
        .expect_err("source_labels must be rejected on the admin write path");
    assert!(
        errs.iter().any(|e| e.contains("source_labels")
            && e.contains("cannot be set directly via the admin API")),
        "expected source_labels admin-API rejection, got: {errs:?}"
    );
    // Runtime apply (mesh slice prep SETS this) must NOT reject.
    assert!(
        upstream.validate_fields().is_ok(),
        "validate_fields must not reject mesh-projected source_labels on the runtime path"
    );
}

#[test]
fn test_upstream_locality_lb_setting_rejected_by_admin_api() {
    use std::collections::BTreeMap;

    use ferrum_edge::config::types::{
        LocalityDistribute, LocalityFailover, UpstreamLocalityLbSetting,
    };

    let mut upstream = make_upstream("test");
    upstream.locality_lb_setting = Some(UpstreamLocalityLbSetting {
        enabled: true,
        distribute: vec![LocalityDistribute {
            from: "us-west/us-west-1/a".to_string(),
            to: BTreeMap::from([("us-west".to_string(), 100u32)]),
        }],
        failover: vec![LocalityFailover {
            from: "us-west".to_string(),
            to: "us-east".to_string(),
        }],
        failover_priority: Vec::new(),
    });
    let errs = upstream
        .validate_operator_provided_fields()
        .expect_err("locality_lb_setting must be rejected on the admin write path");
    assert!(
        errs.iter().any(|e| e.contains("locality_lb_setting")
            && e.contains("cannot be set directly via the admin API")),
        "expected locality_lb_setting admin-API rejection, got: {errs:?}"
    );
    // Runtime apply must NOT reject.
    assert!(
        upstream.validate_fields().is_ok(),
        "validate_fields must not reject a mesh-projected locality_lb_setting on the runtime path"
    );
}

#[test]
fn test_upstream_mesh_projected_subset_fields_rejected_by_admin_api() {
    let mut upstream = make_upstream("test");
    upstream.subsets = Some(vec![SubsetDefinition {
        name: "v1".to_string(),
        labels: HashMap::from([("version".to_string(), "v1".to_string())]),
        traffic_policy: Some(SubsetTrafficPolicy {
            load_balancer_algorithm: None,
            hash_on: None,
            tls: Some(MeshTrafficPolicyTls::default()),
            connect_timeout_ms: Some(1_000),
            h2_upgrade_policy: Some(ferrum_edge::config::types::H2UpgradePolicy::Upgrade),
            max_retries: Some(2),
            http1_max_pending_requests: Some(8),
            http_idle_timeout_ms: Some(30_000),
            http2_max_requests: Some(16),
            h2_max_concurrent_streams: Some(64),
            passive_health_check: Some(PassiveHealthCheck::default()),
        }),
    }]);

    let errors = upstream
        .validate_operator_provided_fields()
        .expect_err("mesh-projected subset fields must be rejected on operator writes");
    for field in [
        "tls",
        "connect_timeout_ms",
        "h2_upgrade_policy",
        "max_retries",
        "http1_max_pending_requests",
        "http_idle_timeout_ms",
        "http2_max_requests",
        "h2_max_concurrent_streams",
        "passive_health_check",
    ] {
        assert!(
            errors.iter().any(|error| {
                error.contains("subsets[0].traffic_policy")
                    && error.contains(field)
                    && error.contains("cannot be set directly via the admin API")
            }),
            "expected an operator-write rejection for {field}, got: {errors:?}"
        );
    }

    assert!(
        upstream.validate_fields().is_ok(),
        "runtime mesh apply must continue accepting its projected subset fields"
    );
}

#[test]
fn test_upstream_health_check_validated() {
    let mut upstream = make_upstream("test");
    upstream.health_checks = Some(HealthCheckConfig {
        active: Some(ActiveHealthCheck {
            interval_seconds: 0, // Invalid: must be >= 1
            ..Default::default()
        }),
        passive: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("`health_checks.active.interval_seconds`"))
    );
}

#[test]
fn test_upstream_health_check_http_path_requires_leading_slash() {
    // Without a leading '/', `http://10.0.0.5:8080@169.254.169.254/` reparses
    // the target as userinfo and dials a different host.
    for bad in ["@169.254.169.254/latest/meta-data/", "health", ""] {
        let mut upstream = make_upstream("test");
        upstream.health_checks = Some(HealthCheckConfig {
            active: Some(ActiveHealthCheck {
                http_path: bad.to_string(),
                ..Default::default()
            }),
            passive: None,
        });
        let errs = upstream.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("`health_checks.active.http_path` must start with a slash")),
            "expected leading-slash rejection for {bad:?}, got: {errs:?}"
        );
    }

    let mut upstream = make_upstream("test");
    upstream.health_checks = Some(HealthCheckConfig {
        active: Some(ActiveHealthCheck {
            http_path: "/healthz?probe=1".to_string(),
            ..Default::default()
        }),
        passive: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_upstream_health_check_udp_probe_payload_must_be_hex() {
    for (payload, ok) in [
        ("abc", false),
        ("ping", false),
        ("zz00", false),
        ("", true),
        ("00ff", true),
        ("DEADbeef", true),
    ] {
        let mut upstream = make_upstream("test");
        upstream.health_checks = Some(HealthCheckConfig {
            active: Some(ActiveHealthCheck {
                probe_type: ferrum_edge::config::types::HealthProbeType::Udp,
                udp_probe_payload: Some(payload.to_string()),
                ..Default::default()
            }),
            passive: None,
        });
        let result = upstream.validate_fields();
        if ok {
            assert!(result.is_ok(), "{payload:?} should validate: {result:?}");
        } else {
            let errs = result.unwrap_err();
            assert!(
                errs.iter().any(|e| e.contains(
                    "`health_checks.active.udp_probe_payload` must be an even-length hex string"
                )),
                "expected hex rejection for {payload:?}, got: {errs:?}"
            );
        }
    }
}

#[test]
fn test_upstream_passive_health_check_validated() {
    let mut upstream = make_upstream("test");
    upstream.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            unhealthy_threshold: 0, // Invalid: must be >= 1
            ..Default::default()
        }),
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("health_checks.passive.unhealthy_threshold"))
    );
}

#[test]
fn test_upstream_passive_health_threshold_above_recent_failures_cap_rejected() {
    use ferrum_edge::config::types::MAX_RECENT_FAILURES_PER_TARGET;

    let mut upstream = make_upstream("test");
    upstream.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            unhealthy_threshold: MAX_RECENT_FAILURES_PER_TARGET as u32 + 1,
            ..Default::default()
        }),
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("health_checks.passive.unhealthy_threshold")),
        "expected rejection when threshold exceeds recent-failures cap, got: {:?}",
        errs
    );

    // Exactly at the cap should be accepted
    let mut upstream2 = make_upstream("test2");
    upstream2.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            unhealthy_threshold: MAX_RECENT_FAILURES_PER_TARGET as u32,
            ..Default::default()
        }),
    });
    assert!(upstream2.validate_fields().is_ok());
}

#[test]
fn test_upstream_service_discovery_dns_sd_validated() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: ferrum_edge::config::types::SdProvider::DnsSd,
        dns_sd: None, // Missing required config
        kubernetes: None,
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("dns_sd config is required")));
}

#[test]
fn test_upstream_service_discovery_mesh_validated() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("mesh config is required")));
}

#[test]
fn test_mesh_sd_namespace_must_match_upstream_namespace() {
    let mut upstream = make_upstream("test");
    upstream.namespace = "prod".to_string();
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "my-svc".to_string(),
            namespace: Some("staging".to_string()),
            port: None,
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("must match the upstream namespace")),
        "cross-namespace mesh SD should be rejected: {:?}",
        errs
    );
}

#[test]
fn test_mesh_sd_namespace_matching_upstream_passes() {
    let mut upstream = make_upstream("test");
    upstream.namespace = "prod".to_string();
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "my-svc".to_string(),
            namespace: Some("prod".to_string()),
            port: None,
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_mesh_sd_namespace_omitted_passes() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "my-svc".to_string(),
            namespace: None,
            port: None,
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

// ---- PluginConfig field validation tests ----

#[test]
fn test_plugin_config_valid_fields_passes() {
    let pc = make_plugin_config("test");
    assert!(pc.validate_fields().is_ok());
}

#[test]
fn test_plugin_config_json_too_large() {
    let mut pc = make_plugin_config("test");
    // Create a large JSON config
    let big_value = "a".repeat(MAX_PLUGIN_CONFIG_SIZE);
    pc.config = serde_json::json!({"data": big_value});
    let errs = pc.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("config JSON") && e.contains("exceed"))
    );
}

#[test]
fn test_plugin_config_deeply_nested_json() {
    let mut pc = make_plugin_config("test");
    // Build a deeply nested JSON value (depth > 10)
    let mut val = serde_json::json!("leaf");
    for _ in 0..15 {
        val = serde_json::json!({"nested": val});
    }
    pc.config = val;
    let errs = pc.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("nesting depth")));
}

/// Issue #7670: `body_validator` schemas are bounded by the plugin's own
/// documented 32-level schema audit, not the generic 10-level config budget.
/// Other `body_validator` fields keep the ordinary budget.
#[test]
fn test_body_validator_schema_depth_uses_the_plugin_schema_budget() {
    use ferrum_edge::plugins::body_validator::BodyValidator;

    /// Schema for a payload whose objects nest `objects` deep; its JSON
    /// container depth is `2 * objects + 1`.
    fn nested_schema(objects: usize) -> serde_json::Value {
        let mut schema = serde_json::json!({"type": "string"});
        for _ in 0..objects {
            schema = serde_json::json!({"type": "object", "properties": {"a": schema}});
        }
        schema
    }

    let mut pc = make_plugin_config("bv");
    pc.plugin_name = "body_validator".into();
    // 5 and 15 objects deep: container depths 11 and 31 (refused before).
    for objects in [5, 15] {
        for field in ["json_schema", "response_json_schema"] {
            pc.config = serde_json::json!({ field: nested_schema(objects) });
            assert!(
                pc.validate_fields().is_ok(),
                "{field} {objects} objects deep: {:?}",
                pc.validate_fields()
            );
            assert!(BodyValidator::new(&pc.config).is_ok(), "{field} {objects}");
        }
    }

    // Past the plugin budget (container depth 33 → scalar at schema depth 33):
    // still refused, by the generic check or the plugin audit.
    pc.config = serde_json::json!({"json_schema": nested_schema(16)});
    let generic = pc.validate_fields();
    let plugin = BodyValidator::new(&pc.config).err();
    assert!(
        generic.is_err() || plugin.as_deref().is_some_and(|e| e.contains("32-level")),
        "a schema deeper than 32 levels must be refused: {generic:?} / {plugin:?}"
    );
    pc.config = serde_json::json!({"json_schema": nested_schema(17)});
    let errs = pc.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("nesting depth must not exceed 34") && e.contains("json_schema")),
        "{errs:?}"
    );

    // Non-schema fields keep the ordinary 10-level budget.
    let mut deep = serde_json::json!("leaf");
    for _ in 0..12 {
        deep = serde_json::json!([deep]);
    }
    pc.config = serde_json::json!({"required_fields": deep});
    let errs = pc.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("nesting depth must not exceed 10")),
        "{errs:?}"
    );
}

#[test]
fn test_plugin_config_proxy_scope_requires_proxy_id() {
    let mut pc = make_plugin_config("test");
    pc.scope = PluginScope::Proxy;
    let errs = pc.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("scope `proxy` requires proxy_id"))
    );
}

// ---- GatewayConfig.validate_all_fields() tests ----

#[test]
fn test_validate_all_fields_escapes_resource_ids_and_numeric_values() {
    for id in [
        "unregistered-token",
        "unregistered'token",
        "unregistered\"token\\tail\n",
    ] {
        let mut proxy = make_proxy(id, "/api");
        proxy.backend_connect_timeout_ms = u64::MAX;
        let mut upstream = make_upstream(id);
        upstream.targets[0].port = 0;
        let mut plugin = make_plugin_config(id);
        plugin.scope = PluginScope::Proxy;
        plugin.proxy_id = None;
        let config = GatewayConfig {
            proxies: vec![proxy],
            consumers: vec![make_consumer(id, "")],
            upstreams: vec![upstream],
            plugin_configs: vec![plugin],
            ..Default::default()
        };

        let errors = config.validate_all_fields(30).unwrap_err();
        for (kind, field) in [
            ("Proxy", "backend_connect_timeout_ms"),
            ("Consumer", "username"),
            ("Upstream", "targets[0].port"),
            ("PluginConfig", "proxy_id"),
        ] {
            let prefix = format!("{kind} {id:?}:");
            let error = errors
                .iter()
                .find(|error| error.starts_with(&prefix) && error.contains(field))
                .unwrap_or_else(|| panic!("missing escaped {kind} diagnostic: {errors:?}"));
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error.clone()), &[]);
            assert!(rendered.contains(field), "{rendered}");
            assert!(!rendered.contains("unregistered"), "{rendered}");
            assert!(!rendered.contains(&u64::MAX.to_string()), "{rendered}");
        }
    }
}

#[test]
fn test_upstream_field_values_are_debug_escaped() {
    let value = "unregistered'\"token\\tail";
    let mut upstream = make_upstream("upstream");
    // An empty region is the rejection case: `LocalityPreference::parse`
    // tolerates empty zone/sub-zone segments.
    let locality = format!("/{value}");
    upstream.targets[0].locality = Some(locality.clone());
    let errors = upstream.validate_fields().unwrap_err();
    let error = errors
        .iter()
        .find(|error| error.contains("locality") && error.contains("not a valid"))
        .unwrap();
    assert!(error.contains(&format!("{locality:?}")), "{error}");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error.clone()), &[]);
    assert!(rendered.contains("locality"), "{rendered}");
    assert!(rendered.contains("not a valid"), "{rendered}");
    assert!(!rendered.contains("unregistered"), "{rendered}");
}

#[test]
fn test_validate_all_fields_catches_proxy_errors() {
    let config = GatewayConfig {
        proxies: vec![{
            let mut p = make_proxy("test", "/api");
            p.backend_connect_timeout_ms = 0; // Invalid
            p
        }],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        ..Default::default()
    };
    let errs = config.validate_all_fields(30).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("Proxy \"test\"") && e.contains("backend_connect_timeout_ms"))
    );
}

#[test]
fn test_validate_all_fields_catches_consumer_errors() {
    let config = GatewayConfig {
        proxies: vec![],
        consumers: vec![make_consumer("test", &"a".repeat(MAX_USERNAME_LENGTH + 1))],
        plugin_configs: vec![],
        upstreams: vec![],
        ..Default::default()
    };
    let errs = config.validate_all_fields(30).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("Consumer \"test\"") && e.contains("username"))
    );
}

#[test]
fn test_validate_all_fields_catches_upstream_errors() {
    let config = GatewayConfig {
        proxies: vec![],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![{
            let mut u = make_upstream("test");
            u.targets[0].port = 0; // Invalid
            u
        }],
        ..Default::default()
    };
    let errs = config.validate_all_fields(30).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("Upstream \"test\"") && e.contains("targets[0].port"))
    );
}

#[test]
fn test_validate_all_fields_valid_config_passes() {
    let config = GatewayConfig {
        proxies: vec![make_proxy("p1", "/api")],
        consumers: vec![make_consumer("c1", "alice")],
        plugin_configs: vec![make_plugin_config("pc1")],
        upstreams: vec![make_upstream("u1")],
        ..Default::default()
    };
    assert!(config.validate_all_fields(30).is_ok());
}

// ---- CircuitBreakerConfig validation tests ----

#[test]
fn test_circuit_breaker_valid() {
    let cb = CircuitBreakerConfig::default();
    assert!(cb.validate_fields().is_ok());
}

#[test]
fn test_circuit_breaker_timeout_zero() {
    let cb = CircuitBreakerConfig {
        timeout_seconds: 0,
        ..Default::default()
    };
    let errs = cb.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("timeout_seconds")));
}

// ---- RetryConfig validation tests ----

#[test]
fn test_retry_config_valid() {
    let retry = RetryConfig::default();
    assert!(retry.validate_fields().is_ok());
}

#[test]
fn test_retry_backoff_too_large() {
    let retry = RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".into()],
        backoff: BackoffStrategy::Fixed { delay_ms: 999_999 },
        retry_on_connect_failure: true,
    };
    let errs = retry.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("delay_ms")));
}

// ---- HTTP/2 flow control validation tests ----

#[test]
fn test_proxy_http2_stream_window_too_small() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_initial_stream_window_size = Some(MIN_HTTP2_WINDOW_SIZE - 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http2_initial_stream_window_size"))
    );
}

#[test]
fn test_proxy_http2_stream_window_valid_min() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_initial_stream_window_size = Some(MIN_HTTP2_WINDOW_SIZE);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_http2_connection_window_too_small() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_initial_connection_window_size = Some(1000);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http2_initial_connection_window_size"))
    );
}

#[test]
fn test_proxy_http2_max_frame_size_too_small() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_frame_size = Some(MIN_HTTP2_MAX_FRAME_SIZE - 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("pool_http2_max_frame_size")));
}

#[test]
fn test_proxy_http2_max_frame_size_too_large() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_frame_size = Some(MAX_HTTP2_MAX_FRAME_SIZE + 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("pool_http2_max_frame_size")));
}

#[test]
fn test_proxy_http2_max_frame_size_valid_range() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_frame_size = Some(MIN_HTTP2_MAX_FRAME_SIZE);
    assert!(proxy.validate_fields().is_ok());
    proxy.pool_http2_max_frame_size = Some(MAX_HTTP2_MAX_FRAME_SIZE);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_http2_max_concurrent_streams_zero() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_concurrent_streams = Some(0);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http2_max_concurrent_streams"))
    );
}

#[test]
fn test_proxy_http2_max_concurrent_streams_above_sql_integer_limit() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_concurrent_streams = Some(MAX_POOL_SQL_INTEGER_VALUE as u32 + 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http2_max_concurrent_streams"))
    );
}

#[test]
fn test_proxy_http2_max_concurrent_streams_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http2_max_concurrent_streams = Some(1000);
    assert!(proxy.validate_fields().is_ok());
    proxy.pool_http2_max_concurrent_streams = Some(MAX_POOL_SQL_INTEGER_VALUE as u32);
    assert!(proxy.validate_fields().is_ok());
}

// ---- HTTP/3 connections per backend tests ----

#[test]
fn test_proxy_http3_connections_zero() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http3_connections_per_backend = Some(0);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http3_connections_per_backend"))
    );
}

#[test]
fn test_proxy_http3_connections_too_large() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http3_connections_per_backend = Some(MAX_HTTP3_CONNECTIONS_PER_BACKEND + 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("pool_http3_connections_per_backend"))
    );
}

#[test]
fn test_proxy_http3_connections_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.pool_http3_connections_per_backend = Some(4);
    assert!(proxy.validate_fields().is_ok());
}

// ---- TLS file path validation tests ----

#[test]
fn test_frontend_tls_cert_path_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_cert_path = Some("a".repeat(MAX_FILE_PATH_LENGTH + 1));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path"))
    );
}

#[test]
fn test_frontend_tls_key_path_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_key_path = Some("a".repeat(MAX_FILE_PATH_LENGTH + 1));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_key_path"))
    );
}

#[test]
fn test_proxy_tls_ca_path_too_long() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_server_ca_cert_path = Some("a".repeat(MAX_FILE_PATH_LENGTH + 1));
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_server_ca_cert_path"))
    );
}

#[test]
fn test_proxy_tls_paths_control_chars() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_cert_path = Some("/certs/\x00evil.pem".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path") && e.contains("control"))
    );
}

// ---- TLS cert file content validation tests ----

#[test]
fn test_proxy_tls_cert_file_not_found() {
    let mut proxy = make_proxy("test", "/api");
    // TLS-enabled scheme so the cert/key paths are valid to set; isolates the
    // file-loading failure this test asserts on from the scheme-mismatch check.
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_client_cert_path = Some("/nonexistent/cert.pem".into());
    proxy.backend_tls_client_key_path = Some("/nonexistent/key.pem".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path")
                && e.contains("failed to read TLS material")),
        "Expected cert file-not-found error, got: {:?}",
        errs
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_key_path")
                && e.contains("failed to read TLS material")),
        "Expected key file-not-found error, got: {:?}",
        errs
    );
}

#[test]
fn test_proxy_tls_ca_cert_file_not_found() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_server_ca_cert_path = Some("/nonexistent/ca.pem".into());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_server_ca_cert_path")
                && e.contains("failed to read TLS material")),
        "Expected CA file-not-found error, got: {:?}",
        errs
    );
}

#[test]
fn test_proxy_tls_cert_file_invalid_pem() {
    use std::io::Write;
    let cert_file = tempfile::NamedTempFile::new().unwrap();
    let key_file = tempfile::NamedTempFile::new().unwrap();
    // Write garbage, not valid PEM
    write!(&cert_file, "not a valid PEM certificate").unwrap();
    write!(&key_file, "not a valid PEM key").unwrap();

    let mut proxy = make_proxy("test", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_client_cert_path = Some(cert_file.path().to_str().unwrap().to_string());
    proxy.backend_tls_client_key_path = Some(key_file.path().to_str().unwrap().to_string());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path")
                && e.contains("no valid PEM certificates")),
        "Expected invalid PEM cert error, got: {:?}",
        errs
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_key_path") && e.contains("no PEM private key")),
        "Expected invalid PEM key error, got: {:?}",
        errs
    );
}

#[test]
fn test_proxy_tls_cert_without_key_pairing_error() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_cert_path = Some("/some/cert.pem".into());
    // key_path intentionally not set
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_key_path is missing")),
        "Expected cert/key pairing error, got: {:?}",
        errs
    );
}

#[test]
fn test_proxy_tls_key_without_cert_pairing_error() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_key_path = Some("/some/key.pem".into());
    // cert_path intentionally not set
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path is missing")),
        "Expected cert/key pairing error, got: {:?}",
        errs
    );
}

#[test]
fn test_validate_pem_cert_file_rejects_mixed_bundle_atomically() {
    let valid = std::fs::read_to_string("tests/certs/server.crt").unwrap();
    let malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let cert_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(cert_file.path(), format!("{valid}{malformed}")).unwrap();

    let error = validate_pem_cert_file(
        "backend_tls_client_cert_path",
        cert_file.path().to_str().unwrap(),
    )
    .expect_err("a mixed valid/malformed certificate source must fail admission");
    assert!(
        error.contains("backend_tls_client_cert_path"),
        "got: {error}"
    );
    assert!(error.contains("record #2"), "got: {error}");
}

#[test]
fn test_validate_pem_cert_file_rejects_all_malformed_bundle() {
    let malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let cert_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(cert_file.path(), malformed).unwrap();

    let error = validate_pem_cert_file(
        "backend_tls_server_ca_cert_path",
        cert_file.path().to_str().unwrap(),
    )
    .expect_err("an all-malformed certificate source must fail admission");
    assert!(
        error.contains("backend_tls_server_ca_cert_path"),
        "got: {error}"
    );
    assert!(error.contains("record #1"), "got: {error}");
}

#[test]
fn test_validate_pem_ca_file_rejects_unusable_root() {
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        ca_file.path(),
        "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let error = validate_pem_ca_file(
        "backend_tls_server_ca_cert_path",
        ca_file.path().to_str().unwrap(),
    )
    .expect_err("syntactically valid but unusable DER must fail CA admission");
    assert!(error.contains("record #1"), "got: {error}");
    assert!(
        error.contains("certificate failed trust-anchor admission"),
        "got: {error}"
    );
}

#[test]
fn test_proxy_tls_validation_cache_keeps_cert_and_key_roles_distinct() {
    let cert_path = std::fs::canonicalize("tests/certs/server.crt")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut proxy = make_proxy("same-source", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.backend_tls_client_cert_path = Some(cert_path.clone());
    proxy.backend_tls_client_key_path = Some(cert_path);

    let mut validated_tls_paths = std::collections::HashSet::new();
    let errors = proxy
        .validate_fields_with_cache(&mut validated_tls_paths, 30)
        .expect_err("a certificate-only source must not be cache-reused as a private key");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("backend_tls_client_key_path")
                && error.contains("no PEM private key")),
        "got: {errors:?}"
    );
}

#[test]
fn test_proxy_tls_valid_cert_files_pass() {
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

    let mut proxy = make_proxy("test", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.backend_tls_client_cert_path = Some(cert_path.clone());
    proxy.backend_tls_client_key_path = Some(key_path);
    proxy.backend_tls_server_ca_cert_path = Some(cert_path);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_tls_fields_rejected_on_plaintext_backend() {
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

    // HTTP backend with TLS cert fields should be rejected
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_client_cert_path = Some(cert_path.clone());
    proxy.backend_tls_client_key_path = Some(key_path.clone());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_cert_path") && e.contains("http"))
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_client_key_path") && e.contains("http"))
    );

    // HTTP backend with CA cert should be rejected
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_server_ca_cert_path = Some(cert_path.clone());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_server_ca_cert_path") && e.contains("http"))
    );

    // HTTP backend with verify=false should be rejected
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_tls_verify_server_cert = false;
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("backend_tls_verify_server_cert") && e.contains("http"))
    );

    // Other plaintext schemes: http (covers former ws/grpc), tcp, udp
    for scheme in [BackendScheme::Http, BackendScheme::Tcp, BackendScheme::Udp] {
        let mut proxy = make_proxy("test", "/api");
        proxy.backend_scheme = Some(scheme);
        proxy.dispatch_kind = DispatchKind::from(scheme);
        if scheme.is_stream() {
            proxy.listen_port = Some(19000);
        }
        proxy.backend_tls_client_cert_path = Some(cert_path.clone());
        proxy.backend_tls_client_key_path = Some(key_path.clone());
        let errs = proxy.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("backend_tls_client_cert_path")),
            "Expected rejection for {:?}",
            proxy.backend_scheme
        );
    }

    // TLS schemes should allow cert fields. Https covers former wss/grpcs/h3.
    // Stream TLS variants are validated in stream_proxy_config_tests.rs.
    let scheme = BackendScheme::Https;
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_scheme = Some(scheme);
    proxy.dispatch_kind = DispatchKind::from(scheme);
    proxy.backend_tls_client_cert_path = Some(cert_path.clone());
    proxy.backend_tls_client_key_path = Some(key_path.clone());
    proxy.backend_tls_server_ca_cert_path = Some(cert_path.clone());
    assert!(
        proxy.validate_fields().is_ok(),
        "Should pass for scheme={:?}",
        proxy.backend_scheme,
    );
}

// ---- Allowed methods validation tests ----

#[test]
fn test_proxy_allowed_methods_invalid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_methods = Some(vec!["GET".into(), "GETT".into()]);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("allowed_methods") && e.contains("GETT"))
    );
}

#[test]
fn test_proxy_allowed_methods_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_methods = Some(vec!["GET".into(), "POST".into(), "put".into()]);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_allowed_methods_accepts_surrounding_whitespace() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_methods = Some(vec![" GET ".into(), "post".into()]);
    assert!(proxy.validate_fields().is_ok());
}

// ---- Allowed WebSocket origins validation tests ----

#[test]
fn test_proxy_allowed_ws_origins_empty_is_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec![];
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_allowed_ws_origins_valid_entries() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec![
        "https://example.com".into(),
        "https://app.example.com".into(),
    ];
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_empty_string() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec!["https://example.com".into(), "".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("allowed_ws_origins") && e.contains("must not be empty"))
    );
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_whitespace_only() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec!["   ".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("allowed_ws_origins") && e.contains("must not be empty"))
    );
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_star_wildcard() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec!["*".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| {
            e.contains("allowed_ws_origins")
                && e.contains("'*'")
                && e.contains(ALLOWED_WS_ORIGINS_STAR_GUIDANCE)
        }),
        "star must be rejected as a non-wildcard literal: {errs:?}"
    );
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_star_among_valid_origins() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec!["https://example.com".into(), " * ".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("allowed_ws_origins[1]") && e.contains("'*'")),
        "trimmed star must still be rejected: {errs:?}"
    );
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_non_origin_entry() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec!["https://example.com/path".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| {
            e.contains("allowed_ws_origins")
                && e.contains("scheme://host[:port]")
                && e.contains(ALLOWED_WS_ORIGINS_STAR_GUIDANCE)
        }),
        "path-bearing entries must be rejected: {errs:?}"
    );
}

#[test]
fn test_proxy_allowed_ws_origins_accepts_http_ws_and_ports() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec![
        "http://localhost:8080".into(),
        "wss://app.example.com".into(),
        "https://[::1]".into(),
    ];
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_allowed_ws_origins_rejects_opaque_null_origin() {
    let mut proxy = make_proxy("test", "/api");
    proxy.allowed_ws_origins = vec![" NULL ".into()];
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| { e.contains("allowed_ws_origins[0]") && e.contains("scheme://host[:port]") }),
        "opaque null origins must be rejected: {errs:?}"
    );
}

#[test]
fn test_proxy_allowed_ws_origins_star_does_not_fail_load_validation() {
    let mut proxy = make_proxy("star-proxy", "/api");
    proxy.allowed_ws_origins = vec!["*".into()];
    let config = GatewayConfig {
        proxies: vec![proxy],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        ..Default::default()
    };
    assert!(
        config.validate_all_fields(30).is_ok(),
        "database/CP/DP load validation must keep serving proxies whose stored allow-list is '*' \
         (file mode refuses it separately in file_loader, issue #7218)"
    );
}

#[test]
fn test_proxy_allowed_ws_origins_load_warns_once_per_proxy() {
    let mut proxy = make_proxy("star-proxy", "/api");
    proxy.allowed_ws_origins = vec!["*".into(), "not an origin".into()];
    let config = GatewayConfig {
        proxies: vec![proxy],
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        ..Default::default()
    };
    let (logs, _guard) = capture_ws_origin_logs();
    config
        .validate_all_fields(30)
        .expect("legacy star must not fail load validation");
    let output = logs.contents();
    let warn_count = output.matches("`allowed_ws_origins` contains `*`").count();
    assert_eq!(
        warn_count, 1,
        "exactly one warning per proxy, got: {output}"
    );
    // The warning is emitted through the diagnostic sanitizer, so the proxy id
    // (a document value) is withheld at emission; the field name survives.
    assert!(
        !output.contains("star-proxy") && output.contains("Proxy <redacted scalar>"),
        "warning must withhold the proxy id at emission: {output}"
    );
    assert!(
        output.contains(ALLOWED_WS_ORIGINS_STAR_GUIDANCE),
        "warning must carry the admission guidance: {output}"
    );
}

/// Issue #7218 review follow-up: file mode refuses a `*` / non-origin
/// `allowed_ws_origins` document, so it must not first log the database/CP/DP
/// grandfathering warning ("stored database/control-plane config is still
/// loaded"), which would be false for a refused file.
#[test]
fn test_file_mode_refusal_of_allowed_ws_origins_star_does_not_log_grandfathering_warning() {
    use std::io::Write;

    let document = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "ws-proxy",
            "listen_path": "/ws",
            "backend_scheme": "http",
            "backend_host": "localhost",
            "backend_port": 3000,
            "allowed_ws_origins": ["*", "https://app.example.com/path"]
        }],
        "consumers": [],
        "plugin_configs": []
    });
    let mut file = tempfile::NamedTempFile::with_suffix(".json").unwrap();
    write!(file, "{}", serde_json::to_string(&document).unwrap()).unwrap();
    let path = file.path().to_str().unwrap();
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();

    let (logs, guard) = capture_ws_origin_logs();
    let load = ferrum_edge::config::file_loader::load_config_from_file(path, 30, &policy, "ferrum");
    let reload =
        ferrum_edge::config::file_loader::reload_config_from_file(path, 30, &policy, "ferrum");
    drop(guard);
    for (operation, result) in [("load", load), ("reload", reload)] {
        let error = format!("{:#}", result.expect_err(operation));
        assert!(
            error.contains("invalid `allowed_ws_origins` entry(ies)"),
            "{operation}: {error}"
        );
    }
    let output = logs.contents();
    assert!(
        !output.contains("`allowed_ws_origins` contains `*`") && !output.contains("still loaded"),
        "a refused file-mode document must not log the grandfathering warning: {output}"
    );

    // Positive control: the same capture does see the warning on the
    // database/CP/DP load-validation path, so the absence above is real.
    let mut proxy = make_proxy("star-proxy", "/api");
    proxy.allowed_ws_origins = vec!["*".into()];
    let config = GatewayConfig {
        proxies: vec![proxy],
        ..Default::default()
    };
    let (logs, _guard) = capture_ws_origin_logs();
    config
        .validate_all_fields(30)
        .expect("database/CP/DP load validation keeps a legacy star");
    assert!(
        logs.contents()
            .contains("`allowed_ws_origins` contains `*`"),
        "positive control: the warning must be captured on the load path: {}",
        logs.contents()
    );
}

/// Admin API restore refuses `*` / non-origin `allowed_ws_origins`, so its
/// field validation must not log the #5454 grandfathering warning, which
/// says the config "is still loaded". The refusal and its aggregation are
/// unchanged: the admission errors are still reported, after the pipeline.
#[test]
fn test_restore_refusal_of_allowed_ws_origins_star_does_not_log_grandfathering_warning() {
    // Restore validation reads process env (the plugin-config step builds the
    // compression admission policy from it): isolate and serialize it for the
    // whole test so a sibling's env mutation cannot add an unrelated error.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let mut proxy = make_proxy("ws-proxy", "/ws");
    proxy.allowed_ws_origins = vec!["*".into(), "https://app.example.com/path".into()];
    let mut candidate = GatewayConfig {
        proxies: vec![proxy],
        ..Default::default()
    };
    let expected = candidate.allowed_ws_origins_admission_errors();
    assert_eq!(expected.len(), 2, "both entries are admission errors");
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();

    let (logs, guard) = capture_ws_origin_logs();
    let errors = ferrum_edge::_test_support::restore_candidate_validation_errors_for_test(
        &mut candidate,
        30,
        &policy,
    );
    drop(guard);
    assert_eq!(
        errors, expected,
        "restore must refuse the candidate with exactly the admission errors"
    );
    assert!(
        errors[0].contains("allowed_ws_origins[0] is '*'")
            && errors[0].contains(ALLOWED_WS_ORIGINS_STAR_GUIDANCE),
        "{errors:?}"
    );
    assert!(
        errors[1].contains("allowed_ws_origins[1] must be a literal origin"),
        "{errors:?}"
    );
    let output = logs.contents();
    assert!(
        !output.contains("`allowed_ws_origins` contains `*`") && !output.contains("still loaded"),
        "a refused restore must not log the grandfathering warning: {output}"
    );

    // Positive control: the same capture sees the warning when the same
    // candidate goes through database/CP/DP load validation, so the absence
    // above is real and those loads keep #5454's grandfathering.
    let (logs, _guard) = capture_ws_origin_logs();
    candidate
        .validate_all_fields(30)
        .expect("database/CP/DP load validation keeps a legacy star");
    let output = logs.contents();
    assert!(
        output.contains("`allowed_ws_origins` contains `*`") && output.contains("still loaded"),
        "positive control: the warning must be captured on the load path: {output}"
    );
}

/// Restore skips the #5454 grandfathering warning because it refuses every
/// entry the warning would flag. Pin that the warning fires exactly when
/// admission refuses, over each entry class, so neither side can drift.
#[test]
fn test_allowed_ws_origins_grandfathering_warning_matches_admission_refusal() {
    for (origin, refused) in [
        ("", false),
        ("   ", false),
        ("*", true),
        (" * ", true),
        ("null", true),
        ("app.example.com", true),
        ("https://app.example.com/path", true),
        ("https://app.example.com/?x=1", true),
        ("https://app.example.com/#frag", true),
        ("https://user:pass@app.example.com", true),
        ("ftp://app.example.com", true),
        ("https://app.example.com", false),
        ("https://app.example.com/", false),
        ("http://localhost:3000", false),
        ("ws://app.example.com:8080", false),
        ("wss://app.example.com", false),
    ] {
        let mut proxy = make_proxy("origin-proxy", "/ws");
        proxy.allowed_ws_origins = vec![origin.to_string()];
        assert_eq!(
            !proxy.allowed_ws_origins_admission_errors().is_empty(),
            refused,
            "admission verdict for {origin:?}"
        );
        let (logs, guard) = capture_ws_origin_logs();
        proxy.warn_legacy_allowed_ws_origins();
        drop(guard);
        let warned = logs.contents().contains("still loaded");
        assert_eq!(
            warned, refused,
            "the grandfathering warning must fire exactly when admission refuses {origin:?}"
        );
    }
}

#[derive(Clone, Default)]
struct CapturedWsOriginLogs {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl CapturedWsOriginLogs {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.buffer.lock().expect("log buffer")).into_owned()
    }
}

struct CapturedWsOriginLogsWriter {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl std::io::Write for CapturedWsOriginLogsWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer
            .lock()
            .expect("log buffer")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedWsOriginLogs {
    type Writer = CapturedWsOriginLogsWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedWsOriginLogsWriter {
            buffer: Arc::clone(&self.buffer),
        }
    }
}

fn capture_ws_origin_logs() -> (CapturedWsOriginLogs, tracing::subscriber::DefaultGuard) {
    let writer = CapturedWsOriginLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_target(false)
        .without_time()
        .with_writer(writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let guard = tracing::subscriber::set_default(subscriber);
    (writer, guard)
}

// ---- Retryable methods validation tests ----

#[test]
fn test_retry_invalid_method_name() {
    let retry = RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".into(), "FAKE".into()],
        backoff: BackoffStrategy::Fixed { delay_ms: 100 },
        retry_on_connect_failure: true,
    };
    let errs = retry.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("retryable_methods") && e.contains("FAKE"))
    );
}

#[test]
fn test_retry_valid_methods() {
    let retry = RetryConfig {
        max_retries: 3,
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".into(), "post".into(), "HEAD".into()],
        backoff: BackoffStrategy::Fixed { delay_ms: 100 },
        retry_on_connect_failure: true,
    };
    assert!(retry.validate_fields().is_ok());
}

// ---- Service discovery optional field validation tests ----

#[test]
fn test_k8s_port_name_too_long() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Kubernetes,
        dns_sd: None,
        kubernetes: Some(KubernetesConfig {
            address_type: None,
            namespace: "default".into(),
            service_name: "my-svc".into(),
            port_name: Some("a".repeat(MAX_SD_STRING_LENGTH + 1)),
            label_selector: None,
            poll_interval_seconds: 30,
        }),
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("kubernetes.port_name") && e.contains("exceed"))
    );
}

#[test]
fn test_k8s_label_selector_too_long() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Kubernetes,
        dns_sd: None,
        kubernetes: Some(KubernetesConfig {
            address_type: None,
            namespace: "default".into(),
            service_name: "my-svc".into(),
            port_name: None,
            label_selector: Some("a".repeat(1025)),
            poll_interval_seconds: 30,
        }),
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("kubernetes.label_selector") && e.contains("exceed"))
    );
}

#[test]
fn test_consul_datacenter_too_long() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Consul,
        dns_sd: None,
        kubernetes: None,
        consul: Some(ConsulConfig {
            address: "http://consul:8500".into(),
            service_name: "my-svc".into(),
            datacenter: Some("a".repeat(MAX_SD_STRING_LENGTH + 1)),
            tag: None,
            healthy_only: true,
            token: None,
            poll_interval_seconds: 30,
        }),
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("consul.datacenter") && e.contains("exceed"))
    );
}

#[test]
fn test_consul_tag_too_long() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Consul,
        dns_sd: None,
        kubernetes: None,
        consul: Some(ConsulConfig {
            address: "http://consul:8500".into(),
            service_name: "my-svc".into(),
            datacenter: None,
            tag: Some("a".repeat(MAX_SD_STRING_LENGTH + 1)),
            healthy_only: true,
            token: None,
            poll_interval_seconds: 30,
        }),
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("consul.tag") && e.contains("exceed"))
    );
}

#[test]
fn test_consul_token_control_chars() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Consul,
        dns_sd: None,
        kubernetes: None,
        consul: Some(ConsulConfig {
            address: "http://consul:8500".into(),
            service_name: "my-svc".into(),
            datacenter: None,
            tag: None,
            healthy_only: true,
            token: Some("secret\x00token".into()),
            poll_interval_seconds: 30,
        }),
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("consul.token") && e.contains("control"))
    );
}

#[test]
fn test_consul_valid_optional_fields() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Consul,
        dns_sd: None,
        kubernetes: None,
        consul: Some(ConsulConfig {
            address: "http://consul:8500".into(),
            service_name: "my-svc".into(),
            datacenter: Some("us-east-1".into()),
            tag: Some("production".into()),
            healthy_only: true,
            token: Some("my-acl-token-abc123".into()),
            poll_interval_seconds: 30,
        }),
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_k8s_valid_optional_fields() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Kubernetes,
        dns_sd: None,
        kubernetes: Some(KubernetesConfig {
            address_type: None,
            namespace: "production".into(),
            service_name: "my-svc".into(),
            port_name: Some("http".into()),
            label_selector: Some("app=my-svc,env=prod".into()),
            poll_interval_seconds: 30,
        }),
        consul: None,
        mesh: None,
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_mesh_service_name_required() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: String::new(),
            namespace: None,
            port: Some(8080),
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("mesh.service_name must not be empty"))
    );
}

#[test]
fn test_mesh_port_zero_rejected() {
    let mut upstream = make_upstream("test");
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "api".into(),
            namespace: Some("default".into()),
            port: Some(0),
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("mesh.port")));
}

#[test]
fn test_mesh_valid_optional_fields() {
    let mut upstream = make_upstream("test");
    upstream.namespace = "production".to_string();
    upstream.service_discovery = Some(ServiceDiscoveryConfig {
        provider: SdProvider::Mesh,
        dns_sd: None,
        kubernetes: None,
        consul: None,
        mesh: Some(MeshSdConfig {
            service_name: "api".into(),
            namespace: Some("production".into()),
            port: Some(8080),
            poll_interval_seconds: 30,
            topology: Default::default(),
        }),
        default_weight: 1,
        max_stale_seconds: None,
        stale_policy: None,
    });
    assert!(upstream.validate_fields().is_ok());
}

// ─── hash_on format validation tests ────────────────────────────────────────

#[test]
fn test_upstream_hash_on_valid_formats() {
    for hash_on in &["ip", "header:x-user-id", "cookie:session"] {
        let mut upstream = make_upstream("u1");
        upstream.hash_on = Some(hash_on.to_string());
        assert!(
            upstream.validate_fields().is_ok(),
            "hash_on '{}' should be valid",
            hash_on
        );
    }
}

#[test]
fn test_upstream_hash_on_invalid_format() {
    let mut upstream = make_upstream("u1");
    upstream.hash_on = Some("random_string".to_string());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("hash_on must be")));
}

#[test]
fn test_upstream_hash_on_empty_header_name() {
    let mut upstream = make_upstream("u1");
    upstream.hash_on = Some("header:".to_string());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("non-empty header name")));
}

#[test]
fn test_upstream_hash_on_empty_cookie_name() {
    let mut upstream = make_upstream("u1");
    upstream.hash_on = Some("cookie:".to_string());
    let errs = upstream.validate_fields().unwrap_err();
    assert!(errs.iter().any(|e| e.contains("non-empty cookie name")));
}

#[test]
fn test_upstream_hash_on_rejects_non_token_header_and_cookie_names_without_echoing_values() {
    for hash_on in [
        "header:x user",
        "header:x:user",
        "header: x-user",
        "cookie:sid; Secure",
        "cookie:sid=other",
        "cookie: sid",
        "cookie:sid\r\ninjected-header",
    ] {
        let mut upstream = make_upstream("u1");
        upstream.hash_on = Some(hash_on.to_string());
        let errs = upstream.validate_fields().unwrap_err();
        assert!(
            errs.iter().any(|error| error.contains("ASCII HTTP token")),
            "expected token-syntax rejection for {hash_on:?}, got: {errs:?}"
        );
        assert!(
            errs.iter().all(|error| !error.contains(hash_on)),
            "admission diagnostics must not echo the rejected value: {errs:?}"
        );
    }
}

#[test]
fn test_upstream_hash_on_cookie_config_validation() {
    use ferrum_edge::config::types::HashOnCookieConfig;

    let mut upstream = make_upstream("u1");
    upstream.hash_on = Some("cookie:session".to_string());
    upstream.hash_on_cookie_config = Some(HashOnCookieConfig {
        path: "/".to_string(),
        ttl_seconds: 3600,
        session_cookie: false,
        domain: None,
        http_only: true,
        secure: false,
        same_site: Some("Invalid".to_string()),
    });
    let errs = upstream.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("same_site must be 'Strict', 'Lax', or 'None'"))
    );
}

#[test]
fn test_upstream_hash_on_cookie_config_valid() {
    use ferrum_edge::config::types::HashOnCookieConfig;

    let mut upstream = make_upstream("u1");
    upstream.hash_on = Some("cookie:session".to_string());
    upstream.hash_on_cookie_config = Some(HashOnCookieConfig {
        path: "/api".to_string(),
        ttl_seconds: 7200,
        session_cookie: false,
        domain: Some("example.com".to_string()),
        http_only: true,
        secure: true,
        same_site: Some("Lax".to_string()),
    });
    assert!(upstream.validate_fields().is_ok());
}

#[test]
fn test_upstream_hash_on_cookie_config_rejects_attribute_and_header_injection() {
    use ferrum_edge::config::types::HashOnCookieConfig;

    for path in ["relative", "/api; Secure", "/api\r\nSet-Cookie: injected=1"] {
        let mut upstream = make_upstream("u1");
        upstream.hash_on = Some("cookie:session".to_string());
        upstream.hash_on_cookie_config = Some(HashOnCookieConfig {
            path: path.to_string(),
            ..HashOnCookieConfig::default()
        });
        let errs = upstream.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|error| error.contains("hash_on_cookie_config.path")),
            "expected path rejection for {path:?}, got: {errs:?}"
        );
    }

    for domain in [
        "example.com; Secure",
        "example.com\r\nSet-Cookie: injected=1",
        "-bad.example",
        "bad..example",
    ] {
        let mut upstream = make_upstream("u1");
        upstream.hash_on = Some("cookie:session".to_string());
        upstream.hash_on_cookie_config = Some(HashOnCookieConfig {
            domain: Some(domain.to_string()),
            ..HashOnCookieConfig::default()
        });
        let errs = upstream.validate_fields().unwrap_err();
        assert!(
            errs.iter()
                .any(|error| error.contains("hash_on_cookie_config.domain")),
            "expected domain rejection for {domain:?}, got: {errs:?}"
        );
    }
}

// ---- UDP amplification factor validation tests ----

#[test]
fn test_proxy_udp_amplification_factor_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(10.0);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_udp_amplification_factor_none_is_valid() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = None;
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_udp_amplification_factor_zero_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(0.0);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("udp_max_response_amplification_factor"))
    );
}

#[test]
fn test_proxy_udp_amplification_factor_negative_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(-1.0);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("udp_max_response_amplification_factor"))
    );
}

#[test]
fn test_proxy_udp_amplification_factor_nan_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(f32::NAN);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("udp_max_response_amplification_factor"))
    );
}

#[test]
fn test_proxy_udp_amplification_factor_infinity_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(f32::INFINITY);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("udp_max_response_amplification_factor"))
    );
}

#[test]
fn test_proxy_udp_amplification_factor_at_max_accepted() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(1024.0);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_udp_amplification_factor_above_max_rejected() {
    let mut proxy = make_proxy("test", "/api");
    proxy.udp_max_response_amplification_factor = Some(1024.1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("udp_max_response_amplification_factor"))
    );
}

#[test]
fn test_proxy_dns_override_requires_ip_address() {
    let mut proxy = make_proxy("test", "/api");
    proxy.dns_override = Some("override.internal".to_string());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("dns_override must be a valid IPv4 or IPv6 address")),
        "unexpected validation errors: {errs:?}"
    );
}

#[test]
fn test_proxy_dns_override_rejects_different_direct_literal_target() {
    let mut proxy = make_proxy("test", "/api");
    proxy.backend_host = "127.0.0.1".to_string();
    proxy.dns_override = Some("127.0.0.2".to_string());
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter().any(|e| {
            e.contains("`dns_override` IP \"127.0.0.2\"")
                && e.contains("literal `backend_host` IP \"127.0.0.1\"")
        }),
        "unexpected validation errors: {errs:?}"
    );
}

#[test]
fn test_proxy_dns_override_allows_hostname_or_matching_literal_target() {
    let mut hostname_proxy = make_proxy("hostname", "/hostname");
    hostname_proxy.dns_override = Some("127.0.0.2".to_string());
    assert!(hostname_proxy.validate_fields().is_ok());

    let mut literal_proxy = make_proxy("literal", "/literal");
    literal_proxy.backend_host = "127.0.0.2".to_string();
    literal_proxy.dns_override = Some("127.0.0.2".to_string());
    assert!(literal_proxy.validate_fields().is_ok());
}

// ---- SSRF: Backend IP policy validation tests ----

use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};

#[test]
fn test_validate_backend_ip_policy_public_denies_private_proxy() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "10.0.0.1".to_string(),
            ..proxy
        }],
        ..Default::default()
    };
    let result = config.validate_all_fields_with_ip_policy(
        30,
        &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );
    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("denied by backend egress policy"))
    );
}

#[test]
fn test_validate_backend_ip_policy_public_allows_public_proxy() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "8.8.8.8".to_string(),
            ..proxy
        }],
        ..Default::default()
    };
    assert!(
        config
            .validate_all_fields_with_ip_policy(
                30,
                &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public)
            )
            .is_ok()
    );
}

#[test]
fn test_validate_backend_ip_policy_public_denies_private_dns_override() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "example.com".to_string(),
            dns_override: Some("169.254.169.254".to_string()),
            ..proxy
        }],
        ..Default::default()
    };
    let result = config.validate_all_fields_with_ip_policy(
        30,
        &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );
    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("dns_override") && e.contains("169.254.169.254"))
    );
}

#[test]
fn test_validate_backend_ip_policy_public_allows_public_dns_override() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "example.com".to_string(),
            dns_override: Some("8.8.8.8".to_string()),
            ..proxy
        }],
        ..Default::default()
    };
    assert!(
        config
            .validate_all_fields_with_ip_policy(
                30,
                &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public)
            )
            .is_ok()
    );
}

#[test]
fn test_validate_backend_ip_policy_private_denies_public_proxy() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "8.8.8.8".to_string(),
            ..proxy
        }],
        ..Default::default()
    };
    let result = config.validate_all_fields_with_ip_policy(
        30,
        &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Private),
    );
    assert!(result.is_err());
}

#[test]
fn test_validate_backend_ip_policy_both_allows_everything() {
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "169.254.169.254".to_string(),
            ..proxy
        }],
        ..Default::default()
    };
    assert!(
        config
            .validate_all_fields_with_ip_policy(30, &BackendEgressPolicy::unrestricted())
            .is_ok()
    );
}

#[test]
fn test_validate_backend_ip_policy_default_blocks_metadata_backend_host() {
    // The PRODUCTION default (mode `both` + dangerous-range baseline) must
    // reject a literal cloud-metadata backend_host at config-load time, even
    // though loopback/RFC1918 backends remain allowed.
    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid");

    let metadata_cfg = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "169.254.169.254".to_string(),
            ..make_proxy("meta", "/api")
        }],
        ..Default::default()
    };
    let err = metadata_cfg
        .validate_all_fields_with_ip_policy(30, &default_policy)
        .expect_err("metadata backend must be rejected by default");
    assert!(
        err.iter()
            .any(|e| e.contains("169.254.169.254") && e.contains("backend egress policy"))
    );

    // ...but a loopback / RFC1918 backend still validates under the same default.
    let private_cfg = GatewayConfig {
        proxies: vec![
            Proxy {
                backend_host: "127.0.0.1".to_string(),
                ..make_proxy("loop", "/lo")
            },
            Proxy {
                backend_host: "10.0.0.5".to_string(),
                ..make_proxy("rfc1918", "/internal")
            },
        ],
        ..Default::default()
    };
    assert!(
        private_cfg
            .validate_all_fields_with_ip_policy(30, &default_policy)
            .is_ok()
    );
}

#[test]
fn test_proxy_validate_backend_egress_ips_helper() {
    // The per-resource helper (used by the admin write path) screens
    // backend_host + dns_override under the default policy.
    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid");

    let metadata = Proxy {
        backend_host: "169.254.169.254".to_string(),
        ..make_proxy("m", "/a")
    };
    let errs = metadata
        .validate_backend_egress_ips(&default_policy)
        .unwrap_err();
    assert!(errs.iter().any(|e| e.contains("backend_host")
        && e.contains("169.254.169.254")
        && e.contains("backend egress policy")));

    let rebind = Proxy {
        backend_host: "example.com".to_string(),
        dns_override: Some("fd00:ec2::254".to_string()),
        ..make_proxy("r", "/b")
    };
    assert!(
        rebind
            .validate_backend_egress_ips(&default_policy)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("dns_override") && e.contains("fd00:ec2::254"))
    );

    // Loopback / RFC1918 backends still validate.
    let ok = Proxy {
        backend_host: "127.0.0.1".to_string(),
        ..make_proxy("ok", "/c")
    };
    assert!(ok.validate_backend_egress_ips(&default_policy).is_ok());
}

#[test]
fn test_validate_backend_ip_policy_hostname_skipped() {
    // Hostnames can't be checked at config time — only literal IPs are validated
    let proxy = make_proxy("test", "/api");
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "internal.evil.com".to_string(),
            ..proxy
        }],
        ..Default::default()
    };
    assert!(
        config
            .validate_all_fields_with_ip_policy(
                30,
                &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public)
            )
            .is_ok()
    );
}

#[test]
fn test_validate_backend_ip_policy_upstream_target_denied() {
    let upstream = Upstream {
        labels: Default::default(),
        id: "up1".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some("test-upstream".to_string()),
        targets: vec![UpstreamTarget {
            host: "169.254.169.254".to_string(),
            port: 80,
            service_port_policy_key: None,
            weight: 100,
            path: None,
            tags: HashMap::new(),
            locality: None,
        }],
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    };
    let config = GatewayConfig {
        upstreams: vec![upstream],
        ..Default::default()
    };
    let result = config.validate_all_fields_with_ip_policy(
        30,
        &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );
    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("Upstream") && e.contains("169.254.169.254"))
    );
}

#[test]
fn test_validate_backend_ip_policy_mesh_route_dispatch_trims_direct_ip() {
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "mrd-private-ip".to_string(),
        plugin_name: "mesh_route_dispatch".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config: serde_json::json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {
                    "backend_host": " 169.254.169.254 ",
                    "backend_port": 8080
                }
            }]
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some("p1".to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let config = GatewayConfig {
        plugin_configs: vec![plugin],
        ..Default::default()
    };

    let result = config.validate_all_fields_with_ip_policy(
        30,
        &BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );

    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert!(errs.iter().any(|e| {
        e.contains("PluginConfig")
            && e.contains("mesh_route_dispatch")
            && e.contains("169.254.169.254")
            && e.contains("backend egress policy")
    }));
}

// ── WebSocket idle timeout: per-proxy override + validation ──────────────────

#[test]
fn test_proxy_websocket_idle_timeout_none_passes() {
    // None = inherit the global default; always valid.
    let mut proxy = make_proxy("ws", "/ws");
    proxy.websocket_idle_timeout_seconds = None;
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_websocket_idle_timeout_zero_passes() {
    // Explicit 0 = disabled for this proxy; a deliberate opt-out, not an error.
    let mut proxy = make_proxy("ws", "/ws");
    proxy.websocket_idle_timeout_seconds = Some(0);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_websocket_idle_timeout_within_range_passes() {
    let mut proxy = make_proxy("ws", "/ws");
    proxy.websocket_idle_timeout_seconds = Some(600);
    assert!(proxy.validate_fields().is_ok());

    proxy.websocket_idle_timeout_seconds = Some(MAX_WEBSOCKET_IDLE_TIMEOUT);
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_proxy_websocket_idle_timeout_too_large_rejected() {
    let mut proxy = make_proxy("ws", "/ws");
    proxy.websocket_idle_timeout_seconds = Some(MAX_WEBSOCKET_IDLE_TIMEOUT + 1);
    let errs = proxy.validate_fields().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("websocket_idle_timeout_seconds") && e.contains("between 0 and")),
        "expected a websocket_idle_timeout_seconds range error, got: {errs:?}"
    );
}

#[test]
fn test_proxy_effective_websocket_idle_timeout_resolution() {
    let mut proxy = make_proxy("ws", "/ws");

    // None -> inherit the global default.
    proxy.websocket_idle_timeout_seconds = None;
    assert_eq!(proxy.effective_websocket_idle_timeout_seconds(300), 300);
    assert_eq!(proxy.effective_websocket_idle_timeout_seconds(0), 0);

    // Some(0) -> explicitly disabled regardless of the global value.
    proxy.websocket_idle_timeout_seconds = Some(0);
    assert_eq!(proxy.effective_websocket_idle_timeout_seconds(300), 0);

    // Some(n) -> per-proxy override wins over the global value.
    proxy.websocket_idle_timeout_seconds = Some(45);
    assert_eq!(proxy.effective_websocket_idle_timeout_seconds(300), 45);
    assert_eq!(proxy.effective_websocket_idle_timeout_seconds(0), 45);
}

#[test]
fn malformed_credentials_keep_schema_names_when_rendered() {
    for (kind, fields) in [
        ("mtls_auth", vec!["identity"]),
        ("hmac_auth", vec!["secret"]),
        ("jwt", vec!["secret"]),
        ("basicauth", vec!["password", "password_hash"]),
    ] {
        let mut consumer = make_consumer("schema-fixture", "schema-fixture");
        consumer
            .credentials
            .insert(kind.into(), serde_json::json!([{}]));
        let errors = consumer.validate_fields().unwrap_err();
        let rendered =
            ferrum_edge::startup::render_startup_error(anyhow::anyhow!(errors.join("; ")), &[]);
        assert!(
            rendered.contains(&format!("credentials.{kind}[0]")),
            "{rendered}"
        );
        for field in fields {
            assert!(rendered.contains(&format!("`{field}`")), "{rendered}");
        }
    }
}

// ---- Issue #7858: node-independent field checks for the DP snapshot gate ----

/// A self-signed CA certificate whose validity window ended yesterday.
fn expired_ca_pem() -> String {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Expired Backend CA");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(30);
    params.not_after = now - time::Duration::days(1);
    params.self_signed(&key_pair).unwrap().pem()
}

/// A config whose only field problems are node-local: backend TLS sources
/// that are missing on this node or carry an expired certificate.
fn config_with_node_local_tls_problems(expired_ca: &std::path::Path) -> GatewayConfig {
    let mut missing = make_proxy("missing-files", "/missing");
    missing.backend_scheme = Some(BackendScheme::Https);
    missing.backend_tls_server_ca_cert_path = Some("/nonexistent/7858/ca.pem".into());
    missing.backend_tls_client_cert_path = Some("/nonexistent/7858/client.pem".into());
    missing.backend_tls_client_key_path = Some("/nonexistent/7858/client.key".into());

    let mut expired = make_proxy("expired-ca", "/expired");
    expired.backend_scheme = Some(BackendScheme::Https);
    expired.backend_tls_server_ca_cert_path = Some(expired_ca.to_str().unwrap().to_string());

    let mut upstream = make_upstream("missing-upstream-ca");
    upstream.backend_tls_server_ca_cert_path = Some("/nonexistent/7858/upstream-ca.pem".into());

    GatewayConfig {
        proxies: vec![make_proxy("healthy", "/healthy"), missing, expired],
        upstreams: vec![upstream],
        ..Default::default()
    }
}

/// Issue #7858: a DP refused a whole FULL_SNAPSHOT because one proxy's backend
/// TLS file was missing or expired on that node, although the same proxy
/// applied by DELTA with a warning. The snapshot gate must use checks whose
/// result does not depend on the node's filesystem or clock.
#[test]
fn node_independent_field_checks_ignore_unreadable_or_expired_backend_tls_sources() {
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca_file.path(), expired_ca_pem()).unwrap();
    let config = config_with_node_local_tls_problems(ca_file.path());

    // The full (load) check still sees every node-local problem, so the swap
    // path keeps warning about them.
    let errors = config
        .validate_all_fields_with_ip_policy(30, &BackendEgressPolicy::unrestricted())
        .expect_err("the load check reads the TLS sources on this node");
    for needle in [
        "Proxy \"missing-files\"",
        "Proxy \"expired-ca\"",
        "Upstream \"missing-upstream-ca\"",
    ] {
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "expected a node-local error for {needle}: {errors:?}"
        );
    }

    assert_eq!(
        config.validate_all_fields_without_node_local_checks(),
        Ok(()),
        "node-local TLS material must not fail the node-independent checks"
    );
    for proxy in &config.proxies {
        assert_eq!(
            proxy.validate_fields_without_node_local_material(),
            Ok(()),
            "proxy {} has only node-local problems",
            proxy.id
        );
    }
}

/// This node's `FERRUM_BACKEND_ALLOW_IPS` is node-local too: the request path
/// enforces it per connection, and the DELTA path only warns about it.
#[test]
fn node_independent_field_checks_ignore_this_nodes_egress_policy() {
    let config = GatewayConfig {
        proxies: vec![Proxy {
            backend_host: "169.254.169.254".to_string(),
            ..make_proxy("metadata", "/meta")
        }],
        ..Default::default()
    };
    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid");
    assert!(
        config
            .validate_all_fields_with_ip_policy(30, &default_policy)
            .is_err()
    );
    assert_eq!(
        config.validate_all_fields_without_node_local_checks(),
        Ok(())
    );
}

/// Field errors that are the same on every node still fail the
/// node-independent checks, so the DP keeps refusing such a snapshot (for
/// example a keyauth key below the length floor, issue #6577).
#[test]
fn node_independent_field_checks_still_refuse_structural_errors() {
    let mut unpaired = make_proxy("unpaired", "/unpaired");
    unpaired.backend_tls_client_cert_path = Some("/nonexistent/7858/client.pem".into());
    let mut short_key = make_consumer("legacy", "legacy-user");
    short_key.credentials.insert(
        "keyauth".to_string(),
        serde_json::json!([{"key": "short-key"}]),
    );
    let config = GatewayConfig {
        proxies: vec![unpaired],
        consumers: vec![short_key],
        ..Default::default()
    };

    let errors = config
        .validate_all_fields_without_node_local_checks()
        .expect_err("structural field errors must still be reported");
    assert!(
        errors.iter().any(|e| e.contains("Proxy \"unpaired\"")
            && e.contains("backend_tls_client_key_path is missing")),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("Consumer \"legacy\"")),
        "{errors:?}"
    );
    // The pairing error is not reported twice and no file was read for it.
    assert!(
        !errors.iter().any(|e| e.contains("failed to")),
        "no TLS source may be loaded: {errors:?}"
    );
}

/// Inline PEM is part of the configuration, not of the node: malformed inline
/// material still fails the node-independent checks on proxies and upstreams.
#[test]
fn node_independent_field_checks_still_parse_inline_pem() {
    let garbage_ca = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let mut proxy = make_proxy("inline-ca", "/inline");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_server_ca_cert_path = Some(garbage_ca.to_string());
    let mut upstream = make_upstream("inline-upstream-ca");
    upstream.backend_tls_server_ca_cert_path = Some(garbage_ca.to_string());
    let config = GatewayConfig {
        proxies: vec![proxy],
        upstreams: vec![upstream],
        ..Default::default()
    };

    let errors = config
        .validate_all_fields_without_node_local_checks()
        .expect_err("malformed inline PEM is a node-independent error");
    for needle in ["Proxy \"inline-ca\"", "Upstream \"inline-upstream-ca\""] {
        assert!(
            errors
                .iter()
                .any(|e| e.contains(needle) && e.contains("backend_tls_server_ca_cert_path")),
            "expected an inline PEM error for {needle}: {errors:?}"
        );
    }

    // A well-formed inline CA passes, and its validity dates are not checked.
    let mut expired_inline = make_proxy("expired-inline-ca", "/expired-inline");
    expired_inline.backend_scheme = Some(BackendScheme::Https);
    expired_inline.backend_tls_server_ca_cert_path = Some(expired_ca_pem());
    assert_eq!(
        expired_inline.validate_fields_without_node_local_material(),
        Ok(())
    );
}

/// The inline PEM check is node-independent too: it must not apply this
/// node's `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`, which can be lower on a DP
/// than on the CP that admitted the bundle.
#[test]
fn node_independent_inline_pem_check_ignores_this_nodes_material_size_limit() {
    let ca = expired_ca_pem();
    let bundle = ca.repeat(((70 * 1024) / ca.len()) + 1);
    assert!(bundle.len() > 64 * 1024);
    let mut proxy = make_proxy("large-inline-ca", "/large-inline");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_server_ca_cert_path = Some(bundle);
    // When no gateway installed a process ceiling, the material loader reads
    // this variable; the node-independent check must not consult it at all.
    crate::unit::env_lock::with_env_vars(
        &[("FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES", "65536")],
        || {
            assert_eq!(proxy.validate_fields_without_node_local_material(), Ok(()));
        },
    );
}

/// Correct PEM framing around bytes that are not X.509 is a node-independent
/// error: an inline client certificate (or CA) must still decode as X.509
/// even though its validity dates are no longer checked here.
#[test]
fn node_independent_inline_pem_check_decodes_x509() {
    let not_x509 = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
    let mut proxy = make_proxy("inline-client", "/inline-client");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.backend_tls_client_cert_path = Some(not_x509.to_string());
    proxy.backend_tls_client_key_path = Some(
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .serialize_pem(),
    );
    let errors = proxy
        .validate_fields_without_node_local_material()
        .expect_err("framed non-X.509 bytes must be refused");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("backend_tls_client_cert_path") && e.contains("X.509")),
        "{errors:?}"
    );
    assert!(
        !errors
            .iter()
            .any(|e| e.contains("backend_tls_client_key_path")),
        "a well-formed inline key passes: {errors:?}"
    );
}

/// The database refuses more same-path host pairs than the router. A restore
/// clears the namespace first, so its validation must report such a pair.
#[test]
fn test_restore_refuses_same_path_hosts_that_the_database_cannot_store() {
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let policy = ferrum_edge::config::BackendEgressPolicy::unrestricted();
    let errors = |routes: &[(&str, &str, Option<u16>)]| {
        let proxies = routes
            .iter()
            .enumerate()
            .map(|(index, (host, path, port))| {
                let mut proxy = make_proxy(&format!("p{index}"), path);
                proxy.hosts = vec![host.to_string()];
                proxy.listen_port = *port;
                proxy
            })
            .collect();
        let mut candidate = GatewayConfig {
            proxies,
            ..Default::default()
        };
        ferrum_edge::_test_support::restore_candidate_validation_errors_for_test(
            &mut candidate,
            30,
            &policy,
        )
    };

    let found = errors(&[
        ("api.example.com", "/api", None),
        ("*.example.com", "/api", None),
    ]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("\"/api\" in proxy \"p1\" (conflicts with \"p0\")")
            && found[0].contains("config database"),
        "{found:?}"
    );

    // The shared validator already reports this pair. It must not appear twice.
    let found = errors(&[
        ("api.example.com", "/api", None),
        ("api.example.com", "/api", None),
    ]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(!found[0].contains("config database"), "{found:?}");

    let found = errors(&[
        ("api.example.com", "/api", None),
        ("*.example.com", "/other", None),
        ("*.example.org", "/api", None),
        ("*.example.com", "/api", Some(8443)),
    ]);
    assert!(found.is_empty(), "{found:?}");
}

/// With a mesh model, validation accepts a producer GAMMA route next to a
/// private VirtualService route on the same host (issue #7538). The database
/// still refuses the pair, so a restore must report it.
#[test]
fn test_restore_refuses_a_mesh_exempt_pair_that_the_database_cannot_store() {
    use ferrum_edge::modes::mesh::config::{MeshConfig, MeshVirtualServiceHttpRoutes};

    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let namespace = ferrum_edge::config::types::default_namespace();
    let route = |id: &str| {
        let mut proxy = make_proxy(id, "/");
        proxy.hosts = vec![format!("reviews.{namespace}.svc.cluster.local")];
        proxy
    };
    let binding = |name: String, export_to: &str, proxy_id: &str| MeshVirtualServiceHttpRoutes {
        name,
        namespace: namespace.clone(),
        export_to: vec![export_to.to_string()],
        proxy_ids: vec![proxy_id.to_string()],
        authorized_cross_namespace_targets: Vec::new(),
    };
    let gamma = "istio-vs-gamma_service-reviews";
    let private = "istio-vs-reviews-private";
    let mut candidate = GatewayConfig {
        proxies: vec![route(gamma), route(private)],
        mesh: Some(Box::new(MeshConfig {
            virtual_service_http_routes: vec![
                binding(format!("gamma_{namespace}_reviews"), "*", gamma),
                binding("reviews-private-vs".to_string(), ".", private),
            ],
            ..Default::default()
        })),
        ..Default::default()
    };
    candidate
        .validate_unique_listen_paths()
        .expect("positive control: the mesh model exempts the pair");

    let errors = ferrum_edge::_test_support::restore_candidate_validation_errors_for_test(
        &mut candidate,
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
    );
    let reported = errors
        .iter()
        .filter(|error| error.contains("config database"))
        .count();
    assert_eq!(reported, 1, "{errors:?}");
}
