//! Parity assertions for invariants shared across sibling protocol paths
//! (issue #4792).
//!
//! Thirteen separately-filed defects shared one shape: a rule was corrected on
//! ONE call site or ONE protocol path and the siblings that share the same rule
//! were left behind. The remedy is not any one of those fixes — it is an
//! assertion at each shared-invariant boundary that enumerates the siblings and
//! fails when a new one is added without the invariant, in the style of the
//! existing three-way `builtin_parity` registry/factory/metadata set-equality
//! check.
//!
//! Each section below owns exactly one invariant and names every path that
//! carries it. Runtime assertions are used wherever the invariant is observable
//! without a live server; where it is not, the assertion is structural over the
//! production sources — the same technique
//! `dp_config_admission_sites_tests.rs` and `allowed_methods_logging_tests.rs`
//! already use — so a sibling added without the invariant fails the build.
//!
//! Companion file: `tests/unit/plugins/waf_body_charset_parity_tests.rs` holds
//! the request/response wide-charset decoding parity table, which needs the WAF
//! plugin surface.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock};

use ferrum_edge::circuit_breaker::{BreakerOutcome, CircuitBreaker, ProbeTicket};
use ferrum_edge::config::types::{CircuitBreakerConfig, Proxy, UpstreamTarget};
use ferrum_edge::config::{BackendEgressPolicy, EnvConfig, PoolConfig};
use ferrum_edge::connection_pool::ConnectionPool;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::Http3ConnectionPool;
use ferrum_edge::proxy::grpc_proxy::GrpcConnectionPool;
use ferrum_edge::proxy::http2_pool::Http2ConnectionPool;
use ferrum_edge::service_discovery::filter_discovered_targets;
use ferrum_edge::tls::backend::SvidGenerationMatcher;
use ferrum_edge::util::sharding::pool_shard_amount;
use serde_json::json;

/// Issue #6902: history reads and accepted recording must share the epoch's
/// publication boundary on every sibling config path. Pin the private cold
/// path without timer races or production-visible pause hooks.
#[test]
fn every_config_publication_commits_jwt_history_under_the_same_lock() {
    let proxy = source("src/proxy/mod.rs");
    let function_body = |signature: &str| {
        proxy
            .split(signature)
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .unwrap_or_else(|| panic!("missing function {signature}"))
    };
    for (signature, publications) in [
        ("fn update_config_with_mesh_ids(", 3),
        ("async fn apply_incremental_inner(", 1),
    ] {
        let body = function_body(signature);
        let sites: Vec<_> = body
            .split("self.publish_request_epoch_with_gateway_trust(")
            .skip(1)
            .collect();
        assert_eq!(sites.len(), publications, "{signature}");
        for site in sites {
            let (arguments, _) = site
                .split_once("&jwt_shared,")
                .expect("publication receives JWT records");
            assert!(
                !arguments.contains('|'),
                "{signature}: pass the records before the staging/mirror closures"
            );
        }
    }
    let full = function_body("fn update_config_with_mesh_ids(");
    assert!(full.contains("Configuration changed during empty snapshot staging"));

    let mut publication = function_body("fn publish_request_epoch_with_gateway_trust(");
    for step in [
        ".gateway_trust_publication_lock",
        ".jwt_shared_secret_history",
        "history.contains(&consumer.namespace, secret)",
        ".update_config_with_trust(staging, build, mirror)?",
        "history.merge(jwt_shared)",
        "drop(history)",
    ] {
        publication = publication
            .split_once(step)
            .unwrap_or_else(|| panic!("publication must perform {step} in order"))
            .1;
    }
}

#[test]
fn request_transformer_header_outcomes_share_every_dispatch_boundary() {
    // Behavioral tests cover both helper shapes; this inventory pins their
    // placement after initial/deferred header hooks on H1/H2 and H3. Post-body
    // finalized-egress overlays retire digests without relabeling body outcomes.
    let proxy = source("src/proxy/mod.rs");
    let h3 = source("src/http3/server.rs");
    for (text, signature) in [
        (proxy.as_str(), "async fn handle_proxy_request_inner("),
        (h3.as_str(), "async fn handle_h3_request("),
    ] {
        let dispatcher = item_body(text, signature, "\n}");
        let wire = dispatcher.find("ctx.set_raw_headers(").unwrap();
        let hooks = dispatcher
            .find("BackendPathBeforeProxyPass::Initial")
            .unwrap();
        let boundary = dispatcher
            .find("finalize_request_transformer_headers(&mut ctx, &mut owned_proxy_headers)")
            .unwrap();
        assert!(wire < hooks && hooks < boundary, "{signature}");
    }
    let h1_dispatcher = item_body(&proxy, "async fn handle_proxy_request_inner(", "\n}");
    assert_eq!(
        h1_dispatcher
            .matches("finalize_request_transformer_headers(&mut ctx,")
            .count(),
        3
    );
    let h3_dispatcher = item_body(&h3, "async fn handle_h3_request(", "\n}");
    assert_eq!(
        h3_dispatcher
            .matches("finalize_request_transformer_headers_in_map(")
            .count(),
        2
    );
    for (signature, required) in [
        (
            "pub(crate) fn apply_finalized_request_egress_header_overlay(",
            "retire_stale_request_integrity_headers(ctx, owned_proxy_headers)",
        ),
        (
            "pub(crate) fn apply_finalized_request_egress_header_overlay_in_map(",
            "retire_stale_request_integrity_headers_in_map(ctx, headers)",
        ),
    ] {
        let overlay = item_body(&proxy, signature, "\n}");
        assert!(overlay.contains(required), "{signature}");
        assert!(
            !overlay.contains("finalize_request_transformer_headers"),
            "{signature}"
        );
    }
    for signature in [
        "pub(crate) fn retire_stale_request_integrity_headers(",
        "pub(crate) fn retire_stale_request_integrity_headers_in_map(",
    ] {
        let retirement = item_body(&proxy, signature, "\n}");
        assert!(
            !retirement.contains("record_body_rule_header_skip"),
            "{signature}"
        );
        assert!(!retirement.contains("&mut RequestContext"), "{signature}");
    }
}

#[test]
fn every_startup_failure_site_renders_the_sanitized_cause_chain() {
    let entry = source("src/gateway_entry.rs");
    let diagnostics: Vec<&str> = entry
        .split("error!(")
        .skip(1)
        .map(|invocation| invocation.split(';').next().unwrap())
        .collect();

    for sibling in [
        "Validation error:",
        "Configuration error:",
        "Failed to create tokio runtime:",
        "Failed to initialize the admin audit pipeline:",
        "Failed to register SIGTERM handler:",
        "Failed to register SIGINT handler:",
        "Failed to await Ctrl+C notification:",
        "Failed to register SIGHUP handler:",
        "Fatal error:",
        "FIPS verification failed:",
        "Ambient UDP node preflight failed:",
    ] {
        assert!(
            diagnostics.iter().any(|site| site.contains(sibling)),
            "startup diagnostic inventory lost {sibling}"
        );
    }
    for diagnostic in diagnostics {
        assert!(
            diagnostic.contains("render_startup_error("),
            "startup errors must share cause-chain rendering and redaction: {diagnostic}"
        );
    }
    assert!(
        item_body(&entry, "fn emit_bootstrap_error(", "\n}\n").contains("render_startup_error("),
        "bootstrap failures bypass tracing and must use the same redaction boundary"
    );
}

#[test]
fn startup_redaction_never_derives_database_tls_urls() {
    let entry = source("src/gateway_entry.rs");
    for derivation in [
        "effective_db_url",
        "effective_db_read_replica_url",
        "effective_db_failover_urls",
    ] {
        assert!(
            !entry.contains(derivation),
            "diagnostic inventory must not fetch or persist TLS material: {derivation}"
        );
    }
    for raw_url in [".db_url", ".db_read_replica_url", ".db_failover_urls"] {
        assert!(entry.contains(raw_url), "redaction lost {raw_url}");
    }
}

// ---------------------------------------------------------------------------
// Shared source-inventory helpers
// ---------------------------------------------------------------------------

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn database_tls_snapshot_and_reload_cover_all_sql_consumers() {
    let loader = source("src/config/db_loader.rs");
    assert!(loader.contains("snapshot.pin(options)"));
    // The backup-bootstrap pool snapshots best-effort: it pins the snapshot
    // when the material is readable and otherwise starts from the unmodified
    // URL, so the first successful reconnect restores the retained-material
    // guarantee instead of the gateway failing to come up.
    let offline = item_body(
        &loader,
        "pub async fn connect_offline_with_pool_config(",
        "\n    }",
    );
    assert!(offline.contains("build_pool_options_from_config(&pool_config, db_type)"));
    assert!(offline.contains("Ok(snapshot) => snapshot.pin(options)"));
    assert!(offline.contains("(options, db_url.to_string())"));
    assert!(offline.contains("SqlTlsSnapshot::load_detached("));
    assert!(offline.contains("await_pool_connect_with_timeout("));
    assert!(!offline.contains("SqlTlsSnapshot::load("));
    for path in ["src/modes/database.rs", "src/modes/control_plane.rs"] {
        let mode = source(path);
        assert!(mode.contains("start_db_tls_reload_task("), "{path}");
    }
    let migrate = source("src/modes/migrate.rs");
    // Floor, not an exact count: two production call sites plus the in-crate
    // SQLite pragma test. A new migrate pool must not bypass the helper, but
    // adding one must not need this number edited.
    assert!(
        migrate.matches("connect_any_pool_with_timeout(").count() >= 3,
        "every migrate SQL pool must be opened through connect_any_pool_with_timeout"
    );
    for caller in ["async fn run_db_migrations(", "async fn show_db_status("] {
        let body = item_body(&migrate, caller, "\n}");
        assert!(body.contains("connect_any_pool_with_timeout("), "{caller}");
    }
    assert!(source("src/modes/db_tls_reload.rs").contains("db.reconnect_tls("));
    let env = source("src/config/env_config.rs");
    for derivation in [
        "pub(crate) fn append_db_tls_params_to_url(",
        "fn db_tls_params(",
    ] {
        let body = item_body(&env, derivation, "\n    }");
        assert!(!body.contains("load_material"), "{derivation}");
        assert!(!body.contains("tempfile"), "{derivation}");
    }
    let secondary = item_body(&env, "pub async fn connect_lazy(", "\n    }");
    assert!(secondary.contains("SqlTlsSnapshot::load_detached("));
    assert!(secondary.contains("snapshot.pin(options)"));
    let audit = source("custom_plugins/examples/example_audit_plugin.rs");
    assert!(audit.contains(".connect_lazy(self.options.clone(), 5)"));
    assert!(!audit.contains(".connect_lazy(&backend.effective_url)"));
    for caller in [
        "pub async fn connect_with_pool_config(",
        "pub async fn connect_with_failover(",
        "async fn reconnect_for_topology(",
        "async fn reconnect_tls_pools(",
        "pub async fn connect_read_replica(",
        "pub async fn reconnect_read_replica(",
    ] {
        let body = item_body(&loader, caller, "\n    }");
        assert!(
            body.contains("connect_any_pool_with_timeout(")
                || body.contains("Self::connect_with_pool_config("),
            "{caller}"
        );
    }
}

/// Read one production source by repository-relative path.
fn source(relative: &str) -> String {
    let path = repository_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{relative} must be readable: {error}"))
}

/// Every `.rs` file under `src/`, sorted, as `(repository-relative path, text)`.
fn production_sources() -> Vec<(String, String)> {
    rust_sources_under(&["src"])
}

/// Every `.rs` file under the repository-relative `dirs`, sorted, as
/// `(repository-relative path, text)`.
fn rust_sources_under(dirs: &[&str]) -> Vec<(String, String)> {
    let root = repository_root();
    let mut stack: Vec<PathBuf> = dirs.iter().map(|dir| root.join(dir)).collect();
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                out.push((relative_path(&root, &path), text));
            }
        }
    }
    out.sort();
    out
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Slice an item body out of `text`, from the first occurrence of `signature`
/// through the first following line that closes at `terminator`'s indentation.
///
/// Indentation-anchored rather than brace-counting so an unbalanced brace
/// inside a format string or comment cannot silently truncate the slice.
fn item_body<'a>(text: &'a str, signature: &str, terminator: &str) -> &'a str {
    let start = text
        .find(signature)
        .unwrap_or_else(|| panic!("`{signature}` must exist in the scanned source"));
    let end = text[start..]
        .find(terminator)
        .unwrap_or_else(|| panic!("`{signature}` must be terminated by `{terminator:?}`"));
    &text[start..start + end + terminator.len()]
}

#[test]
fn mesh_apply_paths_carry_permission_from_preparation_to_commit() {
    let mesh = source("src/modes/mesh/mod.rs");
    let runtime = source("src/modes/mesh/runtime.rs");
    // Startup, ordinary updates, content-no-op updates, and overlay fallback
    // all need the same lifecycle. The behavioral gate tests cover admission
    // races; this inventory catches a caller reintroducing late token minting.
    for (signature, required) in [
        (
            "async fn wait_for_initial_mesh_config(",
            "return Ok((config, Arc::new(slice.clone()), token))",
        ),
        (
            "async fn serve_mesh_runtime(",
            "initial_apply: Option<(Arc<MeshSlice>, revision::MeshRevisionApplyToken)>",
        ),
        (
            "async fn arm_mesh_runtime_startup(",
            "record_applied_slice_with_token(slice, initial_revision_apply_token)",
        ),
        (
            "async fn apply_mesh_slice_generation(",
            "let Some(revision_apply_token) = revision_apply_token else",
        ),
        (
            "fn start_mesh_slice_apply_task(",
            "let revision_apply_token = mesh_state.begin_revision_apply(slice)",
        ),
    ] {
        assert!(
            item_body(&mesh, signature, "\n}").contains(required),
            "{signature} must carry an apply-begin capability"
        );
    }
    let commit = item_body(
        &runtime,
        "    pub fn record_applied_slice_with_token(",
        "\n    }",
    );
    assert!(!commit.contains("begin_revision_apply("));
    assert!(!runtime.contains("pub fn record_applied_slice("));
}

// ---------------------------------------------------------------------------
// (a) Circuit-breaker HALF_OPEN probe-slot release
//
// GHSA-4cq4-3f3f-mq76: a request admitted as a HALF_OPEN probe must release its
// probe slot on EVERY exit — a gateway-side refusal, a recorded backend outcome,
// and (the reported defect) a dropped future when the client disconnects. The
// slot is otherwise held forever: the state machine has no timer out of
// HALF_OPEN, so one abandoned probe sheds every later request to that backend
// for the rest of the process lifetime.
//
// The invariant is now carried by ONE RAII type, `HalfOpenProbeGuard`, rather
// than a bare `bool` threaded through each path's `record_*` call sites. Every
// protocol path that admits a probe owns a guard.
// ---------------------------------------------------------------------------

/// Files that call the shared circuit-breaker admission. Adding a protocol path
/// here without a probe guard is exactly the #4792 shape.
const PROBE_ADMISSION_SITES: &[&str] = &[
    "src/http3/server.rs",
    "src/proxy/hbone_proxy.rs",
    "src/proxy/mod.rs",
];

/// The one RAII type every admitting path must construct.
const SHARED_PROBE_GUARD: &str = "HalfOpenProbeGuard::new(";

/// UDP and TCP bypass the shared admission helper. Count admissions per body,
/// then check each admission arm independently (issue #4979).
const DIRECT_PROBE_ADMISSION_SITES: &[(&str, &str, usize)] = &[
    (
        "src/proxy/udp_proxy.rs",
        "async fn handle_dtls_client_inner(",
        1,
    ),
    ("src/proxy/udp_proxy.rs", "async fn create_session(", 1),
    (
        "src/proxy/tcp_proxy.rs",
        "async fn handle_tcp_connection_inner(",
        2,
    ),
];

/// What each direct-cache admission arm must contain, whitespace-stripped: the
/// guard owns the `ProbeTicket` that SAME admission returned, so the slot and
/// its open generation travel as one value (#6177, CB-1).
const DIRECT_ADMISSION_ARM: &str = "Ok((cb,probe_ticket,_admission_generation))";
const DIRECT_ADMISSION_GUARD: &str = "HalfOpenProbeGuard::for_admitted_probe(&cb,probe_ticket";
const DIRECT_ADMISSION_REARM: &str = "cb_probe.rearm(&cb,probe_ticket";

/// Files that must own a guard rather than re-deriving the release: the
/// admission sites plus every module they hand the guard to.
const PROBE_GUARD_HOLDERS: &[&str] = &[
    "src/http3/connect_udp.rs",
    "src/http3/cross_protocol.rs",
    "src/http3/server.rs",
    "src/http3/websocket.rs",
    "src/proxy/hbone_proxy.rs",
    "src/proxy/mod.rs",
    "src/proxy/tcp_proxy.rs",
    "src/proxy/udp_proxy.rs",
];

/// Every settle path on the shared guard:
/// `(label, signature, terminator, neutral release it must reach)`. Each release
/// settles the admission's `ProbeTicket`, whose generation the breaker checks
/// in the releasing CAS (#6177, CB-1), so a guard or recorder that outlives a
/// reopen cannot free a later cycle's slot.
const PROBE_GUARD_SETTLE_PATHS: &[(&str, &str, &str, &str)] = &[
    (
        "explicit gateway-side refusal",
        "    pub fn release_neutral(&self) {",
        "\n    }\n",
        "cb.settle(ticket, BreakerOutcome::Neutral)",
    ),
    (
        "dropped future (client disconnect)",
        "impl Drop for HalfOpenProbeGuard {",
        "\n}\n",
        "cb.settle(ticket, BreakerOutcome::Neutral)",
    ),
    (
        "gRPC streaming recorder handoff",
        "impl Drop for GrpcStreamingProbeRecorder {",
        "\n}\n",
        "self.cb.settle(self.ticket, BreakerOutcome::Neutral)",
    ),
];

#[test]
fn every_circuit_breaker_admission_site_carries_a_probe_guard() {
    let admitting: BTreeSet<String> = production_sources()
        .into_iter()
        .filter(|(_, text)| text.contains("backend_dispatch::check_circuit_breaker("))
        .map(|(path, _)| path)
        .collect();
    let expected: BTreeSet<String> = PROBE_ADMISSION_SITES
        .iter()
        .map(|path| (*path).to_string())
        .collect();
    assert_eq!(
        admitting, expected,
        "a new protocol path admits HALF_OPEN circuit-breaker probes; give it a \
         `HalfOpenProbeGuard` and add it to PROBE_GUARD_HOLDERS before listing it here"
    );

    for &site in PROBE_ADMISSION_SITES {
        assert!(
            source(site).contains(SHARED_PROBE_GUARD),
            "{site} admits HALF_OPEN probes but constructs no `{}`",
            SHARED_PROBE_GUARD
        );
    }

    for &(file, signature, count) in DIRECT_PROBE_ADMISSION_SITES {
        let text = source(file);
        let expected_count: usize = DIRECT_PROBE_ADMISSION_SITES
            .iter()
            .filter(|(path, _, _)| *path == file)
            .map(|(_, _, count)| count)
            .sum();
        assert_eq!(
            text.matches("circuit_breaker_cache.can_execute(").count(),
            expected_count,
            "every direct-cache admission in {file} must be listed and own a probe guard"
        );
        let body = item_body(&text, signature, "\n}");
        assert_eq!(
            body.matches("circuit_breaker_cache.can_execute(").count(),
            count,
            "{signature} must retain its direct-cache admission checks"
        );
        for admission in body.split("circuit_breaker_cache.can_execute(").skip(1) {
            let admitted = admission
                .split_once("Err(_) =>")
                .expect("cache admission must handle refusal")
                .0;
            // Whitespace-insensitive, so rustfmt line breaks cannot hide a dropped
            // argument.
            let admitted: String = admitted.split_whitespace().collect();
            assert!(
                admitted.contains(DIRECT_ADMISSION_ARM),
                "{signature} must keep the generation its cache admission returned"
            );
            assert!(
                admitted.contains(DIRECT_ADMISSION_GUARD),
                "{signature} must own each slot on the breaker returned by cache admission, \
                 bound to that admission's generation"
            );
            if file == "src/proxy/tcp_proxy.rs" {
                assert!(
                    admitted.contains(DIRECT_ADMISSION_REARM),
                    "TCP retries must rearm the guard on the newly admitted breaker"
                );
            }
        }
    }
}

#[test]
fn no_dispatch_path_carries_a_bare_probe_flag_beside_the_guard() {
    // #4792 root cause 1: the same rule re-implemented per protocol path. The
    // bare `bool` plumbing is what let a dropped future skip every release, so
    // no holder may reintroduce a local copy of it.
    for &file in PROBE_GUARD_HOLDERS {
        let text = source(file);
        assert!(
            text.contains("cb_probe"),
            "{file} must carry the shared `HalfOpenProbeGuard` as `cb_probe`"
        );
        for banned in [
            "let mut cb_is_half_open_probe",
            "let release_half_open_probe =",
            "ws_cb_probe_slot_available",
            "grpc_cb_probe_slot",
            "cb_retry_probe_slot_available",
            "cb_info.is_half_open_probe",
        ] {
            assert!(
                !text.contains(banned),
                "{file} reintroduced the bare probe flag `{banned}`; thread the shared \
                 `HalfOpenProbeGuard` instead so a dropped future still releases the slot"
            );
        }
    }
}

#[test]
fn every_probe_guard_settle_path_releases_neutrally() {
    let text = source("src/proxy/mod.rs");
    for &(label, signature, terminator, release) in PROBE_GUARD_SETTLE_PATHS {
        let body = item_body(&text, signature, terminator);
        assert!(
            body.contains(release),
            "the {label} settle path must return the probe slot through the NEUTRAL \
             release: a client disconnect is neither a backend success nor a backend \
             failure, and leaving the slot held wedges the breaker"
        );
    }
}

#[test]
fn taking_the_probe_slot_is_what_disarms_the_guard() {
    // The exactly-once property the whole design rests on: every explicit
    // `settle` ticket comes from `take_slot`, which atomically clears the held
    // ticket, so no path can release the same slot twice (a double release
    // decrements a DIFFERENT probe's slot and over-admits).
    let text = source("src/proxy/mod.rs");
    let take = item_body(
        &text,
        "    pub fn take_slot(&self) -> ProbeTicket {",
        "\n    }\n",
    );
    assert!(
        take.contains("self.slot.swap(0"),
        "`take_slot` must atomically clear the held ticket as it hands the slot over"
    );
    let drop_body = item_body(&text, "impl Drop for HalfOpenProbeGuard {", "\n}\n");
    assert!(
        drop_body.contains("self.slot.swap(0"),
        "the guard's `Drop` must claim the slot with the same atomic swap so it \
         cannot race an explicit release"
    );
}

/// Issue #6799: only admission (`CircuitBreakerCache::can_execute`, inside
/// `src/circuit_breaker.rs`) may resolve — and, on a config change, replace — a
/// cached breaker. Every completion settles on the breaker instance its
/// admission returned (`HalfOpenProbeGuard`), checked for identity with
/// `CircuitBreakerCache::is_current`, so a request's captured config can never
/// replace live state or settle on an instance it never ran against.
///
/// Receiver-agnostic: ANY `.get_or_create(` / `::get_or_create(` call outside
/// `src/circuit_breaker.rs` fails, whatever the receiver is called and however
/// rustfmt breaks the line. Identifiers that merely start with the name
/// (`get_or_create_sender(`) do not match.
#[test]
fn no_breaker_completion_path_uses_the_replacing_lookup() {
    for (path, text) in production_sources() {
        if path == "src/circuit_breaker.rs" {
            continue;
        }
        let production: String = without_inline_test_module(&text)
            .split_whitespace()
            .collect();
        for replacing in [".get_or_create(", "::get_or_create("] {
            assert!(
                !production.contains(replacing),
                "{path} calls `{replacing}`; completions must settle on the breaker their \
                 admission returned (`HalfOpenProbeGuard::current_breaker` / `settle`), and \
                 only admissions (`can_execute`) may resolve a breaker"
            );
        }
    }
    let shared_recorder = source("src/proxy/backend_dispatch.rs");
    let recorder: String = item_body(
        &shared_recorder,
        "fn record_backend_outcome_inner(",
        "\n}\n",
    )
    .split_whitespace()
    .collect();
    assert!(
        recorder.contains("cb_settlement.breaker")
            && recorder.contains("circuit_breaker_cache.is_current("),
        "the shared ordinary-completion recorder must settle on the admitting breaker, \
         checked for identity with `is_current`"
    );
}

/// Issue #6799 (sibling): every HTTP/3 native and cross-protocol retry loop
/// admits each retry attempt through the breaker of the target it will dial,
/// in the H1/H2 retry loops' order: AFTER the backoff sleep (so no probe slot is
/// held across it and a cooldown that ends during it admits the retry as a
/// recovery probe) and after the rotated target's policy/transport screens,
/// immediately before the attempt is handed on. Without it a rotated target that
/// was never admitted has no cached breaker, so its failures never open it.
///
/// `(file, function, admissions, screens that must precede each admission
/// since its backoff, what must follow it before the next backoff)`.
type RetryAdmissionSite = (
    &'static str,
    &'static str,
    usize,
    &'static [&'static str],
    &'static str,
);
const RETRY_ADMISSION_SITES: &[RetryAdmissionSite] = &[
    // Native H3 buffered retry loop.
    (
        "src/http3/server.rs",
        "async fn handle_h3_request(",
        1,
        &[
            "denied_literal_backend_or_dns_override(",
            "h3_bridge_transport_refusal(",
        ],
        "run_h3_backend_admission_or_send_reject(",
    ),
    // H3 -> HTTP plain bridge: mesh arm plus the reqwest success / error arms.
    // Each arm keeps the attempt it is about to replace until the admission,
    // so a refusal can serve it; the next attempt starts at `continue`.
    (
        "src/http3/cross_protocol.rs",
        "async fn dispatch_plain<S>(",
        3,
        &[],
        "continue;",
    ),
    // H3 -> gRPC bridge buffered retry loop.
    (
        "src/http3/cross_protocol.rs",
        "async fn dispatch_grpc<S>(",
        1,
        &["resolve_h3_grpc_transport("],
        "run_cross_protocol_backend_admission_or_reject(",
    ),
];

#[test]
fn every_http3_retry_loop_admits_each_attempt_through_the_circuit_breaker() {
    let call = "crate::proxy::admit_retry_attempt(";
    let backoff = "tokio::time::sleep(delay)";
    for &(file, signature, expected, screens, handoff) in RETRY_ADMISSION_SITES {
        let text = source(file);
        let body: String = item_body(&text, signature, "\n}\n")
            .split_whitespace()
            .collect();
        let admissions: Vec<usize> = body.match_indices(call).map(|(at, _)| at).collect();
        assert_eq!(
            admissions.len(),
            expected,
            "{file} `{signature}` must admit every retry attempt through the breaker"
        );
        for at in admissions {
            let args = body[at + call.len()..]
                .split_once("cb_probe")
                .map(|(args, _)| args);
            assert!(
                args.is_some_and(|args| args.len() < 80),
                "{file} `{signature}`: each retry admission must re-point the request's \
                 probe guard (`cb_probe`)"
            );
            let slept = body[..at]
                .rfind(backoff)
                .unwrap_or_else(|| panic!("{file} `{signature}`: admission precedes any backoff"));
            let since_backoff = &body[slept..at];
            assert!(
                !since_backoff.contains("continue;") && !since_backoff.contains("retry_delay("),
                "{file} `{signature}`: the admission must follow THIS attempt's backoff"
            );
            for screen in screens {
                assert!(
                    since_backoff.contains(screen),
                    "{file} `{signature}`: `{screen}` must screen the rotated target \
                     before the breaker admits it"
                );
            }
            let after = &body[at..];
            let next_backoff = after.find(backoff).unwrap_or(after.len());
            assert!(
                after[..next_backoff].contains(handoff),
                "{file} `{signature}`: `{handoff}` must follow the admission before the \
                 next backoff"
            );
        }
    }
    let admission = source("src/proxy/mod.rs");
    let helper = item_body(&admission, "pub(crate) fn admit_retry_attempt(", "\n}\n");
    assert!(helper.contains("circuit_breaker_cache.can_execute("));
    assert!(helper.contains("cb_probe.rearm(&cb, probe_ticket)"));
    assert!(helper.contains("cb_probe.retire()"));
}

/// Issue #6799 (sibling): the synchronous fallbacks that record a deferred
/// streaming outcome whose body an `after_proxy` reject replaced must record it
/// on the admitting breaker, through the one shared helper. An empty
/// `BreakerSettlement` there silently drops the only breaker record the
/// attempt gets. Every production recorder call that passes an empty
/// settlement must also skip the breaker outright.
#[test]
fn replaced_streaming_outcomes_record_on_the_admitting_breaker() {
    let proxy = source("src/proxy/mod.rs");
    let production = without_inline_test_module(&proxy);
    assert_eq!(
        production
            .matches("backend_dispatch::record_replaced_streaming_outcome(")
            .count(),
        2,
        "the H1/H2 streaming and the buffered-request gRPC after_proxy fallbacks"
    );
    let helper_source = source("src/proxy/backend_dispatch.rs");
    let helper = item_body(
        &helper_source,
        "pub(crate) fn record_replaced_streaming_outcome(",
        "\n}\n",
    );
    assert!(helper.contains("cb_probe.settlement_without_slot()"));

    for (path, text) in production_sources() {
        let production: String = without_inline_test_module(&text)
            .split_whitespace()
            .collect();
        for call in production
            .split("record_backend_outcome_no_conn_end(")
            .skip(1)
        {
            // The call's own arguments end at its closing `);`.
            let args = call.split(");").next().unwrap_or_default();
            if let Some((_, after_empty)) = args.split_once("BreakerSettlement::none(),") {
                assert!(
                    after_empty.starts_with("true,"),
                    "{path}: a recorder call with an empty settlement must skip the breaker \
                     (`true`); pass the attempt guard's settlement instead"
                );
            }
        }
    }
}

fn probe_breaker_config() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    }
}

/// A breaker that is OPEN, then has exactly one HALF_OPEN probe admitted.
fn breaker_holding_one_probe() -> CircuitBreaker {
    let cb = CircuitBreaker::new(probe_breaker_config());
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    assert!(
        cb.can_execute().expect("timeout 0 admits a probe"),
        "the admitted request must be flagged as the HALF_OPEN probe"
    );
    assert_eq!(cb.half_open_in_flight(), 1);
    cb
}

fn record_probe_success(cb: &CircuitBreaker) {
    cb.record_success(true);
}

fn record_probe_tripping_failure(cb: &CircuitBreaker) {
    cb.record_failure(500, false, true);
}

fn record_probe_non_tripping_status(cb: &CircuitBreaker) {
    cb.record_failure(404, false, true);
}

fn record_probe_connection_failure(cb: &CircuitBreaker) {
    cb.record_failure(502, true, true);
}

fn record_probe_neutral(cb: &CircuitBreaker) {
    cb.record_neutral(true);
}

/// The probe's own ticket. `breaker_holding_one_probe` admits with no
/// concurrent transition, so the current generation is the admission's.
fn admitted_probe_ticket(cb: &CircuitBreaker) -> ProbeTicket {
    ProbeTicket::Probe {
        generation: u32::try_from(cb.open_epoch()).expect("generation is a u32 field"),
    }
}

fn settle_probe_success(cb: &CircuitBreaker) {
    cb.settle(admitted_probe_ticket(cb), BreakerOutcome::Success);
}

fn settle_probe_tripping_failure(cb: &CircuitBreaker) {
    cb.settle(
        admitted_probe_ticket(cb),
        BreakerOutcome::Failure {
            status_code: 500,
            connection_error: false,
        },
    );
}

fn settle_probe_neutral(cb: &CircuitBreaker) {
    cb.settle(admitted_probe_ticket(cb), BreakerOutcome::Neutral);
}

/// One probe outcome: its label and the breaker call that reports it.
type ProbeOutcome = (&'static str, fn(&CircuitBreaker));

/// Every terminal outcome a dispatch path can record for an admitted probe.
const PROBE_OUTCOMES: &[ProbeOutcome] = &[
    ("record_success", record_probe_success),
    (
        "record_failure(tripping status)",
        record_probe_tripping_failure,
    ),
    (
        "record_failure(non-tripping status)",
        record_probe_non_tripping_status,
    ),
    (
        "record_failure(connection error)",
        record_probe_connection_failure,
    ),
    ("record_neutral", record_probe_neutral),
    ("settle(Success)", settle_probe_success),
    ("settle(Failure)", settle_probe_tripping_failure),
    ("settle(Neutral)", settle_probe_neutral),
];

#[test]
fn every_probe_outcome_kind_releases_the_half_open_slot() {
    // Every one of them must return the slot: a path that records nothing —
    // the original gRPC defect — leaks it and wedges the breaker OPEN.
    for &(label, record) in PROBE_OUTCOMES {
        let cb = breaker_holding_one_probe();
        record(&cb);
        assert_eq!(
            cb.half_open_in_flight(),
            0,
            "{label} must release the HALF_OPEN probe slot"
        );
    }
}

// ---------------------------------------------------------------------------
// (a2) HALF_OPEN is decided only by its own cycle's probes (#7030)
//
// A `ProbeTicket::NonProbe` outcome reaching a HALF_OPEN breaker belongs to a
// request admitted in an earlier CLOSED cycle and is dropped. Every protocol
// path — H1/H2, WebSocket, gRPC, HTTP/3, the HBONE relay, raw TCP and UDP/DTLS
// — settles through `CircuitBreaker::settle`, so the rule lives in the breaker
// once; the runtime table pins it for every outcome kind. A probe whose slot
// is released separately from its outcome (the deferred streaming records, the
// gRPC streaming recorder, the eager gRPC header-time record) must therefore
// carry its cycle as `ProbeTicket::SlotlessProbe`; the structural check below
// fails if one of those sites goes back to a bare `NonProbe`, which would stop
// every streaming probe from closing or reopening the cycle it probed.
// ---------------------------------------------------------------------------

/// Every outcome a CLOSED-cycle straggler can carry into a HALF_OPEN breaker.
const STRAGGLER_OUTCOMES: &[(&str, BreakerOutcome)] = &[
    ("success", BreakerOutcome::Success),
    (
        "tripping status failure",
        BreakerOutcome::Failure {
            status_code: 500,
            connection_error: false,
        },
    ),
    (
        "connection failure",
        BreakerOutcome::Failure {
            status_code: 502,
            connection_error: true,
        },
    ),
    ("neutral", BreakerOutcome::Neutral),
];

#[test]
fn a_closed_cycle_straggler_never_decides_a_half_open_cycle() {
    for &(label, outcome) in STRAGGLER_OUTCOMES {
        let cb = breaker_holding_one_probe();
        let generation = cb.open_epoch();
        cb.settle(ProbeTicket::NonProbe, outcome);
        assert_eq!(
            cb.state_name(),
            "half_open",
            "a straggler {label} must not move the HALF_OPEN cycle"
        );
        assert_eq!(cb.open_epoch(), generation, "a straggler {label} reopened");
        assert_eq!(
            cb.half_open_in_flight(),
            1,
            "a straggler {label} must not touch the probe's slot"
        );
        assert_eq!(cb.success_count(), 0, "a straggler {label} earned credit");
    }
}

/// `src/proxy/mod.rs` calls that record a probe's outcome while its slot is
/// released elsewhere. None may name a bare `ProbeTicket::NonProbe`.
const SLOTLESS_OUTCOME_CALLS: &[&str] = &[
    "backend_dispatch::apply_deferred_circuit_breaker_outcome(",
    "record_grpc_backend_status_outcome(",
];

#[test]
fn probe_outcomes_recorded_apart_from_their_slot_keep_their_cycle() {
    let text = source("src/proxy/mod.rs");
    for call in SLOTLESS_OUTCOME_CALLS {
        let mut calls = 0;
        for after in text.split(call).skip(1) {
            let args = &after[..after.find(");").unwrap_or(after.len())];
            calls += 1;
            assert!(
                !args.contains("ProbeTicket::NonProbe"),
                "`{call}` must settle the admission's own ticket (`.without_slot()`), \
                 not a bare `NonProbe` the HALF_OPEN breaker drops"
            );
        }
        assert!(calls > 0, "`{call}` must still exist in src/proxy/mod.rs");
    }
    let without_slot = item_body(
        &text,
        "    pub fn settlement_without_slot(&self) -> BreakerSettlement {",
        "\n    }\n",
    );
    assert!(
        without_slot.contains("self.held_ticket().without_slot()"),
        "`settlement_without_slot` must keep a probe's cycle"
    );
    assert!(
        text.contains("cb_probe.release_slot_deferring_outcome();"),
        "the H1/H2 deferred streaming release must keep the probe's cycle for the \
         body-completion record"
    );
}

/// Whether `byte` can continue an identifier (non-ASCII bytes count, so a
/// multibyte identifier never looks like a literal prefix).
fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Length of the comment, string, raw string, byte string or char literal
/// starting at `at` — the tokens that can hide brackets or `#[` — or `None`
/// when `at` starts ordinary code (a lifetime's quote included).
fn opaque_token_len(bytes: &[u8], at: usize) -> Option<usize> {
    let rest = &bytes[at..];
    let after_ident = at > 0 && is_ident_byte(bytes[at - 1]);
    if rest.starts_with(b"//") {
        return Some(rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len()));
    }
    if rest.starts_with(b"/*") {
        let mut depth = 0usize;
        let mut i = 0;
        while i < rest.len() {
            if rest[i..].starts_with(b"/*") {
                depth += 1;
                i += 2;
            } else if rest[i..].starts_with(b"*/") {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(i);
                }
            } else {
                i += 1;
            }
        }
        return Some(rest.len());
    }
    if !after_ident {
        let raw_prefix = if rest.starts_with(b"br") {
            Some(2)
        } else if rest.starts_with(b"r") {
            Some(1)
        } else {
            None
        };
        if let Some(prefix) = raw_prefix {
            let hashes = rest[prefix..].iter().take_while(|&&b| b == b'#').count();
            if rest.get(prefix + hashes) == Some(&b'"') {
                let mut closing = vec![b'"'];
                closing.resize(1 + hashes, b'#');
                let body = prefix + hashes + 1;
                return Some(
                    rest[body..]
                        .windows(closing.len())
                        .position(|window| window == closing.as_slice())
                        .map_or(rest.len(), |p| body + p + closing.len()),
                );
            }
        }
    }
    let string_prefix = if rest.starts_with(b"\"") {
        Some(0)
    } else if !after_ident && rest.starts_with(b"b\"") {
        Some(1)
    } else {
        None
    };
    if let Some(prefix) = string_prefix {
        let mut i = prefix + 1;
        while i < rest.len() {
            match rest[i] {
                b'\\' => i += 2,
                b'"' => return Some(i + 1),
                _ => i += 1,
            }
        }
        return Some(rest.len());
    }
    let quote = if rest.starts_with(b"'") {
        Some(0)
    } else if !after_ident && rest.starts_with(b"b'") {
        Some(1)
    } else {
        None
    };
    if let Some(q) = quote {
        if rest.get(q + 1) == Some(&b'\\') {
            // '\n', '\'', '\u{..}': the escaped byte sits at q + 2.
            return Some(
                rest.get(q + 3..)
                    .and_then(|tail| tail.iter().position(|&b| b == b'\''))
                    .map_or(rest.len(), |p| q + 3 + p + 1),
            );
        }
        let width = match rest.get(q + 1) {
            Some(&b) if b < 0x80 => 1,
            Some(&b) if b >= 0xF0 => 4,
            Some(&b) if b >= 0xE0 => 3,
            Some(_) => 2,
            None => return None,
        };
        if rest.get(q + 1 + width) == Some(&b'\'') {
            return Some(q + 2 + width);
        }
        // A lifetime or label: ordinary code.
    }
    None
}

/// Index just past the bracket matching the one at `open_at`.
fn after_matching_close(bytes: &[u8], open_at: usize) -> usize {
    let mut depth = 0usize;
    let mut at = open_at;
    while at < bytes.len() {
        if let Some(len) = opaque_token_len(bytes, at) {
            at += len;
            continue;
        }
        match bytes[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// Index just past what an attribute ending at `from` annotates, or a point
/// inside it — not past it. After its further attributes and any `( .. )` /
/// `[ .. ]` groups, the annotated text ends at the FIRST of:
///
/// - a `;` or `,` at its own depth, consumed: an out-of-line `mod name;`, a
///   `use`, a statement, or a comma-terminated field, struct-literal field,
///   tuple field, enum variant or match arm;
/// - the close of its first `{ .. }` group: an item or block body;
/// - a closing bracket it did not open, not consumed: the end of the field,
///   variant, argument or arm list holding a last element with no trailing
///   comma.
///
/// The first of these is never beyond the annotated item's real end, so the
/// stripper can keep test-only text (an `else` after a gated `if`, or a gated
/// item whose header has a `,` in its generics), which the parity scan then
/// sees as production — a loud false positive — but it never erases the
/// production code that follows. The one shape it does not bound is an
/// attribute on a generic parameter (`fn f<#[cfg(test)] T>`), which the
/// scanned sources do not use.
fn end_of_annotated_item(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() {
        if let Some(len) = opaque_token_len(bytes, at) {
            at += len;
            continue;
        }
        match bytes[at] {
            b';' | b',' => return at + 1,
            b'{' => return after_matching_close(bytes, at),
            b'(' | b'[' => at = after_matching_close(bytes, at),
            b')' | b']' | b'}' => return at,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// Whether an attribute body (between `#[` and `]`) compiles its item only
/// under test: `cfg(test)` or `cfg(all(.., test, ..))`. `cfg(not(test))`,
/// `cfg(any(..))` and `cfg_attr` gate nothing out of production.
fn cfg_is_test_only(attribute: &str) -> bool {
    let compact: String = attribute.split_whitespace().collect();
    let Some(predicate) = compact
        .strip_prefix("cfg(")
        .and_then(|p| p.strip_suffix(')'))
    else {
        return false;
    };
    if predicate == "test" {
        return true;
    }
    let Some(args) = predicate
        .strip_prefix("all(")
        .and_then(|p| p.strip_suffix(')'))
    else {
        return false;
    };
    let mut depth = 0i32;
    let mut start = 0;
    let mut top_level = Vec::new();
    for (i, c) in args.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                top_level.push(&args[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    top_level.push(&args[start..]);
    top_level.contains(&"test")
}

/// `text` with everything gated by a test-only `cfg` removed — inline and
/// out-of-line modules, helper fns, impls, fields, struct-literal fields,
/// variants, match arms and statements — at any indentation, including one at
/// byte zero. Comments, strings and char literals are lexed, so a brace or
/// `#[cfg(test)]` inside one changes nothing. Everything else is kept: see
/// `end_of_annotated_item` for why a removal never reaches past the gated
/// text, and `production_items_missing_after_strip` for the independent check
/// that holds it to that over every scanned file.
fn without_cfg_test_items(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut production = String::with_capacity(text.len());
    let mut copied_to = 0;
    let mut at = 0;
    while at < bytes.len() {
        if let Some(len) = opaque_token_len(bytes, at) {
            at += len;
            continue;
        }
        if bytes[at..].starts_with(b"#[") {
            let attribute_end = after_matching_close(bytes, at + 1);
            let body = text
                .get(at + 2..attribute_end.saturating_sub(1))
                .unwrap_or("");
            if cfg_is_test_only(body) {
                let item_end = end_of_annotated_item(bytes, attribute_end);
                production.push_str(&text[copied_to..at]);
                copied_to = item_end;
                at = item_end;
            } else {
                at = attribute_end;
            }
            continue;
        }
        at += 1;
    }
    production.push_str(&text[copied_to..]);
    production
}

/// Per byte of `bytes`, whether it lies inside a comment, string or char
/// literal past that token's first byte: a line starting there is literal
/// text, not code.
fn opaque_token_interior(bytes: &[u8]) -> Vec<bool> {
    let mut interior = vec![false; bytes.len() + 1];
    let mut at = 0;
    while at < bytes.len() {
        match opaque_token_len(bytes, at) {
            Some(len) => {
                if len > 1 {
                    interior[at + 1..at + len].fill(true);
                }
                at += len.max(1);
            }
            None => at += 1,
        }
    }
    interior
}

/// Whether a trimmed rustfmt line opens an item: optional visibility, then an
/// item keyword or qualifier.
fn is_item_header(trimmed: &str) -> bool {
    let mut rest = trimmed;
    if let Some(after) = rest.strip_prefix("pub(") {
        rest = after
            .split_once(')')
            .map_or(after, |(_, tail)| tail)
            .trim_start();
    } else if let Some(after) = rest.strip_prefix("pub ") {
        rest = after;
    }
    let word_len = rest
        .bytes()
        .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_')
        .count();
    matches!(
        &rest[..word_len],
        "fn" | "async"
            | "const"
            | "static"
            | "struct"
            | "enum"
            | "union"
            | "impl"
            | "trait"
            | "mod"
            | "use"
            | "type"
            | "unsafe"
            | "extern"
            | "macro_rules"
    )
}

/// Whether the attribute lines directly above `lines[header]` (at `indent`,
/// with doc comments and the continuation lines of a multi-line attribute)
/// carry a test-only `cfg`.
fn header_attributes_are_test_only(
    lines: &[(usize, &str)],
    interior: &[bool],
    header: usize,
    indent: usize,
) -> bool {
    // Walking up: deeper lines and a `)` / `]` closer are a multi-line
    // attribute's body only once the `#[` line that opens it is reached, so a
    // previous item's tail (`struct Pair(\n    #[cfg(test)] T,\n);`) never
    // gates the header below it.
    let mut run = Vec::new();
    let mut continuation = Vec::new();
    for &(start, line) in lines[..header].iter().rev() {
        let trimmed = line.trim_start();
        if interior[start] || trimmed.is_empty() {
            break;
        }
        let line_indent = line.len() - trimmed.len();
        if line_indent > indent || (line_indent == indent && trimmed.starts_with([')', ']'])) {
            if !trimmed.starts_with("//") {
                continuation.push(line);
            }
        } else if line_indent == indent && trimmed.starts_with("#[") {
            run.append(&mut continuation);
            run.push(line);
        } else if !(line_indent == indent && trimmed.starts_with("//") && continuation.is_empty()) {
            break;
        }
    }
    run.reverse();
    let attributes = run.join("\n");
    let bytes = attributes.as_bytes();
    let mut from = 0;
    while let Some(offset) = attributes[from..].find("#[") {
        let at = from + offset;
        let end = after_matching_close(bytes, at + 1);
        if cfg_is_test_only(attributes.get(at + 2..end.saturating_sub(1)).unwrap_or("")) {
            return true;
        }
        from = at + 2;
    }
    false
}

/// The item header lines of rustfmt-formatted `text` that are production
/// code, found line by line, independently of the stripper's lexing: every
/// header at column 0, and every header at four spaces inside an ungated
/// column-0 item (an `impl`'s methods, an inline module's items), whose own
/// attribute lines carry no test-only `cfg`. Lines inside comments and string
/// literals are skipped.
fn production_item_headers(text: &str) -> Vec<&str> {
    let interior = opaque_token_interior(text.as_bytes());
    let mut lines = Vec::new();
    let mut start = 0;
    for line in text.split('\n') {
        lines.push((start, line));
        start += line.len() + 1;
    }
    let mut headers = Vec::new();
    let mut enclosing_is_test_only = false;
    for (index, &(start, line)) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if interior[start] || trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent == 0 {
            if trimmed.starts_with(['}', ')', ']', '#', '/', '*']) {
                continue;
            }
            enclosing_is_test_only = header_attributes_are_test_only(&lines, &interior, index, 0);
            if !enclosing_is_test_only && is_item_header(trimmed) {
                headers.push(line);
            }
        } else if indent == 4
            && !enclosing_is_test_only
            && is_item_header(trimmed)
            && !header_attributes_are_test_only(&lines, &interior, index, 4)
        {
            headers.push(line);
        }
    }
    headers
}

/// The production item headers of `text` (see `production_item_headers`) that
/// `production` — `text` after `without_cfg_test_items` — no longer has as a
/// whole line, counted with multiplicity so a surviving duplicate cannot hide
/// a lost one.
fn production_items_missing_after_strip<'a>(text: &'a str, production: &str) -> Vec<&'a str> {
    let mut kept: BTreeMap<&str, usize> = BTreeMap::new();
    for line in production.split('\n') {
        *kept.entry(line).or_default() += 1;
    }
    let mut missing = Vec::new();
    for header in production_item_headers(text) {
        match kept.get_mut(header) {
            Some(count) if *count > 0 => *count -= 1,
            _ => missing.push(header),
        }
    }
    missing
}

#[test]
fn cfg_test_item_stripper_keeps_every_production_item() {
    // Every `PROD_n` item must survive and every `TEST_ONLY_n` item must go.
    // The former column-0 `"\n#[cfg(test)]\nmod "` splitter lost PROD_1 and
    // PROD_2 (an out-of-line `mod name;` swallowed the production code after
    // it: a false negative for the parity scan) and kept TEST_ONLY_1
    // (attribute at byte zero), TEST_ONLY_3 (`cfg(all(test, ..))`),
    // TEST_ONLY_4 (indented) and TEST_ONLY_5 (a test-only fn). The string,
    // raw-string, char and comment braces inside `linux_only` pin the lexing.
    // Issue #7026: an item-only stripper read past a gated field, struct-literal
    // field, tuple field or match arm to the next `;` or `{ .. }`, so it erased
    // PROD_7 through PROD_13 — the shape that hid production items of
    // `src/proxy/deferred_log.rs` and `src/grpc/dp_client.rs` from the scan.
    let fixture = r##"#[cfg(test)]
mod at_byte_zero { fn t() { TEST_ONLY_1(); } }
#[cfg(test)]
mod out_of_line;
fn production_after_out_of_line() { PROD_1(); }
#[cfg(test)]
#[path = "pump_tests.rs"]
mod pathed;
fn production_after_path() { PROD_2(); }
#[cfg(all(test, target_os = "linux"))]
mod linux_only {
    const TRICKY: &str = "
}
{";
    const ESCAPED: &str = "\"}";
    const RAW: &str = r#"}"#;
    const BRACE: char = '}';
    fn t<'a>(x: &'a str) { /* } */ TEST_ONLY_3(); }
}
fn production_after_tricky_module() { PROD_3(); }
#[cfg(not(test))]
fn production_not_test() { PROD_4(); }
impl Production {
    #[cfg(test)]
    fn indented_helper(&self) { TEST_ONLY_4(); }
    fn production_method(&self) { PROD_5(); }
}
#[cfg(test)]
fn test_helper(a: [u8; 3]) -> u8 { TEST_ONLY_5(); a[0] }
// #[cfg(test)] in a comment gates nothing
fn production_tail() { PROD_6(); }
struct Logger {
    state: u8,
    #[cfg(test)]
    delivery: Option<Delivery>,
}
impl Drop for Logger {
    fn drop(&mut self) { PROD_7(); }
}
struct TrailingField {
    #[cfg(test)]
    last: u8
}
fn production_after_trailing_field() { PROD_8(); }
fn build() -> Logger {
    Logger {
        state: 0,
        #[cfg(test)]
        delivery: TEST_ONLY_6(),
    }
}
fn production_after_struct_literal() { PROD_9(); }
fn dispatch(kind: u8) -> u8 {
    match kind {
        #[cfg(test)]
        0 => TEST_ONLY_7(),
        _ => PROD_10(),
    }
}
fn statement() {
    #[cfg(test)]
    if let Some(delivery) = DELIVERY { TEST_ONLY_8(); return; }
    PROD_11();
}
enum Kind {
    #[cfg(test)]
    TestOnly(TEST_ONLY_9),
    Production(PROD_12),
}
struct Pair(
    #[cfg(test)] TEST_ONLY_10,
    PROD_13,
);
fn production_after_pair() { PROD_14(); }
"##;
    let production = without_cfg_test_items(fixture);
    // A whole marker, so `PROD_1` is not satisfied by `PROD_13`.
    let has_marker = |marker: &str| {
        production.match_indices(marker).any(|(at, _)| {
            !production
                .as_bytes()
                .get(at + marker.len())
                .is_some_and(u8::is_ascii_digit)
        })
    };
    for kept in [
        "PROD_1", "PROD_2", "PROD_3", "PROD_4", "PROD_5", "PROD_6", "PROD_7", "PROD_8", "PROD_9",
        "PROD_10", "PROD_11", "PROD_12", "PROD_13", "PROD_14",
    ] {
        assert!(
            has_marker(kept),
            "{kept} is production code and must survive the stripper:\n{production}"
        );
    }
    for dropped in [
        "TEST_ONLY_1",
        "TEST_ONLY_3",
        "TEST_ONLY_4",
        "TEST_ONLY_5",
        "TEST_ONLY_6",
        "TEST_ONLY_7",
        "TEST_ONLY_8",
        "TEST_ONLY_9",
        "TEST_ONLY_10",
        "mod out_of_line",
        "mod pathed",
        "delivery: Option",
        "last: u8",
    ] {
        assert!(
            !has_marker(dropped),
            "{dropped} is test-only and must be stripped:\n{production}"
        );
    }
    // The independent line-based check agrees, and it notices a lost item.
    let missing = production_items_missing_after_strip(fixture, &production);
    assert!(
        missing.is_empty(),
        "the stripper erased production items {missing:?}:\n{production}"
    );
    assert!(production_item_headers(fixture).contains(&"impl Drop for Logger {"));
    assert!(production_item_headers(fixture).contains(&"    fn drop(&mut self) { PROD_7(); }"));
    assert!(!production_item_headers(fixture).contains(&"mod pathed;"));
    let lost_impl = production.replacen("impl Drop for Logger {\n", "", 1);
    assert_eq!(
        production_items_missing_after_strip(fixture, &lost_impl),
        ["impl Drop for Logger {"],
        "a production item the stripper lost must be reported"
    );
}

/// CB-1: every production settlement of a circuit-breaker admission goes
/// through `CircuitBreaker::settle` with the admission's own `ProbeTicket`.
/// The `bool` conveniences (`record_success` / `record_failure` /
/// `record_neutral`) settle against whatever cycle is current at the call, so a
/// probe that outlived a reopen would free a LATER cycle's slot (over-admitting
/// past `half_open_max_requests`) or close/reopen a cycle it never probed —
/// exactly what the TCP relay end and the gRPC streaming recorder used to do.
/// They exist for unit tests only.
#[test]
fn no_production_path_settles_a_breaker_without_its_probe_ticket() {
    let mut scanned = 0usize;
    for (path, text) in production_sources() {
        if !(path.starts_with("src/proxy/")
            || path.starts_with("src/http3/")
            || path.starts_with("src/grpc/"))
        {
            continue;
        }
        scanned += 1;
        let stripped = without_cfg_test_items(&text);
        // The scan is only as good as the stripper: a removal that ran past
        // its gated text would hide production calls from it (issue #7026).
        assert!(
            !production_item_headers(&text).is_empty(),
            "{path}: the line-based production-item check found nothing to check"
        );
        let missing = production_items_missing_after_strip(&text, &stripped);
        assert!(
            missing.is_empty(),
            "{path}: stripping `cfg(test)` items erased production items {missing:?}"
        );
        let production: String = stripped.split_whitespace().collect();
        for blind in [
            ".record_success(",
            ".record_failure(",
            ".record_neutral(",
            ".record_neutral_for_admission(",
        ] {
            assert!(
                !production.contains(blind),
                "{path} settles a circuit breaker through the generation-blind `{blind}`; \
                 settle the admission's `ProbeTicket` with `CircuitBreaker::settle` instead"
            );
        }
    }
    assert!(scanned > 0, "the proxy/http3/grpc sources must be scanned");
    // The one production entry point checks the ticket's cycle in the CAS.
    let breaker = source("src/circuit_breaker.rs");
    let release = item_body(
        &breaker,
        "    fn release_slot(&self, ticket: ProbeTicket) {",
        "\n    }\n",
    );
    assert!(
        release.contains("packed_generation(packed) != generation"),
        "the slot release must compare the ticket's generation inside its CAS"
    );
}

// ---------------------------------------------------------------------------
// (b) Prune discovered target health against the LIVE load-balancer snapshot
//
// #4788: the circuit-breaker layer and the active probes pruned against the
// live LB set while the passive health layer pruned against the authored static
// config, so a reload erased ejections for service-discovered endpoints.
// ---------------------------------------------------------------------------

#[test]
fn all_three_target_health_layers_prune_from_one_live_snapshot() {
    let proxy = source("src/proxy/mod.rs");
    let body = item_body(
        &proxy,
        "fn prune_stale_target_health(&self, config: &GatewayConfig) {",
        "\n    }\n",
    );
    assert!(
        body.contains("let lb_snapshot = self.load_balancer_cache.load();"),
        "the prune pass must read the live load-balancer snapshot, not the authored config list"
    );
    for layer in [
        "self.circuit_breaker_cache.prune_stale_targets(",
        "self.health_checker.remove_stale_passive_targets_for_proxy(",
    ] {
        assert!(
            body.contains(layer),
            "`{layer}` must be driven from the same live snapshot as its sibling layers"
        );
    }

    // Neither layer may be pruned from anywhere else in the reload path: a
    // second call site outside this function is how the two drifted apart in
    // the first place.
    for layer in [
        ".circuit_breaker_cache.prune_stale_targets(",
        ".health_checker.remove_stale_passive_targets_for_proxy(",
    ] {
        assert_eq!(
            proxy.matches(layer).count(),
            body.matches(layer).count(),
            "every `{layer}` call site in src/proxy/mod.rs must live inside \
             prune_stale_target_health, against the one live snapshot"
        );
    }
}

#[test]
fn discovery_publication_prunes_both_layers_together() {
    // The other place a target set is published: a service-discovery refresh.
    // Both health layers are pruned there too, against the same snapshot.
    let discovery = source("src/service_discovery/mod.rs");
    for layer in [
        "remove_stale_passive_targets_for_proxy(",
        "prune_stale_targets_for_proxies(",
    ] {
        assert!(
            discovery.contains(layer),
            "a discovery snapshot publication must prune `{layer}` alongside its sibling layer"
        );
    }
}

#[test]
fn active_probing_resolves_targets_through_the_load_balancer_cache() {
    let health = source("src/health_check.rs");
    for helper in [
        "fn reset_latency_after_passive_recovery_inner(",
        "fn recover_due_passive_ejections_inner(",
    ] {
        let body = item_body(&health, helper, "\n}\n");
        assert!(
            body.contains("lb_cache"),
            "`{helper}` must resolve live targets through the load-balancer cache"
        );
    }
}

// ---------------------------------------------------------------------------
// (d) RFC 9113 protocol-NACK classification is ONE predicate
//
// #4772 / #4074: reqwest, the H3 plain bridge, native gRPC and the sidecar mTLS
// dispatch each need to know whether a backend refused a request before
// processing it. All of them must ask the same typed predicate — a second implementation is how one of them missed
// the replay.
// ---------------------------------------------------------------------------

/// Every dispatch path that classifies a protocol NACK, and the shared
/// predicate it must route through.
const PROTOCOL_NACK_CONSUMERS: &[(&str, &str, &str)] = &[
    (
        "reqwest dispatch",
        "src/proxy/mod.rs",
        "retry::reqwest_error_is_protocol_nack",
    ),
    (
        "HTTP/3 plain bridge",
        "src/http3/cross_protocol.rs",
        "crate::retry::reqwest_error_is_protocol_nack",
    ),
    (
        "native gRPC dispatch",
        "src/proxy/grpc_proxy.rs",
        "crate::retry::error_chain_is_protocol_nack",
    ),
    (
        "sidecar mTLS dispatch",
        "src/proxy/mod.rs",
        "retry::error_chain_is_protocol_nack",
    ),
];

#[test]
fn every_protocol_nack_consumer_routes_through_the_shared_predicate() {
    for &(label, file, predicate) in PROTOCOL_NACK_CONSUMERS {
        let text = source(file);
        assert!(
            text.contains(predicate),
            "{label} ({file}) must classify protocol NACKs with `{predicate}`"
        );
        assert!(
            !text.contains("h2::Reason::REFUSED_STREAM"),
            "{label} ({file}) must not re-implement the RFC 9113 classification; a second copy \
             is how one path was left without the replay"
        );
    }
}

#[test]
fn the_protocol_nack_predicate_has_exactly_one_implementation() {
    let retry = source("src/retry.rs");
    assert_eq!(
        retry.matches("h2::Reason::REFUSED_STREAM").count(),
        1,
        "the RFC 9113 rejection proof must live in exactly one predicate"
    );
    let body = item_body(
        &retry,
        "pub(crate) fn error_chain_is_protocol_nack(",
        "\n}\n",
    );
    assert!(
        body.contains("downcast_ref::<h2::Error>()") && body.contains("is_remote()"),
        "the shared predicate must stay typed: a substring fallback would replay requests the \
         backend may already have processed"
    );
    assert!(
        item_body(&retry, "pub fn reqwest_error_is_protocol_nack(", "\n}\n")
            .contains("error_chain_is_protocol_nack(e)"),
        "the reqwest entry point must delegate to the shared chain walk"
    );
}

#[test]
fn every_buffered_upload_dispatch_replays_through_one_driver() {
    let proxy = source("src/proxy/mod.rs");
    assert!(
        proxy.contains("pub(crate) async fn send_buffered_upload_with_protocol_nack_replay<"),
        "the buffered-upload replay driver must remain shared"
    );
    let replay_sites = proxy
        .matches("send_buffered_upload_with_protocol_nack_replay(")
        .count();
    assert!(
        replay_sites >= 2,
        "every buffered-upload dispatch site must reach the shared replay driver"
    );
}

// ---------------------------------------------------------------------------
// (e) External secret-suffix resolution across CLI subcommands
//
// #4779: `run` and `validate` resolved `_FILE`/`_VAULT`/`_AWS`/`_AZURE`/`_GCP`
// suffixes; `health` did not, so a secret-backed admin endpoint was invisible to
// the container health check.
// ---------------------------------------------------------------------------

/// How each CLI subcommand obtains externally-sourced `FERRUM_*` settings.
#[derive(Debug, PartialEq, Eq)]
enum SecretResolution {
    /// Resolves the whole environment through `resolve_startup_secrets`.
    StartupRegistry,
    /// Resolves only the endpoint keys it reads, through the same registry.
    SelectedKeys,
    /// Reads no `FERRUM_*` setting at all, so there is nothing to resolve.
    NoFerrumSettings,
}

const CLI_SUBCOMMAND_SECRET_RESOLUTION: &[(&str, SecretResolution)] = &[
    ("Run", SecretResolution::StartupRegistry),
    ("Validate", SecretResolution::StartupRegistry),
    ("Reload", SecretResolution::NoFerrumSettings),
    ("Version", SecretResolution::NoFerrumSettings),
    ("Health", SecretResolution::SelectedKeys),
    ("AmbientUdpPreflight", SecretResolution::StartupRegistry),
];

/// Variant identifiers declared by `cli::Command`.
fn declared_cli_subcommands(cli: &str) -> BTreeSet<String> {
    item_body(cli, "pub enum Command {", "\n}\n")
        .lines()
        .filter_map(|line| {
            let trimmed = line.strip_prefix("    ")?;
            if trimmed.starts_with(' ') || trimmed.starts_with('/') || trimmed.starts_with('#') {
                return None;
            }
            let name = trimmed.split('(').next()?;
            if name.is_empty() || !name.starts_with(char::is_uppercase) {
                return None;
            }
            Some(name.to_string())
        })
        .collect()
}

#[test]
fn every_cli_subcommand_declares_how_it_resolves_external_secrets() {
    let declared = declared_cli_subcommands(&source("src/cli.rs"));
    let covered: BTreeSet<String> = CLI_SUBCOMMAND_SECRET_RESOLUTION
        .iter()
        .map(|(name, _)| (*name).to_string())
        .collect();
    assert_eq!(
        declared, covered,
        "a new CLI subcommand must declare whether it resolves external secret suffixes; `health` \
         was left behind exactly this way (#4779)"
    );
}

#[test]
fn every_settings_reading_subcommand_resolves_through_the_secret_registry() {
    let entry = source("src/gateway_entry.rs");
    let cli = source("src/cli.rs");

    let startup_arms = CLI_SUBCOMMAND_SECRET_RESOLUTION
        .iter()
        .filter(|(_, kind)| *kind == SecretResolution::StartupRegistry)
        .count();
    assert_eq!(
        entry.matches("resolve_startup_secrets()").count(),
        startup_arms + 1,
        "each startup-registry subcommand needs its own `resolve_startup_secrets()` call, plus \
         the definition"
    );
    assert!(
        item_body(&entry, "fn resolve_startup_secrets()", "\n}\n")
            .contains("secrets::resolve_all_env_secrets()"),
        "startup resolution must go through the shared secrets registry"
    );

    // `health` never mutates the process environment, so it resolves only the
    // endpoint keys it reads — through the same registry, with the same
    // conflict and redaction rules.
    let target = item_body(&cli, "fn resolve_health_target(", "\n}\n");
    assert!(
        target.contains("health_env_values(") && !target.contains("std::env::var("),
        "`health` must resolve endpoint inputs through the registry, not raw env reads"
    );
    assert!(
        item_body(&cli, "fn health_env_values(", "\n}\n")
            .contains("crate::secrets::resolve_selected_env_secrets("),
        "`health` must use the shared selected-key secret resolver"
    );

    // The two subcommands that claim to read nothing must actually read
    // nothing: a later `FERRUM_*` read there silently reintroduces the gap.
    for signature in [
        "pub fn execute_version(args: &VersionArgs)",
        "pub fn execute_reload(args: &ReloadArgs)",
    ] {
        let body = item_body(&cli, signature, "\n}\n");
        assert!(
            !body.contains("FERRUM_") && !body.contains("resolve_ferrum_var("),
            "`{signature}` is declared as reading no FERRUM_* setting; it now reads one, so it \
             also needs external secret resolution"
        );
    }
}

// ---------------------------------------------------------------------------
// (f) Dial-identity dedup of a discovery snapshot
//
// #4789: DNS-SD deduplicated endpoints by `host:port` before publication;
// Consul and Kubernetes did not, so one endpoint listed twice took a double
// share of load-balancer traffic.
// ---------------------------------------------------------------------------

fn discovered_target(host: &str, port: u16) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port,
        service_port_policy_key: None,
        weight: 1,
        tags: std::collections::HashMap::new(),
        locality: None,
        path: None,
    }
}

/// Registry providers whose snapshots are deduplicated by dial identity in
/// `filter_discovered_targets`, and the mesh provider that deliberately is not.
const REGISTRY_DEDUP_PROVIDERS: &[&str] = &["consul", "kubernetes"];

#[test]
fn every_registry_provider_dedups_its_snapshot_by_dial_identity() {
    for &provider in REGISTRY_DEDUP_PROVIDERS {
        // The same endpoint spelled two ways: a canonical IPv6 form and its
        // expanded form. Both dial the same socket.
        let admitted = filter_discovered_targets(
            "parity",
            provider,
            vec![
                discovered_target("2001:db8::1", 8080),
                discovered_target("2001:0db8:0:0:0:0:0:1", 8080),
                discovered_target("2001:db8::1", 9090),
            ],
            BackendEgressPolicy::unrestricted(),
        );
        assert_eq!(
            admitted.len(),
            2,
            "{provider} must collapse duplicate dial identities before publication"
        );
        let identities: BTreeSet<(String, u16)> = admitted
            .iter()
            .map(|target| (target.host.clone(), target.port))
            .collect();
        assert_eq!(
            identities,
            BTreeSet::from([
                ("2001:db8::1".to_string(), 8080),
                ("2001:db8::1".to_string(), 9090),
            ]),
            "{provider} must keep one complete record per dial identity"
        );
    }
}

#[test]
fn dns_sd_dedups_in_its_own_adapter_and_the_registry_rule_names_its_providers() {
    // DNS-SD resolves duplicate priority tiers in its SRV adapter, so
    // `filter_discovered_targets` deliberately skips it. That exemption is only
    // safe while the adapter really does dedup — assert both halves, so a
    // fourth provider cannot be added to either side alone.
    let discovery = source("src/service_discovery/mod.rs");
    let filter = item_body(&discovery, "pub fn filter_discovered_targets(", "\n}\n");
    assert!(
        filter.contains(r#"if !matches!(provider_name, "consul" | "kubernetes") {"#),
        "the registry dedup allowlist must name exactly the providers this test exercises"
    );

    let dns_sd = source("src/service_discovery/dns_sd.rs");
    let adapter = item_body(&dns_sd, "pub(crate) fn targets_from_srv_records(", "\n}\n");
    assert!(
        adapter.contains("HashMap<(String, u16), usize>"),
        "the DNS-SD adapter must keep deduplicating on the `host:port` dial identity"
    );
}

// ---------------------------------------------------------------------------
// (g) The `pool_shard_amount` minimum lives in the shared helper
//
// #4785: one caller defended itself with a local `.max(2)` instead of fixing
// the helper, so every other caller kept the original bug and the workaround
// became evidence that someone had already hit it.
// ---------------------------------------------------------------------------

#[test]
fn the_shared_helper_clamps_every_shard_override_to_a_workable_minimum() {
    for override_value in [0usize, 1, 2, 3, 4, 7, 8, 100, 513, usize::MAX] {
        let shards = pool_shard_amount(override_value);
        assert!(
            shards >= 2,
            "pool_shard_amount({override_value}) = {shards}; DashMap rejects a single shard, so \
             the floor must live in the shared helper, not at a call site"
        );
        assert!(
            shards.is_power_of_two(),
            "pool_shard_amount({override_value}) = {shards} must be a power of two"
        );
    }
    assert_eq!(
        pool_shard_amount(1),
        2,
        "an explicit override of one must round up in the helper"
    );
}

#[test]
fn no_caller_carries_a_local_shard_count_workaround() {
    for (path, text) in production_sources() {
        for (index, line) in text.lines().enumerate() {
            let lowered = line.to_lowercase();
            let clamps_a_shard_local = lowered.contains("shard") && lowered.contains(".max(2)");
            let clamps_the_helper = line.contains("pool_shard_amount(") && line.contains(".max(");
            assert!(
                !clamps_a_shard_local && !clamps_the_helper,
                "{path}:{} clamps a shard count at the call site; correct \
                 `crate::util::sharding::pool_shard_amount` instead so one rule lives in one \
                 place (#4785): {line}",
                index + 1
            );
        }
    }
}

/// Issue #7207: the per-proxy passive-health maps are the one recorded
/// exception to the `pool_shard_amount` rule. Each proxy with a passive policy
/// owns a pair, so they take a small fixed shard count rather than the
/// gateway-wide hot-map sizing (or DashMap's `4 × cores` default).
#[test]
fn per_proxy_passive_health_maps_use_the_fixed_small_shard_count() {
    assert_eq!(
        ferrum_edge::health_check::PER_PROXY_PASSIVE_HEALTH_SHARD_AMOUNT,
        8,
        "the per-proxy passive-health shard count is the CLAUDE.md exception's value"
    );
    let health = source("src/health_check.rs");
    let fixed = "DashMap::with_shard_amount(PER_PROXY_PASSIVE_HEALTH_SHARD_AMOUNT)";
    for (owner, constructor_head, field) in [
        (
            "PassiveUnhealthyTargets",
            "impl PassiveUnhealthyTargets {\n    pub fn new() -> Self {",
            "map: ",
        ),
        (
            "ProxyHealthState",
            "impl ProxyHealthState {\n    fn new() -> Self {",
            "states: ",
        ),
    ] {
        let start = health
            .find(constructor_head)
            .unwrap_or_else(|| panic!("{owner}::new must exist in src/health_check.rs"));
        let body = &health[start..];
        let body = &body[..body.find("\n    }\n").unwrap_or(body.len())];
        assert!(
            body.contains(&format!("{field}{fixed}")),
            "{owner}::new must build its per-proxy map with {fixed} (#7207), got:\n{body}"
        );
        assert!(
            !body.contains("DashMap::new()"),
            "{owner}::new must not fall back to DashMap's per-core default shard count"
        );
    }
    let passive_default = health
        .find("impl Default for PassiveUnhealthyTargets")
        .map(|start| &health[start..])
        .and_then(|rest| rest.find("Self::new()").map(|end| &rest[..end]));
    assert!(
        passive_default.is_some_and(|text| !text.contains("DashMap")),
        "PassiveUnhealthyTargets::default must delegate to new() so it keeps the fixed shard count"
    );
}

#[test]
fn the_stream_throttle_shard_count_comes_from_the_shared_helper() {
    let throttle = source("src/plugins/tcp_connection_throttle.rs");
    assert!(
        throttle.contains("crate::util::sharding::pool_shard_amount(pool_shard_amount)"),
        "tcp_connection_throttle must size its map through the shared helper"
    );
    assert!(
        !throttle.contains(".max(2)"),
        "the local minimum workaround must stay deleted"
    );
}

// ---------------------------------------------------------------------------
// (h) The SVID generation segment matcher matches a DELIMITED segment
//
// #4768: the matcher assumed `|svidg=N` was terminal. The reqwest pool later
// appended an `|rcfg=…` suffix, which silently disabled rotation draining for
// that one pool family.
// ---------------------------------------------------------------------------

const SVID_GENERATION: u64 = 7;

fn svid_parity_proxy() -> Proxy {
    let mut proxy = serde_json::from_value::<Proxy>(json!({
        "id": "svid-parity",
        "namespace": "default",
        "hosts": [],
        "listen_path": "/parity",
        "backend_scheme": "https",
        "backend_host": "backend.example.com",
        "backend_port": 8443
    }))
    .expect("parity proxy must deserialize");
    proxy.resolved_tls.client_cert_path = Some("/var/run/ferrum/svid.pem".to_string());
    proxy.resolved_tls.client_key_path = Some("/var/run/ferrum/svid.key".to_string());
    proxy
}

fn svid_generation_pool() -> ConnectionPool {
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some("/var/run/ferrum/svid.pem".to_string()),
        gateway_svid_key_path: Some("/var/run/ferrum/svid.key".to_string()),
        ..Default::default()
    };
    ConnectionPool::new_with_svid_generation(
        PoolConfig::default(),
        env_config,
        DnsCache::new(DnsConfig::default()),
        None,
        Arc::new(Vec::new()),
        Arc::new(AtomicU64::new(SVID_GENERATION)),
    )
}

#[tokio::test]
async fn every_pool_family_key_is_drained_by_the_svid_generation_matcher() {
    let proxy = svid_parity_proxy();
    let global = PoolConfig::default();

    // The H3 static helper builds a key with no workload SVID in scope; its
    // layout is what matters here, so take the real key and substitute the
    // generation token the runtime path would have written.
    let h3_static = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        h3_static.ends_with("|svidg=static"),
        "the H3 pool key must end at the SVID generation field: {h3_static}"
    );
    let h3 = h3_static.replace("|svidg=static", &format!("|svidg={SVID_GENERATION}"));

    let reqwest = svid_generation_pool().pool_key_for_warmup(&proxy);
    assert!(
        reqwest.contains(&format!("|svidg={SVID_GENERATION}|rcfg=")),
        "the reqwest pool key must carry the client-behavior suffix AFTER the generation — the \
         exact shape that broke the matcher in #4768: {reqwest}"
    );

    // (family label, unsharded key, whether the family appends a `#shard`)
    let families: &[(&str, String, bool)] = &[
        ("reqwest", reqwest, false),
        (
            "direct H2",
            Http2ConnectionPool::pool_key_with_global(&proxy, Some(SVID_GENERATION), &global),
            true,
        ),
        (
            "native gRPC",
            GrpcConnectionPool::pool_key_with_global(&proxy, Some(SVID_GENERATION), &global),
            true,
        ),
        ("HTTP/3", h3, false),
    ];

    let matcher = SvidGenerationMatcher::new(SVID_GENERATION);
    for (label, key, sharded) in families {
        assert!(
            matcher.matches(key),
            "{label} pool key must be drained by the SVID generation matcher: {key}"
        );
        assert!(
            !SvidGenerationMatcher::new(70).matches(key),
            "{label}: generation 70 must not match generation 7 by numeric prefix: {key}"
        );

        // Order independence (issue #4792 proposal item 3): appending a future
        // field must not disable the matcher, which is exactly how the reqwest
        // family lost its drain.
        let extended = format!("{key}|future=1");
        assert!(
            matcher.matches(&extended),
            "{label}: appending a future pool-key field must not disable the drain: {extended}"
        );

        if *sharded {
            for shard in ["#0", "#12"] {
                let sharded_key = format!("{key}{shard}");
                assert!(
                    matcher.matches(&sharded_key),
                    "{label}: the sharded lookup key must still drain: {sharded_key}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The drain-epoch sample precedes the SVID generation read
//
// A pool key embeds `|svidg=<n>`. A generation drain (a withdrawn trust
// bundle, or an SVID rotation's forced drain after its configured window)
// runs after the generation has advanced, and bumps the pool's drain epoch.
// An acquisition that read the generation BEFORE sampling the epoch could
// straddle that drain, sample the new epoch, and publish a connection under
// the drained generation's key: no later request looks it up there, and it
// can hold a `maxConnections` slot the current generation needs.
//
// Siblings: the direct HTTP/2 and gRPC request paths, both pools' detached
// shard fills, `GenericPool::get_with` (the reqwest pool), every HTTP/3
// checkout (which also reads its TLS configuration before it enters the
// pool, so the sample precedes that read too) with the capability probe that
// warms the HTTP/3 pool, and the direct HTTP/1.1 checkout, whose lanes have
// an epoch of their own. The HBONE inner pool and the Unix-socket pool bind
// each lease to their own drain generation and are pinned by their own tests.
// ---------------------------------------------------------------------------

#[test]
fn every_generation_keyed_acquisition_samples_the_drain_epoch_first() {
    // (file, item signature, epoch sample, generation read)
    let sites: &[(&str, &str, &str, &str)] = &[
        (
            "src/proxy/http2_pool.rs",
            "    async fn get_sender_unprofiled(",
            "self.pool.drain_epoch()",
            "svid_generation_for_proxy(proxy)",
        ),
        (
            "src/proxy/grpc_proxy.rs",
            "    async fn get_sender_with_purpose_unprofiled(",
            "self.pool.drain_epoch()",
            "svid_generation_for_proxy(proxy)",
        ),
        (
            "src/proxy/http2_pool.rs",
            "    fn spawn_shard_fill(",
            "self.pool.drain_epoch()",
            "svid_generation_for_proxy(proxy) != svid_generation",
        ),
        (
            "src/proxy/grpc_proxy.rs",
            "    fn spawn_shard_fill(",
            "self.pool.drain_epoch()",
            "svid_generation_for_proxy(proxy) != svid_generation",
        ),
        (
            "src/pool/mod.rs",
            "    pub async fn get_with<",
            "self.drain_epoch()",
            "self.lookup_or_build_key(build_key)",
        ),
        (
            "src/proxy/http2_pool.rs",
            "    pub(crate) async fn checkout_h1_seamed<",
            "self.h1.drain_epoch()",
            "svid_generation_for_proxy(proxy)",
        ),
        // The capability probe reads the TLS configuration it hands to
        // `Http3ConnectionPool::warmup_connection`, so it takes the sample.
        (
            "src/proxy/mod.rs",
            "    async fn probe_backend_capabilities(",
            "self.h3_pool.drain_epoch()",
            ".get_tls_config_for_backend(&probe_proxy)",
        ),
    ];
    for (file, signature, sample, read) in sites {
        let text = source(file);
        let body = item_body(&text, signature, "\n    }\n");
        let sampled_at = body
            .find(sample)
            .unwrap_or_else(|| panic!("{file}: `{signature}` must sample the drain epoch"));
        let read_at = body
            .find(read)
            .unwrap_or_else(|| panic!("{file}: `{signature}` must read the SVID generation"));
        assert!(
            sampled_at < read_at,
            "{file}: `{signature}` must sample the drain epoch before it reads the SVID \
             generation, or a rotation between the two publishes under the retired key"
        );
    }
}

/// The method of `text` that contains byte offset `at`, from the end of the
/// method before it through its own closing brace. Methods sit at one level of
/// indentation, so each ends at the first `\n    }\n`.
fn enclosing_method(text: &str, at: usize) -> &str {
    const END: &str = "\n    }\n";
    let start = text[..at].rfind(END).map_or(0, |end| end + END.len());
    let end = text[at..]
        .find(END)
        .unwrap_or_else(|| panic!("the method at byte {at} must close at one level of indent"));
    &text[start..at + end + END.len()]
}

fn without_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The earliest of `needles` in `body`.
fn first_of(body: &str, needles: &[&str]) -> Option<usize> {
    needles.iter().filter_map(|needle| body.find(needle)).min()
}

/// Every HTTP/3 checkout reads the SVID generation its pool key carries AND
/// the backend TLS configuration before it reaches the pool's create path, so
/// it samples the drain epoch before both and hands the sample to the create.
///
/// The checkouts are discovered rather than listed: every pool method that
/// takes the caller's TLS configuration closure is one, so an entry point
/// added later is held to the same order without being added to a table.
#[test]
fn every_http3_checkout_samples_the_drain_epoch_before_its_generation_and_tls_reads() {
    const SAMPLE: &str = "let drain_epoch = self.drain_epoch();";
    const TLS_READ: &str = "tls_config_fn()";
    const TLS_PARAMETER: &str = "tls_config_fn: impl FnOnce() -> TlsFut,";
    const GENERATION_READS: [&str; 3] = [
        "self.svid_generation_for_proxy(proxy)",
        "self.pool_key_with_current_generation(",
        "self.pool_key_for_target_with_current_generation(",
    ];
    const CREATES: [&str; 4] = [
        ".create_or_get_proxy_sender(",
        ".create_or_get_target_sender(",
        ".create_or_get_proxy_sender_with_connect_deadline(",
        ".create_or_get_target_sender_with_connect_deadline(",
    ];

    let client = source("src/http3/client.rs");
    let checkouts: Vec<&str> = client
        .match_indices(TLS_PARAMETER)
        .map(|(at, _)| enclosing_method(&client, at))
        .collect();
    assert!(
        checkouts.len() >= 10,
        "expected the ten HTTP/3 pool checkouts, found {}",
        checkouts.len()
    );
    for body in checkouts {
        let name = body
            .split("async fn ")
            .nth(1)
            .and_then(|rest| rest.split(['<', '(']).next())
            .unwrap_or("an HTTP/3 checkout");
        let sampled_at = body
            .find(SAMPLE)
            .unwrap_or_else(|| panic!("`{name}` must sample the pool's drain epoch"));
        let generation_at = first_of(body, &GENERATION_READS)
            .unwrap_or_else(|| panic!("`{name}` must read the SVID generation for its pool key"));
        let tls_at = body
            .find(TLS_READ)
            .unwrap_or_else(|| panic!("`{name}` must read its TLS configuration"));
        assert!(
            sampled_at < generation_at,
            "`{name}` must sample the drain epoch before it reads the SVID generation"
        );
        assert!(
            sampled_at < tls_at,
            "`{name}` must sample the drain epoch before it reads its TLS configuration"
        );
        let compact = without_whitespace(body);
        let creates: usize = CREATES
            .iter()
            .map(|create| compact.matches(create).count())
            .sum();
        let sampled_creates: usize = CREATES
            .iter()
            .map(|create| {
                compact
                    .matches(&format!("{create}key,drain_epoch,"))
                    .count()
            })
            .sum();
        assert!(creates > 0, "`{name}` must reach the pool's create path");
        assert_eq!(
            creates, sampled_creates,
            "`{name}` must hand its drain-epoch sample to every create"
        );
    }

    // The probe's sample comes from its caller, which read the TLS
    // configuration (pinned in the table above); the generation is read here.
    let warmup = item_body(&client, "    pub async fn warmup_connection(", "\n    }\n");
    assert!(warmup.contains("drain_epoch: u64,"));
    let warmup = without_whitespace(warmup);
    let probe_creates = warmup.matches(".create_or_get_probe_sender(").count();
    assert!(
        probe_creates > 0,
        "`warmup_connection` must reach the pool through the probe create"
    );
    assert_eq!(
        probe_creates,
        warmup
            .matches(".create_or_get_probe_sender(primary_key,drain_epoch,")
            .count()
            + warmup
                .matches(".create_or_get_probe_sender(key,drain_epoch,")
                .count(),
        "every probe create must carry the caller's drain-epoch sample"
    );

    // One way into the shared pool: the create that takes a sample. A create
    // that sampled inside the pool would be late for every caller above.
    let production = without_cfg_test_items(&client);
    let pool_creates = production.matches(".create_or_get_existing_owned").count();
    assert!(
        pool_creates > 0,
        "the HTTP/3 pool must create through the shared pool's sampled entry point"
    );
    assert_eq!(
        pool_creates,
        production
            .matches(".create_or_get_existing_owned_sampled_as(key, drain_epoch, caller,")
            .count(),
        "the HTTP/3 pool must create only through the sampled entry point"
    );
}

/// A request that fails on a cached HTTP/3 connection evicts that connection
/// only for a connection-level failure, decided by ONE predicate
/// (`cached_h3_failure_evicts_connection`). A request-scoped failure (a fault
/// in the client's own upload, an authorization lifetime, a stream-credit
/// wait, a header section over the backend's limit) must leave the shared
/// connection pooled for the requests still using it.
///
/// Discovered like the drain-epoch table above: every pool method that takes
/// the caller's TLS configuration closure is a checkout. Each must either
/// route its cached failure through `evict_after_cached_failure` or keep each
/// direct `self.pool.invalidate(` behind a guard arm that returns when the
/// predicate says the connection stays.
#[test]
fn every_http3_cached_failure_evicts_only_through_the_connection_level_predicate() {
    const TLS_PARAMETER: &str = "tls_config_fn: impl FnOnce() -> TlsFut,";
    let client = source("src/http3/client.rs");
    let checkouts: Vec<&str> = client
        .match_indices(TLS_PARAMETER)
        .map(|(at, _)| enclosing_method(&client, at))
        .collect();
    assert!(
        checkouts.len() >= 10,
        "expected the ten HTTP/3 pool checkouts, found {}",
        checkouts.len()
    );
    for body in checkouts {
        let name = body
            .split("async fn ")
            .nth(1)
            .and_then(|rest| rest.split(['<', '(']).next())
            .unwrap_or("an HTTP/3 checkout");
        let compact = without_whitespace(body);
        assert!(
            !compact.contains("self.pool.invalidate("),
            "`{name}` must evict a failed cached connection by identity, never by key alone"
        );
        let evictions = compact.matches("self.evict_cached_connection(").count();
        let guards = compact
            .matches("if!cached_h3_failure_evicts_connection(")
            .count();
        let decided = compact.matches("self.evict_after_cached_failure(").count();
        assert!(
            evictions + decided > 0,
            "`{name}` must decide what a failed request on a cached connection evicts"
        );
        assert_eq!(
            evictions, guards,
            "`{name}`: every direct eviction after a cached failure must sit behind a \
             `cached_h3_failure_evicts_connection` guard arm"
        );
    }

    let decide = without_whitespace(item_body(
        &client,
        "    fn evict_after_cached_failure(",
        "\n    }\n",
    ));
    assert!(
        decide.contains("ifcached_h3_failure_evicts_connection(error,connection){")
            && decide.contains("self.evict_cached_connection(key,connection);"),
        "`evict_after_cached_failure` must evict only on the connection-level predicate"
    );
    let evict = without_whitespace(item_body(
        &client,
        "    fn evict_cached_connection(",
        "\n    }\n",
    ));
    assert!(
        evict.contains(".invalidate_if(key,|pooled|pooled.connection.stable_id()==failed)"),
        "an eviction must remove only the connection that failed, never its replacement"
    );
    let evicts = without_whitespace(item_body(
        &client,
        "fn cached_h3_failure_evicts_connection(",
        "\n}\n",
    ));
    assert!(
        evicts.contains("error.is_graceful_close()||error.is_connection_level_open_failure()"),
        "a pre-wire failure evicts only on positive evidence that the connection failed the open"
    );
    // A request-scoped cause wins over a connection that closed meanwhile:
    // the buffered and streaming-response callers reopen the request on
    // another connection whenever the predicate evicts.
    let request_scoped_first = evicts
        .find("ifcached_h3_failure_is_request_scoped(error){returnfalse;}")
        .expect("the eviction predicate must check the request-scoped causes");
    let closed = evicts
        .find("connection.close_reason().is_some()")
        .expect("a closed QUIC connection is connection-level evidence");
    assert!(
        request_scoped_first < closed,
        "the request-scoped check must run before the closed-connection check"
    );
    let predicate = item_body(&client, "fn cached_h3_failure_is_request_scoped(", "\n}\n");
    for request_scoped in [
        "error.client_request_fault().is_some()",
        "error.lifetime_expired()",
        "error.is_stream_credit_timeout()",
        "error.route_deadline_expiry().is_some()",
        "error.is_request_rejected_by_backend()",
        "H3RequestStreamOpenFailure::HeaderSectionTooLarge",
        "H3RequestStreamOpenFailure::StreamTerminatedByBackend",
    ] {
        assert!(
            predicate.contains(request_scoped),
            "`{request_scoped}` must stay a request-scoped failure that keeps the connection"
        );
    }
}

/// The direct HTTP/1.1 lane map carries the same fence in its own terms: a
/// drain bumps the lane epoch before it retires a lane, and a checkout whose
/// sample predates a drain is not given a lane in the map.
#[test]
fn the_direct_http1_lane_map_fences_a_checkout_that_straddles_a_drain() {
    let pool = source("src/proxy/http2_pool.rs");

    // The checkout: sample, then the generation, then the seam the
    // integration tests drain through, then the lane lookup with the sample.
    let checkout = item_body(
        &pool,
        "    pub(crate) async fn checkout_h1_seamed<",
        "\n    }\n",
    );
    let order = [
        "self.h1.drain_epoch()",
        "svid_generation_for_proxy(proxy)",
        "before_lane_lookup();",
        "self.h1.lane_for_key(&buf, drain_epoch)",
    ];
    let mut previous = 0;
    for step in order {
        let at = checkout
            .find(step)
            .unwrap_or_else(|| panic!("`checkout_h1_seamed` must contain `{step}`"));
        assert!(
            previous <= at,
            "`checkout_h1_seamed` must run `{step}` in order: sample, generation, seam, lookup"
        );
        previous = at;
    }
    let entry = item_body(&pool, "    pub fn checkout_h1(", "\n    }\n");
    assert!(
        entry.contains("self.checkout_h1_seamed(proxy, tls, connect_timeout, fresh, || {})"),
        "production checkout must be the seamed body with a hook that does nothing"
    );

    let lanes = pool
        .split("\nimpl Http1Lanes {")
        .nth(1)
        .expect("Http1Lanes impl");
    let lookup = item_body(lanes, "    fn lane_for_key(", "\n    }\n");
    let checked_at = lookup
        .find("self.drain_epoch.load(Ordering::Acquire) != drain_epoch")
        .expect("a lane insert must compare the epoch with the checkout's sample");
    let inserted_at = lookup
        .find("vacant.insert(")
        .expect("lane_for_key must insert a missing lane");
    assert!(
        checked_at < inserted_at,
        "the epoch must be compared, under the shard lock, before a lane is inserted"
    );
    let lookup = without_whitespace(lookup);
    assert!(
        lookup.contains("retired:AtomicBool::new(fenced)")
            && lookup.contains("if!fenced{vacant.insert(Arc::clone(&lane));}"),
        "a fenced checkout's lane must be retired from birth and must not enter the map"
    );
    for drain in ["    fn clear(&self) {", "    fn retain_keys("] {
        let body = item_body(lanes, drain, "\n    }\n");
        let bumped_at = body
            .find("self.drain_epoch.fetch_add(1, Ordering::AcqRel)")
            .unwrap_or_else(|| panic!("`{drain}` must bump the lane map's drain epoch"));
        let retired_at = body
            .find("self.lanes.retain(")
            .unwrap_or_else(|| panic!("`{drain}` must retire lanes"));
        assert!(
            bumped_at < retired_at,
            "`{drain}` must bump the epoch before its removal pass"
        );
    }
}

// ---------------------------------------------------------------------------
// Declared response Content-Length ceiling skips bodyless replies (issue #5116)
//
// A representation Content-Length on HEAD / 1xx / 204 / 205 / 304 is not a
// transferable-body size. The shared helper is the single predicate; a sibling
// that compares a parsed Content-Length against the response ceiling without
// going through it reintroduces the 502.
// ---------------------------------------------------------------------------

#[test]
fn response_content_length_ceiling_skips_bodyless_semantics_on_every_path() {
    let proxy = source("src/proxy/mod.rs");
    let helper = item_body(
        &proxy,
        "pub(crate) fn declared_response_length_exceeds_limit(",
        "\n}",
    );
    assert!(
        helper.contains("synthetic_response_omits_body(method, status)"),
        "the shared declared-length ceiling must skip HEAD/1xx/204/205/304"
    );

    for relative in [
        "src/proxy/mod.rs",
        "src/http3/server.rs",
        "src/http3/cross_protocol.rs",
    ] {
        assert!(
            source(relative).contains("declared_response_length_exceeds_limit("),
            "{relative} must run the shared declared-length ceiling"
        );
    }

    for (path, text) in production_sources() {
        assert!(
            !text.contains(
                "&& let Some(len) = content_length\n                && len > effective_max_response_body_size_bytes"
            ),
            "{path} compared a parsed Content-Length against the response ceiling \
             without the bodyless-aware helper"
        );
        assert!(
            !text.contains(
                "&& let Some(len) = content_length\n        && len > effective_max_response_body_size_bytes"
            ),
            "{path} compared a parsed Content-Length against the response ceiling \
             without the bodyless-aware helper"
        );
        assert!(
            !text.contains(
                "content_length.is_some_and(|len| len > effective_max_response_body_size_bytes as u64)"
            ),
            "{path} compared a parsed Content-Length against the response ceiling \
             without the bodyless-aware helper"
        );
    }
}

// ---------------------------------------------------------------------------
// Docker-backed fixtures publish pinned, non-ephemeral host ports (issue #5488)
//
// Siblings: the service-integration fixtures (Consul, OpenLDAP, Redpanda,
// MySQL, ClickHouse, Hydra — issue #3999) and the secret-backend fixtures
// (Vault dev server, LocalStack). Docker auto-assignment draws the published
// port from the host's ephemeral source-port range, so a mapping can collide
// with the test process's own outbound sockets, and a port released by one
// case's container is immediately reusable by the next case in the same
// process. Both fixture families must allocate through `common/host_ports.rs`
// and map the port explicitly instead of reading back what Docker chose.
// ---------------------------------------------------------------------------

/// Every fixture module that starts a container publishing a host port.
const CONTAINER_FIXTURE_SOURCES: [&str; 3] = [
    "tests/service_integration/common/containers.rs",
    "tests/service_integration/common/hydra.rs",
    "tests/secrets_functional/common/containers.rs",
];

#[test]
fn docker_fixtures_pin_host_ports_outside_the_ephemeral_range() {
    for relative in CONTAINER_FIXTURE_SOURCES {
        let text = source(relative);
        assert!(
            text.contains("allocate_host_port") && text.contains("retry_on_host_port_collision"),
            "{relative} must take its host ports from common/host_ports.rs and retry only \
             genuine bind collisions"
        );
        assert!(
            !text.contains("get_host_port_ipv4"),
            "{relative} must not read back a Docker-assigned host port; map it explicitly"
        );
        let images = text.matches("GenericImage::new(").count();
        let mapped = text.matches(".with_mapped_port(").count();
        assert!(
            images > 0 && mapped >= images,
            "{relative}: every started image must publish an explicitly mapped host port \
             ({images} images, {mapped} mappings)"
        );
    }
}

// ---------------------------------------------------------------------------
// Docker-backed fixtures retry transient image pulls through one helper
//
// Siblings: the service-integration fixtures (Consul, OpenLDAP, Redpanda,
// Hydra, MySQL, ClickHouse, SQL TLS) and the secret-backend fixtures (Vault
// dev server, LocalStack). A transient Docker Hub fault (a truncated layer,
// main CI run 36370971003) hard-fails CI unless the start is retried, so every
// container `start()` must go through the shared, bounded
// `common/container_retry.rs::start_within_deadline` rather than a private
// loop or no retry at all.
// ---------------------------------------------------------------------------

/// Every source that starts a testcontainers image.
const CONTAINER_START_SOURCES: [&str; 8] = [
    "tests/service_integration/common/containers.rs",
    "tests/service_integration/common/hydra.rs",
    "tests/service_integration/clickhouse.rs",
    "tests/service_integration/db_tls.rs",
    "tests/service_integration/mysql.rs",
    "tests/service_integration/forward_migrations_sqlite_postgres_mysql.rs",
    "tests/service_integration/admin_list_queries_sqlite_postgres_mysql.rs",
    "tests/secrets_functional/common/containers.rs",
];

#[test]
fn docker_fixtures_start_through_the_shared_image_pull_retry() {
    for relative in CONTAINER_START_SOURCES {
        let text = source(relative);
        let starts = text.matches(".start()").count();
        let retried = text.matches("start_within_deadline(").count();
        assert!(
            starts > 0 && retried == starts,
            "{relative}: every container start must go through the shared \
             `start_within_deadline` image-pull retry ({starts} starts, {retried} retried)"
        );
    }
    let secrets_common = source("tests/secrets_functional/common/mod.rs");
    assert!(
        secrets_common.contains("\"../../service_integration/common/container_retry.rs\""),
        "the secrets fixtures must include the shared container_retry module, not a copy"
    );
}

// ---------------------------------------------------------------------------
// Object-valued admin admission fields reject positional sequences
// ---------------------------------------------------------------------------
//
// Invariant: a field documented as an object must not accept a JSON array.
// serde's derived struct visitors implement `visit_seq`, so an array is
// silently read as a *positional* construction — every element fills the next
// declared field and a short array leaves the rest at their `#[serde(default)]`
// values. `[]` therefore became a fully default-constructed object. That is the
// same root cause as the `POST /restore` envelope accepting `[]` and committing
// a destructive empty restore (issue #5538); the nested resource fields listed
// in that issue (`circuit_breaker`, `retry`, `health_checks`,
// `hash_on_cookie_config`) are its siblings, and the remaining object-valued
// optional fields on the same three admin resource structs carry it too.
//
// Siblings: `Proxy::{circuit_breaker, retry, stream_match}`,
// `Upstream::{hash_on_cookie_config, health_checks, service_discovery,
// locality_lb_setting}`, and `PluginConfig::trigger`. The envelope boundaries
// themselves (`POST /restore`, `POST /batch`, and the generic admin resource
// write path) go through `util::json_object::from_json_object_slice`, which is
// asserted structurally below.

/// `(struct, field, one valid object value)` for every field whose
/// deserialization must reject a sequence.
const OBJECT_ONLY_RESOURCE_FIELDS: [(&str, &str, &str); 8] = [
    ("Proxy", "circuit_breaker", "{}"),
    ("Proxy", "retry", "{}"),
    ("Proxy", "stream_match", "{}"),
    ("Upstream", "hash_on_cookie_config", "{}"),
    ("Upstream", "health_checks", "{}"),
    ("Upstream", "service_discovery", r#"{"provider":"dns_sd"}"#),
    ("Upstream", "locality_lb_setting", "{}"),
    (
        "PluginConfig",
        "trigger",
        r#"{"when":{"match":{"method":["GET"]}}}"#,
    ),
];

/// Minimal valid body for each resource struct the table covers.
fn object_only_resource_base(resource: &str) -> serde_json::Value {
    match resource {
        "Proxy" => json!({
            "id": "object-only",
            "listen_path": "/object-only",
            "backend_host": "127.0.0.1",
            "backend_port": 8080,
        }),
        "Upstream" => json!({"id": "object-only", "name": "object-only", "targets": []}),
        "PluginConfig" => json!({
            "id": "object-only",
            "plugin_name": "cors",
            "scope": "global",
        }),
        other => panic!("unmapped resource struct {other}"),
    }
}

/// Deserialize `body` as the named resource struct, reporting only success.
fn object_only_resource_accepts(resource: &str, body: &serde_json::Value) -> bool {
    match resource {
        "Proxy" => {
            serde_json::from_value::<ferrum_edge::config::types::Proxy>(body.clone()).is_ok()
        }
        "Upstream" => {
            serde_json::from_value::<ferrum_edge::config::types::Upstream>(body.clone()).is_ok()
        }
        "PluginConfig" => {
            serde_json::from_value::<ferrum_edge::config::types::PluginConfig>(body.clone()).is_ok()
        }
        other => panic!("unmapped resource struct {other}"),
    }
}

#[test]
fn object_valued_resource_fields_reject_sequences_and_keep_null() {
    for (resource, field, valid_object) in OBJECT_ONLY_RESOURCE_FIELDS {
        let mut sequence = object_only_resource_base(resource);
        sequence[field] = json!([]);
        assert!(
            !object_only_resource_accepts(resource, &sequence),
            "{resource}.{field} must reject an array instead of default-constructing an object"
        );

        let mut nonempty_sequence = object_only_resource_base(resource);
        nonempty_sequence[field] = json!([1, 2, 3]);
        assert!(
            !object_only_resource_accepts(resource, &nonempty_sequence),
            "{resource}.{field} must reject a positional sequence"
        );

        let mut scalar = object_only_resource_base(resource);
        scalar[field] = json!("not-an-object");
        assert!(
            !object_only_resource_accepts(resource, &scalar),
            "{resource}.{field} must reject a scalar"
        );

        // The documented forms still work: absent, explicit null, and a valid
        // object value.
        let absent = object_only_resource_base(resource);
        assert!(
            object_only_resource_accepts(resource, &absent),
            "{resource} must still deserialize with {field} absent"
        );
        let mut null = object_only_resource_base(resource);
        null[field] = serde_json::Value::Null;
        assert!(
            object_only_resource_accepts(resource, &null),
            "{resource}.{field} must still accept an explicit null"
        );
        let mut object = object_only_resource_base(resource);
        object[field] = serde_json::from_str(valid_object)
            .unwrap_or_else(|error| panic!("{resource}.{field} sample parses: {error}"));
        assert!(
            object_only_resource_accepts(resource, &object),
            "{resource}.{field} must still accept an object"
        );
    }
}

/// Fields on the admin resource structs that the table above does not list but
/// that would silently accept a positional sequence.
///
/// Structural, so a newly added object-valued optional field fails the build
/// rather than shipping the gap. A field is a candidate when its type is a
/// plain (non-generic) struct declared in `config/types.rs`, or one of the
/// out-of-module struct types those resources embed. `#[serde(skip)]` fields
/// are derived state that never crosses the wire.
#[test]
fn every_object_valued_admin_resource_field_carries_the_guard() {
    let types = source("src/config/types.rs");

    let mut struct_names: BTreeSet<&str> = types
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub struct "))
        .map(|rest| {
            rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("")
        })
        .filter(|name| !name.is_empty())
        .collect();
    // Struct-typed fields whose definition lives outside `config/types.rs`.
    struct_names.insert("PluginTrigger");
    struct_names.insert("StreamMatchCriteria");

    for resource in ["Proxy", "Upstream", "PluginConfig"] {
        let header = format!("pub struct {resource} {{");
        let start = types
            .find(&header)
            .unwrap_or_else(|| panic!("{resource} must be declared in config/types.rs"));
        let body = &types[start..];
        let end = body
            .find("\n}\n")
            .unwrap_or_else(|| panic!("{resource} declaration must terminate"));
        let body = &body[..end];

        // Attributes accumulate until the field they decorate.
        let mut attributes = String::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("///") || trimmed.starts_with("//") || trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') || (!attributes.is_empty() && !trimmed.contains("pub ")) {
                attributes.push_str(trimmed);
                continue;
            }
            let Some(declaration) = trimmed.strip_prefix("pub ") else {
                attributes.clear();
                continue;
            };
            let Some((field, type_text)) = declaration.split_once(": ") else {
                attributes.clear();
                continue;
            };
            let type_text = type_text.trim_end_matches(',');
            let is_candidate = type_text
                .strip_prefix("Option<")
                .and_then(|inner| inner.strip_suffix('>'))
                .filter(|inner| !inner.contains('<'))
                .map(|inner| inner.rsplit("::").next().unwrap_or(inner))
                .is_some_and(|inner| struct_names.contains(inner));
            if is_candidate && !attributes.contains("skip)") && !attributes.contains("skip,") {
                assert!(
                    attributes.contains("json_object::deserialize_optional_object"),
                    "{resource}.{field} is object-valued and must use \
                     `util::json_object::deserialize_optional_object`, or a JSON array \
                     silently default-constructs it (issue #5538). Add it to \
                     OBJECT_ONLY_RESOURCE_FIELDS as well."
                );
                assert!(
                    OBJECT_ONLY_RESOURCE_FIELDS
                        .iter()
                        .any(
                            |(table_resource, table_field, _)| *table_resource == resource
                                && *table_field == field
                        ),
                    "{resource}.{field} carries the object-only guard but is missing from \
                     OBJECT_ONLY_RESOURCE_FIELDS"
                );
            }
            attributes.clear();
        }
    }
}

/// The typed admin body boundaries all parse through the object-only helper.
#[test]
fn admin_typed_body_boundaries_require_a_json_object_envelope() {
    for (relative, context) in [
        ("src/admin/mod.rs", "POST /restore and POST /batch"),
        ("src/admin/crud.rs", "the generic admin resource write path"),
    ] {
        let text = source(relative);
        assert!(
            text.contains("json_object::from_json_object_slice"),
            "{relative} ({context}) must parse typed request bodies through \
             `util::json_object::from_json_object_slice` so a JSON array cannot be read as a \
             positionally/defaults-constructed value (issue #5538)"
        );
    }
}

// The original three-resource check above remains the regression table for
// #5538. This source inventory scans ALL Rust files recursively under src/ for
// derived Deserialize structs/enums, including private wire and persisted types.
// It covers named struct fields (direct, Option, Box), Vec<Struct> and
// Option<Vec<Struct>> elements, and newtype enum variants carrying a named
// struct. Named fields inside enum struct variants are also checked; the
// variant payload itself is NOT guarded by that field check. Enum elements,
// map values, tuples, aliases, arbitrary wrapper nesting, hand-written
// deserializers and raw serde_json::Value boundaries are not discovered here.
// Separate behavioral/boundary tests cover the raw-Value sites changed here.
// Skipped runtime fields are not JSON inputs. Scalar identity parsers and
// field-specific exceptions below must justify why they remain outside this
// admission change. File-backed records are inputs, even when Ferrum wrote them.

/// Field-specific exceptions, never a blanket exception for a config type.
/// These identify internal records, response-only types, remote responses, and
/// non-collection Kubernetes envelopes outside admin/config admission. An
/// exception is a scope decision, not proof that a deserializer rejects arrays.
/// Custom scalar identity types are checked separately against their parser.
const OBJECT_ADMISSION_EXCEPTIONS: &[(&str, &str, &str, &str)] = &[
    (
        "src/modes/mesh/config.rs",
        "MeshEgressUdpDestination",
        "dial_endpoints",
        "Runtime-only allowlist; MeshConfig.egress_udp_destinations is serde(skip).",
    ),
    (
        "src/modes/mesh/federation.rs",
        "NativeFederationBundle",
        "jwt_authorities",
        "Remote federation response, like JwksResponse.keys; not local trust configuration.",
    ),
    (
        "src/modes/mesh/federation.rs",
        "SpiffeJwksDocument",
        "keys",
        "Remote SPIFFE JWKS response, like JwksResponse.keys; not local trust configuration.",
    ),
    (
        "src/modes/mesh/federation.rs",
        "FederationDocument",
        "Native",
        "Remote federation envelope; same scope as NativeFederationBundle.jwt_authorities.",
    ),
    (
        "src/modes/mesh/federation.rs",
        "FederationDocument",
        "SpiffeJwks",
        "Remote SPIFFE JWKS response envelope; same scope as SpiffeJwksDocument.keys.",
    ),
    (
        "src/tls/acme.rs",
        "AcmeOrderRecord",
        "http01_challenges",
        "Persisted CA-order state, read from Ferrum's ACME store; not admin request configuration.",
    ),
    (
        "src/tls/acme.rs",
        "AcmeOrderRecord",
        "tls_alpn01_challenges",
        "Persisted CA-order state, read from Ferrum's ACME store; not admin request configuration.",
    ),
    (
        "src/tls/acme.rs",
        "AcmeOrderRecord",
        "dns01_challenges",
        "Persisted CA-order state, read from Ferrum's ACME store; not admin request configuration.",
    ),
    (
        "src/tls/acme.rs",
        "AcmeOrderRecord",
        "finalization",
        "Persisted generated key/CSR state in the ACME store; not admin request configuration.",
    ),
    (
        "src/tls/events.rs",
        "TlsSourceEvent",
        "sources",
        "Persisted rotation diagnostics, read from Ferrum's event log; not configuration.",
    ),
    (
        "src/tls/events.rs",
        "TlsEventLogFile",
        "events",
        "Persisted rotation diagnostics, read from Ferrum's event log; not configuration.",
    ),
    (
        "src/config_sources/k8s/mod.rs",
        "K8sObject",
        "metadata",
        "Kubernetes API object metadata; a non-collection input outside admin JSON admission.",
    ),
    (
        "src/modes/injector.rs",
        "AdmissionReview",
        "request",
        "Kubernetes webhook request envelope; a non-collection input outside admin JSON admission.",
    ),
    (
        "src/modes/injector.rs",
        "AdmissionRequest",
        "kind",
        "Kubernetes webhook kind metadata; a non-collection input outside admin JSON admission.",
    ),
    (
        "src/modes/injector.rs",
        "AdmissionRequest",
        "resource",
        "Kubernetes webhook resource metadata; non-collection input outside admin JSON admission.",
    ),
    (
        "src/proxy/udp_placement_migration.rs",
        "NodeAttestation",
        "node",
        "Node-local persisted preflight proof; not an admin or mesh configuration document.",
    ),
    (
        "src/proxy/udp_placement_migration.rs",
        "PendingMigration",
        "transition",
        "Node-local persisted placement lifecycle state; not admin or mesh configuration.",
    ),
    (
        "src/proxy/udp_placement_migration.rs",
        "DurablePlacementState",
        "pending",
        "Node-local persisted placement lifecycle state; not admin or mesh configuration.",
    ),
    (
        "src/proxy/udp_placement_migration.rs",
        "DurablePlacementState",
        "completed",
        "Node-local persisted placement lifecycle state; not admin or mesh configuration.",
    ),
    (
        "src/proxy/udp_placement_migration.rs",
        "DurablePlacementState",
        "incarnation",
        "Node-local persisted node-incarnation binding; not admin or mesh configuration.",
    ),
    (
        "src/admin/mesh_remote_clusters.rs",
        "MeshRemoteClustersResponse",
        "discovered",
        "Response-only diagnostics; no admin request deserializes this type.",
    ),
    (
        "src/admin/mesh_remote_clusters.rs",
        "MeshRemoteClustersResponse",
        "configured",
        "Response-only diagnostics; no admin request deserializes this type.",
    ),
    (
        "src/plugins/utils/jwks_store.rs",
        "JwksResponse",
        "keys",
        "Remote JWKS response, not plugin configuration or a gateway trust bundle.",
    ),
    (
        "src/admin/audit_spool.rs",
        "SpooledAuditRecord",
        "event",
        "Private audit spool record, read from the gateway's own spool, not an admin body.",
    ),
    (
        "src/plugins/request_deduplication.rs",
        "SerializableCachedResponse",
        "response_policy",
        "Private cached response provenance, not plugin configuration.",
    ),
    (
        "src/plugins/request_deduplication.rs",
        "SerializableDedupRecord",
        "replay",
        "Private Redis deduplication record, not plugin configuration.",
    ),
];

/// Baseline field keys make a discovery regression actionable even if newly
/// discovered fields keep the total count above its floor. Discovery still
/// checks additions without requiring them to be listed here first.
const EXPECTED_OBJECT_ADMISSION_FIELDS: &[&str] = &[
    "src/admin/api_specs/external_refs.rs:ExternalRefSnapshot.documents",
    "src/admin/backup.rs:ApiSpecsBackupSection.items",
    "src/admin/backup.rs:BatchCreateRequest._gateway_trust_bundles",
    "src/admin/backup.rs:BatchCreateRequest.consumers",
    "src/admin/backup.rs:BatchCreateRequest.plugin_configs",
    "src/admin/backup.rs:BatchCreateRequest.proxies",
    "src/admin/backup.rs:BatchCreateRequest.upstreams",
    "src/admin/backup.rs:RestorePayload.consumers",
    "src/admin/backup.rs:RestorePayload.gateway_trust_bundles",
    "src/admin/backup.rs:RestorePayload.plugin_configs",
    "src/admin/backup.rs:RestorePayload.proxies",
    "src/admin/backup.rs:RestorePayload.upstreams",
    "src/cni/ownership.rs:DurableCniOwnershipDocument.attachments",
    "src/cni/ownership.rs:DurableCniOwnershipRecord.cleanup",
    "src/cni/rpc.rs:WireRequest.valid_attachments",
    "src/cni/spec.rs:CniNetConfig.ferrum",
    "src/cni/spec.rs:CniNetConfig.valid_attachments",
    "src/config/db_backend.rs:IncrementalResult.added_or_modified_consumers",
    "src/config/db_backend.rs:IncrementalResult.added_or_modified_plugin_configs",
    "src/config/db_backend.rs:IncrementalResult.added_or_modified_proxies",
    "src/config/db_backend.rs:IncrementalResult.added_or_modified_upstreams",
    "src/config/db_backend.rs:IncrementalResult.removed_consumer_ids",
    "src/config/db_backend.rs:IncrementalResult.removed_plugin_config_ids",
    "src/config/db_backend.rs:IncrementalResult.removed_proxy_ids",
    "src/config/db_backend.rs:IncrementalResult.removed_upstream_ids",
    "src/config/plugin_trigger.rs:PluginTriggerNode.all",
    "src/config/plugin_trigger.rs:PluginTriggerNode.any",
    "src/config/types.rs:GatewayConfig.consumers",
    "src/config/types.rs:GatewayConfig.frontend_tls_certificate_sources",
    "src/config/types.rs:GatewayConfig.plugin_configs",
    "src/config/types.rs:GatewayConfig.proxies",
    "src/config/types.rs:GatewayConfig.upstreams",
    "src/config/types.rs:Proxy.plugins",
    "src/config/types.rs:Upstream.subsets",
    "src/config/types.rs:Upstream.targets",
    "src/config/types.rs:UpstreamLocalityLbSetting.distribute",
    "src/config/types.rs:UpstreamLocalityLbSetting.failover",
    "src/grpc/cp_trust.rs:TrustBundleDocument.keys",
    "src/modes/mesh/app_probe.rs:AppProbeHttpGet.http_headers",
    "src/modes/mesh/app_probe.rs:AppProbeSpec.grpc",
    "src/modes/mesh/app_probe.rs:AppProbeSpec.http_get",
    "src/modes/mesh/app_probe.rs:AppProbeSpec.tcp_socket",
    "src/modes/mesh/config.rs:MeshConfig.destination_rules",
    "src/modes/mesh/config.rs:MeshConfig.ext_authz_providers",
    "src/modes/mesh/config.rs:MeshConfig.extension_configs",
    "src/modes/mesh/config.rs:MeshConfig.mesh_policies",
    "src/modes/mesh/config.rs:MeshConfig.peer_authentications",
    "src/modes/mesh/config.rs:MeshConfig.proxy_configs",
    "src/modes/mesh/config.rs:MeshConfig.request_authentications",
    "src/modes/mesh/config.rs:MeshConfig.service_entries",
    "src/modes/mesh/config.rs:MeshConfig.services",
    "src/modes/mesh/config.rs:MeshConfig.sidecars",
    "src/modes/mesh/config.rs:MeshConfig.telemetry_resources",
    "src/modes/mesh/config.rs:MeshConfig.virtual_service_cors_policies",
    "src/modes/mesh/config.rs:MeshConfig.waypoint_bindings",
    "src/modes/mesh/config.rs:MeshConfig.workloads",
    "src/modes/mesh/config.rs:MeshDestinationRule.subsets",
    "src/modes/mesh/config.rs:MeshExtAuthzProvider.include_additional_headers_in_check",
    "src/modes/mesh/config.rs:MeshJwtRule.from_headers",
    "src/modes/mesh/config.rs:MeshJwtRule.output_claim_to_headers",
    "src/modes/mesh/config.rs:MeshLocalityLbSetting.distribute",
    "src/modes/mesh/config.rs:MeshLocalityLbSetting.failover",
    "src/modes/mesh/config.rs:MeshMetricsConfig.tag_overrides",
    "src/modes/mesh/config.rs:MeshPolicy.rules",
    "src/modes/mesh/config.rs:MeshRequestAuthentication.jwt_rules",
    "src/modes/mesh/config.rs:MeshRule.from",
    "src/modes/mesh/config.rs:MeshRule.to",
    "src/modes/mesh/config.rs:MeshRule.when",
    "src/modes/mesh/config.rs:MeshService.ports",
    "src/modes/mesh/config.rs:MeshService.workloads",
    "src/modes/mesh/config.rs:MeshSidecar.egress",
    "src/modes/mesh/config.rs:MeshSidecar.ingress",
    "src/modes/mesh/config.rs:MeshWaypointBinding.services",
    "src/modes/mesh/config.rs:MultiClusterConfig.east_west_gateways",
    "src/modes/mesh/config.rs:MultiClusterConfig.remote_clusters",
    "src/modes/mesh/config.rs:ServiceEntry.endpoints",
    "src/modes/mesh/config.rs:ServiceEntry.ports",
    "src/modes/mesh/config.rs:TrustBundle.jwt_authorities",
    "src/modes/mesh/config.rs:TrustBundleSet.federated",
    "src/modes/mesh/config.rs:Workload.ports",
    "src/modes/mesh/slice.rs:MeshEgressScopeSnapshot.destination_rules",
    "src/modes/mesh/slice.rs:MeshEgressScopeSnapshot.service_entries",
    "src/modes/mesh/slice.rs:MeshEgressScopeSnapshot.services",
    "src/modes/mesh/slice.rs:MeshSlice.ambient_udp_source_workloads",
    "src/modes/mesh/slice.rs:MeshSlice.destination_rules",
    "src/modes/mesh/slice.rs:MeshSlice.ext_authz_providers",
    "src/modes/mesh/slice.rs:MeshSlice.extension_configs",
    "src/modes/mesh/slice.rs:MeshSlice.local_inbound_services",
    "src/modes/mesh/slice.rs:MeshSlice.local_inbound_workloads",
    "src/modes/mesh/slice.rs:MeshSlice.local_ingress_listeners",
    "src/modes/mesh/slice.rs:MeshSlice.mesh_policies",
    "src/modes/mesh/slice.rs:MeshSlice.node_waypoint_assertors",
    "src/modes/mesh/slice.rs:MeshSlice.node_waypoint_capture_destinations",
    "src/modes/mesh/slice.rs:MeshSlice.node_waypoint_capture_mesh_policies",
    "src/modes/mesh/slice.rs:MeshSlice.node_waypoint_capture_peer_authentications",
    "src/modes/mesh/slice.rs:MeshSlice.peer_authentications",
    "src/modes/mesh/slice.rs:MeshSlice.proxy_configs",
    "src/modes/mesh/slice.rs:MeshSlice.request_authentications",
    "src/modes/mesh/slice.rs:MeshSlice.service_entries",
    "src/modes/mesh/slice.rs:MeshSlice.service_waypoint_bound_services",
    "src/modes/mesh/slice.rs:MeshSlice.services",
    "src/modes/mesh/slice.rs:MeshSlice.telemetry_resources",
    "src/modes/mesh/slice.rs:MeshSlice.virtual_service_cors_policies",
    "src/modes/mesh/slice.rs:MeshSlice.workloads",
    "src/plugins/mesh/authz.rs:NodeWaypointRouteUpstreamConfig.targets",
    "src/plugins/mesh_route_dispatch.rs:MeshRouteDispatchConfig.rules",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.request_transform",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.response_transform",
    "src/proxy/stream_match.rs:StreamMatchCriteria.arms",
    "src/admin/backup.rs:RestorePayload.api_specs",
    "src/config/gateway_trust.rs:GatewayTrustBundleRecord.bundle",
    "src/config/plugin_trigger.rs:PluginTrigger.when",
    "src/config/plugin_trigger.rs:PluginTriggerFieldMatch.value",
    "src/config/plugin_trigger.rs:PluginTriggerIdentityMatch.value",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.consumer",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.cookie",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.external_identity",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.header",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.host",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.path",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.query",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.sni",
    "src/config/plugin_trigger.rs:PluginTriggerMatch.spiffe_id",
    "src/config/plugin_trigger.rs:PluginTriggerNode.match_",
    "src/config/plugin_trigger.rs:PluginTriggerNode.not",
    "src/config/types.rs:GatewayConfig.mesh",
    "src/config/types.rs:GatewayConfig.trust_bundles",
    "src/config/types.rs:HealthCheckConfig.active",
    "src/config/types.rs:HealthCheckConfig.passive",
    "src/config/types.rs:PluginConfig.trigger",
    "src/config/types.rs:PluginConfigWire.trigger",
    "src/config/types.rs:Proxy.circuit_breaker",
    "src/config/types.rs:Proxy.retry",
    "src/config/types.rs:Proxy.stream_match",
    "src/config/types.rs:ServiceDiscoveryConfig.consul",
    "src/config/types.rs:ServiceDiscoveryConfig.dns_sd",
    "src/config/types.rs:ServiceDiscoveryConfig.kubernetes",
    "src/config/types.rs:ServiceDiscoveryConfig.mesh",
    "src/config/types.rs:SubsetDefinition.traffic_policy",
    "src/config/types.rs:SubsetTrafficPolicy.passive_health_check",
    "src/config/types.rs:SubsetTrafficPolicy.tls",
    "src/config/types.rs:Upstream.hash_on_cookie_config",
    "src/config/types.rs:Upstream.health_checks",
    "src/config/types.rs:Upstream.locality_lb_setting",
    "src/config/types.rs:Upstream.service_discovery",
    "src/config/types.rs:UpstreamPortOverride.locality_lb_setting",
    "src/config/types.rs:UpstreamPortOverride.passive_health_check",
    "src/config/types.rs:UpstreamPortOverride.tcp_keepalive",
    "src/config/types.rs:UpstreamPortOverride.tls",
    "src/modes/mesh/config.rs:MeshAccessLoggingConfig.filter",
    "src/modes/mesh/config.rs:MeshConfig.multi_cluster",
    "src/modes/mesh/config.rs:MeshConfig.trust_bundles",
    "src/modes/mesh/config.rs:MeshDestinationRule.traffic_policy",
    "src/modes/mesh/config.rs:MeshExtAuthzProvider.include_request_body_in_check",
    "src/modes/mesh/config.rs:MeshRule.source_negation",
    "src/modes/mesh/config.rs:MeshSidecar.workload_selector",
    "src/modes/mesh/config.rs:MeshSubset.traffic_policy",
    "src/modes/mesh/config.rs:MeshTelemetryConfig.access_logging",
    "src/modes/mesh/config.rs:MeshTelemetryConfig.metrics",
    "src/modes/mesh/config.rs:MeshTelemetryConfig.tracing",
    "src/modes/mesh/config.rs:MeshTelemetryResource.config",
    "src/modes/mesh/config.rs:MeshTrafficPolicy.connection_pool_http",
    "src/modes/mesh/config.rs:MeshTrafficPolicy.locality_lb_setting",
    "src/modes/mesh/config.rs:MeshTrafficPolicy.outlier_detection",
    "src/modes/mesh/config.rs:MeshTrafficPolicy.tcp_keepalive",
    "src/modes/mesh/config.rs:MeshTrafficPolicy.tls",
    "src/modes/mesh/config.rs:MeshVirtualServiceCorsPolicy.cors",
    "src/modes/mesh/config.rs:PolicyScope.selector",
    "src/modes/mesh/config.rs:ServiceEntry.workload_selector",
    "src/modes/mesh/config.rs:TrustBundleSet.local",
    "src/modes/mesh/config.rs:Workload.node_waypoint",
    "src/modes/mesh/config.rs:Workload.selector",
    "src/modes/mesh/config_consumer/file_source.rs:MeshFileDocument.mesh",
    "src/modes/mesh/slice.rs:MeshSlice.multi_cluster",
    "src/modes/mesh/slice.rs:MeshSlice.revision",
    "src/modes/mesh/slice.rs:MeshSlice.runtime_overlay",
    "src/modes/mesh/slice.rs:MeshSlice.sidecar_egress_scope",
    "src/modes/mesh/slice.rs:MeshSlice.trust_bundles",
    "src/plugins/api_chargeback_sink.rs:ApiChargebackSinkConfig.batch",
    "src/plugins/api_chargeback_sink.rs:ApiChargebackSinkConfig.clickhouse",
    "src/plugins/api_chargeback_sink.rs:ApiChargebackSinkConfig.retry",
    "src/plugins/api_chargeback_sink.rs:ApiChargebackSinkConfig.snapshot",
    "src/plugins/api_chargeback_sink.rs:ApiChargebackSinkConfig.spool",
    "src/plugins/api_chargeback_sink.rs:ClickHouseConfig.tls",
    "src/plugins/mesh_route_dispatch.rs:FaultActionConfig.abort",
    "src/plugins/mesh_route_dispatch.rs:FaultActionConfig.delay",
    "src/plugins/mesh_route_dispatch.rs:FaultActionConfig.secondary_abort",
    "src/plugins/mesh_route_dispatch.rs:RouteDestination.backend_tls",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.destination",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.fault",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.match_",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.redirect",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.retry",
    "src/plugins/mesh_route_dispatch.rs:RouteRule.rewrite",
];

/// Strip comments before interpreting attributes so a comment mentioning a
/// guard or `serde(skip)` can never satisfy the invariant.
fn admission_source_without_line_comments(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A named `struct` declaration; captures the struct name.
static STRUCT_DECLARATION: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?struct\s+(\w+)[^{;\n]*\{").unwrap()
});
/// A `#[derive(..)]` struct/enum item; captures indent, derives, kind, and name.
static DERIVED_ITEM: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?m)^([ \t]*)#\[derive\(([^)]*)\)\]\s*",
        r"(?:#\[[^\]]*\]\s*)*",
        r"(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+(\w+)[^{;]*\{",
    ))
    .unwrap()
});
/// A named struct field; captures the field name and type text.
static STRUCT_FIELD: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?",
        r"([a-z_]\w*)\s*:\s*([^,]+),",
    ))
    .unwrap()
});
/// A serde `skip` / `skip_deserializing` option.
static SERDE_SKIP: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\bskip(?:_deserializing)?\b").unwrap());
/// The attribute group immediately preceding a field.
static FIELD_ATTRIBUTES: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?:#\[[^\]]*\]\s*)+$").unwrap());
/// A tuple-newtype enum variant; captures name, attributes, and inner type.
static NEWTYPE_VARIANT: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?m)^[ \t]*([A-Z]\w*)\(\s*",
        r"((?:#\[[^\]]*\]\s*)*)([\w:]+)\s*,?\s*\)",
    ))
    .unwrap()
});

#[test]
fn every_nested_admin_struct_field_has_an_object_admission_decision() {
    // Named structs are the serde shape that accepts positional sequences.
    // Include definitions across src/, so an imported or fully qualified
    // struct cannot evade the inventory.
    let sources = production_sources();
    let struct_names: BTreeSet<String> = sources
        .iter()
        .flat_map(|(_, text)| {
            STRUCT_DECLARATION
                .captures_iter(text)
                .map(|item| item[1].to_string())
        })
        .collect();
    let mut checked = BTreeSet::new();
    let mut exceptions_seen = BTreeSet::new();

    for (path, text) in &sources {
        let text = admission_source_without_line_comments(text);
        for item in DERIVED_ITEM.captures_iter(&text) {
            if !item[2]
                .split(',')
                .any(|derive| derive.trim().rsplit("::").next() == Some("Deserialize"))
            {
                continue;
            }
            let resource = &item[4];
            let body = &text[item.get(0).unwrap().end()..];
            let terminator = format!("\n{}}}", &item[1]);
            let body = &body[..body.find(&terminator).unwrap_or_else(|| {
                panic!("{path}: {resource} must have a terminated declaration")
            })];
            let mut previous_field_end = 0;
            for field in STRUCT_FIELD.captures_iter(body) {
                let span = field.get(0).unwrap();
                let attributes = FIELD_ATTRIBUTES
                    .find(&body[previous_field_end..span.start()])
                    .map_or("", |attributes| attributes.as_str());
                previous_field_end = span.end();
                let type_text: String = field[2].split_whitespace().collect();
                let optional = type_text.starts_with("Option<");
                let mut inner = type_text.as_str();
                // Box is transparent to serde. Vec retains its array shape
                // but each named-struct element must require an object.
                for wrapper in ["Option<", "Box<"] {
                    if let Some(wrapped) = inner.strip_prefix(wrapper) {
                        inner = wrapped.strip_suffix('>').unwrap_or(wrapped);
                    }
                }
                let collection = inner.starts_with("Vec<");
                for wrapper in ["Vec<", "Box<"] {
                    if let Some(wrapped) = inner.strip_prefix(wrapper) {
                        inner = wrapped.strip_suffix('>').unwrap_or(wrapped);
                    }
                }
                let name = inner.rsplit("::").next().unwrap_or(inner);
                if inner.contains(['<', '>', '&'])
                    || !struct_names.contains(name)
                    || SERDE_SKIP.is_match(attributes)
                {
                    continue;
                }
                if name == "SpiffeId" {
                    // SpiffeId is a hand-written string deserializer, not
                    // a derived struct visitor (TrustDomain is likewise a
                    // string newtype and has no named-field declaration).
                    assert!(
                        source("src/identity/spiffe/id.rs")
                            .contains("let raw = String::deserialize(de)?;")
                    );
                    continue;
                }
                if name == "ParsedCidr" {
                    // CIDRs are strings on the wire despite the named Rust
                    // struct; arrays fail in this custom scalar parser.
                    assert!(
                        item_body(
                            &source("src/modes/mesh/config.rs"),
                            "impl<'de> Deserialize<'de> for ParsedCidr",
                            "\n}",
                        )
                        .contains("String::deserialize(deserializer)?")
                    );
                    continue;
                }
                let field_name = &field[1];
                let key = format!("{path}:{resource}.{field_name}");
                if let Some((_, _, _, reason)) = OBJECT_ADMISSION_EXCEPTIONS.iter().find(
                    |(exception_path, exception_resource, exception_field, _)| {
                        *exception_path == path.as_str()
                            && *exception_resource == resource
                            && *exception_field == field_name
                    },
                ) {
                    assert!(!reason.trim().is_empty(), "{key}: justify the exception");
                    exceptions_seen.insert(key);
                    continue;
                }
                let helper = match (collection, optional) {
                    (true, true) => "json_object::deserialize_optional_object_vec",
                    (true, false) => "json_object::deserialize_object_vec",
                    (false, true) => "json_object::deserialize_optional_object",
                    (false, false) => "json_object::deserialize_object",
                };
                let adapter = match (path.as_str(), resource, field_name) {
                    ("src/plugins/mesh_route_dispatch.rs", "RouteRule", "retry") => {
                        Some("deserialize_route_retry")
                    }
                    ("src/plugins/mesh_route_dispatch.rs", "RouteDestination", "backend_tls") => {
                        Some("deserialize_route_backend_tls")
                    }
                    _ => None,
                };
                if let Some(adapter) = adapter {
                    assert!(
                        attributes.contains(adapter),
                        "{key}: retain the wire adapter"
                    );
                    let signature = format!("fn {adapter}<'de, D>(");
                    assert!(
                        item_body(&text, &signature, "\n}").contains(helper),
                        "{key}: the wire adapter must reject positional arrays"
                    );
                } else {
                    assert!(
                        attributes.contains(helper),
                        "{key} ({type_text}) must use {helper}, or have a field-specific \
                         exception with a justification (issues #5557, #5569)"
                    );
                }
                checked.insert(key);
            }
            if &item[3] == "enum" {
                for variant in NEWTYPE_VARIANT.captures_iter(body) {
                    let name = variant[3].rsplit("::").next().unwrap();
                    if struct_names.contains(name) {
                        let key = format!("{path}:{resource}.{}", &variant[1]);
                        if let Some((_, _, _, reason)) = OBJECT_ADMISSION_EXCEPTIONS.iter().find(
                            |(exception_path, exception_resource, exception_variant, _)| {
                                *exception_path == path.as_str()
                                    && *exception_resource == resource
                                    && *exception_variant == &variant[1]
                            },
                        ) {
                            assert!(!reason.trim().is_empty(), "{key}: justify the exception");
                            exceptions_seen.insert(key);
                            continue;
                        }
                        assert!(
                            variant[2].contains("json_object::deserialize_object"),
                            "{path}:{resource}::{} must reject a positional struct payload",
                            &variant[1]
                        );
                    }
                }
            }
        }
    }
    let missing: Vec<_> = EXPECTED_OBJECT_ADMISSION_FIELDS
        .iter()
        .copied()
        .filter(|key| !checked.contains(*key))
        .collect();
    assert!(
        checked.len() >= 150 && missing.is_empty(),
        "the admission inventory must not silently shrink: checked {} fields \
         (minimum 150), expected {} baseline keys, missing: {missing:?}",
        checked.len(),
        EXPECTED_OBJECT_ADMISSION_FIELDS.len()
    );
    assert_eq!(
        exceptions_seen,
        OBJECT_ADMISSION_EXCEPTIONS
            .iter()
            .map(|(path, resource, field, _)| format!("{path}:{resource}.{field}"))
            .collect(),
        "remove stale admission exceptions"
    );
}

fn assert_nested_array_error<T: serde::de::DeserializeOwned>(
    body: &serde_json::Value,
    pointer: &str,
) {
    for array in [json!([]), json!([{}]), json!([null, {}, 1])] {
        let mut malformed = body.clone();
        *malformed.pointer_mut(pointer).expect("test field exists") = array;
        let bytes = serde_json::to_vec(&malformed).unwrap();
        let error = match serde_json::from_slice::<T>(&bytes) {
            Ok(_) => panic!("{pointer} accepted a positional array: {malformed}"),
            Err(error) => error,
        };
        assert!(error.is_data(), "{pointer}: {error}");
        assert!(
            error
                .to_string()
                .contains("invalid type: sequence, expected a JSON object"),
            "{pointer} must use the #5555 object-only error shape: {error}"
        );
    }
    assert!(serde_json::from_value::<T>(body.clone()).is_ok());
}

#[test]
fn port_policy_objects_reject_arrays_without_changing_values_or_defaults() {
    use ferrum_edge::config::types::UpstreamPortOverride;

    let body = json!({
        "locality_lb_setting": {"enabled": false},
        "passive_health_check": {"unhealthy_threshold": 7},
        "tcp_keepalive": {"time_seconds": 31},
        "tls": {"verify_server_cert": false},
    });
    for field in [
        "locality_lb_setting",
        "passive_health_check",
        "tcp_keepalive",
        "tls",
    ] {
        assert_nested_array_error::<UpstreamPortOverride>(&body, &format!("/{field}"));
        let mut null = body.clone();
        null[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<UpstreamPortOverride>(null).is_ok());
    }
    assert!(serde_json::from_value::<UpstreamPortOverride>(json!({})).is_ok());
    let parsed: UpstreamPortOverride = serde_json::from_value(body).unwrap();
    assert_eq!(parsed.tcp_keepalive.unwrap().time_seconds, Some(31));
    assert!(!parsed.tls.unwrap().verify_server_cert);
}

#[test]
fn upstream_health_discovery_and_subset_objects_reject_arrays() {
    use ferrum_edge::config::types::Upstream;

    let body = json!({
        "id": "nested-shapes",
        "targets": [],
        "health_checks": {"active": {}, "passive": {}},
        "service_discovery": {
            "provider": "dns_sd",
            "dns_sd": {"service_name": "backend.example"},
            "kubernetes": {"service_name": "backend"},
            "consul": {"address": "http://localhost:8500", "service_name": "backend"},
            "mesh": {"service_name": "backend"},
        },
        "subsets": [{
            "name": "stable", "labels": {},
            "traffic_policy": {"passive_health_check": {}, "tls": {"mode": "strict"}},
        }],
    });
    for pointer in [
        "/health_checks/active",
        "/health_checks/passive",
        "/service_discovery/dns_sd",
        "/service_discovery/kubernetes",
        "/service_discovery/consul",
        "/service_discovery/mesh",
        "/subsets/0/traffic_policy",
        "/subsets/0/traffic_policy/passive_health_check",
        "/subsets/0/traffic_policy/tls",
    ] {
        assert_nested_array_error::<Upstream>(&body, pointer);
        let mut null = body.clone();
        *null.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
        assert!(serde_json::from_value::<Upstream>(null).is_ok());
    }
}

#[test]
fn boxed_trigger_nodes_and_leaf_objects_reject_arrays() {
    use ferrum_edge::config::plugin_trigger::PluginTrigger;

    let body = json!({"when": {"not": {"match": {
        "header": {
            "name": "x-test", "presence": "present", "multi_value": "any",
            "value": {"exact": ["ok"]},
        },
    }}}});
    for pointer in [
        "/when",
        "/when/not",
        "/when/not/match",
        "/when/not/match/header",
        "/when/not/match/header/value",
    ] {
        assert_nested_array_error::<PluginTrigger>(&body, pointer);
    }
    let parsed: PluginTrigger = serde_json::from_value(body.clone()).unwrap();
    parsed.validate().unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), body);
}

#[test]
fn gateway_trust_and_mesh_telemetry_objects_reject_arrays() {
    use ferrum_edge::config::gateway_trust::GatewayTrustBundleRecord;
    use ferrum_edge::modes::mesh::config::MeshTelemetryConfig;

    // Shape-only fixtures: parsing does not attempt certificate admission.
    let body = json!({"bundle": {"local": {
        "trust_domain": "example.org", "x509_authorities": [], "jwt_authorities": [],
    }}});
    assert_nested_array_error::<GatewayTrustBundleRecord>(&body, "/bundle");
    assert_nested_array_error::<GatewayTrustBundleRecord>(&body, "/bundle/local");

    let body = json!({"tracing": {}, "metrics": {}, "access_logging": {"filter": {}}});
    for pointer in [
        "/tracing",
        "/metrics",
        "/access_logging",
        "/access_logging/filter",
    ] {
        assert_nested_array_error::<MeshTelemetryConfig>(&body, pointer);
        let mut null = body.clone();
        *null.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
        assert!(serde_json::from_value::<MeshTelemetryConfig>(null).is_ok());
    }
    assert!(serde_json::from_value::<MeshTelemetryConfig>(json!({})).is_ok());
}

#[test]
fn plugin_wire_objects_reject_arrays_before_construction() {
    use ferrum_edge::plugins::api_chargeback_sink::ApiChargebackSinkConfig;
    use ferrum_edge::plugins::mesh_route_dispatch::RouteRule;

    let body = json!({
        "match": {}, "destination": {"backend_tls": {}},
        "retry": {"backoff": {"fixed": {"delay_ms": 2}}},
        "fault": {"delay": {"percentage": 1.0, "duration_ms": 2},
                  "abort": {"percentage": 1.0, "status_code": 503}},
        "rewrite": {}, "redirect": {},
    });
    for pointer in [
        "/match",
        "/destination",
        "/destination/backend_tls",
        "/retry",
        "/retry/backoff/fixed",
        "/fault",
        "/fault/delay",
        "/fault/abort",
        "/rewrite",
        "/redirect",
    ] {
        assert_nested_array_error::<RouteRule>(&body, pointer);
    }
    let body = json!({
        "clickhouse": {"tls": {}}, "batch": {}, "retry": {}, "spool": {}, "snapshot": {},
    });
    for pointer in [
        "/clickhouse",
        "/clickhouse/tls",
        "/batch",
        "/retry",
        "/spool",
        "/snapshot",
    ] {
        assert_nested_array_error::<ApiChargebackSinkConfig>(&body, pointer);
    }
    assert!(serde_json::from_value::<ApiChargebackSinkConfig>(json!({})).is_ok());
}

#[test]
fn api_spec_restore_section_requires_an_object_and_preserves_absence() {
    use ferrum_edge::_test_support::restore_envelope_admission_for_test;

    for rejected in [json!([]), json!(["1", []]), json!([{}])] {
        let body = json!({"api_specs": rejected});
        assert!(restore_envelope_admission_for_test(&serde_json::to_vec(&body).unwrap()).is_err());
    }
    for accepted in [
        json!({}),
        json!({"api_specs": null}),
        json!({"api_specs": {"section_version": "2", "items": []}}),
    ] {
        restore_envelope_admission_for_test(&serde_json::to_vec(&accepted).unwrap()).unwrap();
    }
}

#[test]
fn mesh_json_file_document_and_mesh_section_require_objects() {
    use ferrum_edge::modes::mesh::config_consumer::file_source::read_mesh_config_document;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mesh.json");
    for rejected in [
        json!({"mesh": []}),
        json!({"mesh": [{}]}),
        json!([]),
        json!([null, []]),
        json!([null, {}]),
    ] {
        std::fs::write(&path, serde_json::to_vec(&rejected).unwrap()).unwrap();
        let error = read_mesh_config_document(&path)
            .expect_err("a mesh document and its mesh section must be objects")
            .to_string();
        assert!(
            error.contains("invalid mesh configuration document"),
            "{error}"
        );
        assert!(
            error.contains("invalid type: sequence, expected a JSON object"),
            "{error}"
        );
    }

    std::fs::write(&path, br#"{"mesh": {}}"#).unwrap();
    let mesh = read_mesh_config_document(&path).expect("an empty mesh object remains valid");
    assert!(mesh.mesh_policies.is_empty());
    assert!(mesh.peer_authentications.is_empty());
    assert!(mesh.trust_bundles.is_none());
}

#[test]
fn mesh_config_updates_reject_positional_slice_roots() {
    use ferrum_edge::grpc::proto::{MeshConfigUpdate, MeshSubscribeRequest};
    use ferrum_edge::modes::mesh::config_consumer::update_validation::{
        MeshUpdateConsumer, MeshUpdateExpectation, MeshUpdateRejectReason,
        validate_mesh_config_update,
    };
    use ferrum_edge::modes::mesh::slice::MeshSlice;

    let request = MeshSubscribeRequest {
        node_id: "object-admission-node".to_string(),
        namespace: "object-admission".to_string(),
        ..Default::default()
    };
    let expected = MeshUpdateExpectation::from_subscribe_request(&request);
    // Supply every positional field through the required version; remaining
    // fields have serde defaults. An empty array alone already failed before
    // the root guard and would not catch this regression.
    let positional = json!([
        request.node_id,
        request.namespace,
        "",
        null,
        null,
        null,
        [],
        {},
        false,
        [],
        [],
        {},
        "v1",
    ]);
    let slice: MeshSlice = serde_json::from_value(positional.clone())
        .expect("the fixture must exercise serde's positional struct representation");
    let mut update = MeshConfigUpdate {
        version: slice.version.clone(),
        ferrum_version: ferrum_edge::FERRUM_VERSION.to_string(),
        ..Default::default()
    };
    for consumer in [
        MeshUpdateConsumer::Native,
        MeshUpdateConsumer::RemoteDiscovery,
    ] {
        update.mesh_slice_json = serde_json::to_string(&positional).unwrap();
        let rejection = validate_mesh_config_update(&update, &expected, consumer)
            .expect_err("a positional slice must fail JSON admission");
        assert_eq!(rejection.reason(), MeshUpdateRejectReason::InvalidSliceJson);
        assert!(!rejection.terminates_stream());
        assert!(
            rejection
                .detail()
                .contains("invalid type: sequence, expected a JSON object"),
            "{rejection}"
        );

        update.mesh_slice_json = serde_json::to_string(&slice).unwrap();
        assert!(validate_mesh_config_update(&update, &expected, consumer).is_ok());
    }
}

#[test]
fn typed_plugin_config_value_boundaries_require_objects() {
    use ferrum_edge::plugins::mesh::authz::MeshAuthz;
    use ferrum_edge::plugins::mesh::outbound_registry::OutboundRegistry;
    use ferrum_edge::plugins::mesh::workload_metrics::WorkloadMetrics;
    use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatchConfig;

    for rejected in [json!([]), json!([[], false])] {
        let route_error = MeshRouteDispatchConfig::from_value(&rejected).unwrap_err();
        assert!(route_error.contains("invalid type: sequence, expected a JSON object"));
        let registry_error = match OutboundRegistry::new(&rejected) {
            Ok(_) => panic!("mesh_outbound_registry accepted a positional config"),
            Err(error) => error,
        };
        assert!(registry_error.contains("invalid type: sequence, expected a JSON object"));
    }
    assert!(MeshRouteDispatchConfig::from_value(&json!({})).is_ok());
    assert!(OutboundRegistry::new(&json!({})).is_ok());

    let authz_error = match MeshAuthz::new(&json!({"mesh_slice": []})) {
        Ok(_) => panic!("mesh_authz accepted a positional mesh_slice"),
        Err(error) => error,
    };
    assert!(
        authz_error.contains("invalid type: sequence, expected a JSON object"),
        "{authz_error}"
    );
    let metrics_error = match WorkloadMetrics::new(&json!({"direction_emit": []})) {
        Ok(_) => panic!("workload_metrics accepted a positional direction_emit"),
        Err(error) => error,
    };
    assert!(
        metrics_error.contains("invalid type: sequence, expected a JSON object"),
        "{metrics_error}"
    );
}

#[test]
fn plugin_structs_behind_raw_json_values_retain_object_admission() {
    for (path, signature, terminator, guarded_type) in [
        (
            "src/plugins/mesh_route_dispatch.rs",
            "pub fn from_value(config: &Value)",
            "\n    }",
            "json_object::JsonObject<Self>",
        ),
        (
            "src/plugins/mesh/outbound_registry.rs",
            "pub fn new(config: &Value)",
            "\n    }",
            "JsonObject<OutboundRegistryConfig>",
        ),
        (
            // `MeshAuthz::new` only forwards; the slice is parsed in
            // `new_with_http_client`, so the guard must read that body.
            "src/plugins/mesh/authz.rs",
            "pub fn new_with_http_client(",
            "\n    }",
            "json_object::JsonObject<MeshSlice>",
        ),
        (
            "src/plugins/mesh/workload_metrics.rs",
            "fn parse_direction_emit(config: &Value)",
            "\n}",
            "json_object::JsonObject<DirectionEmit>",
        ),
        (
            "src/modes/mesh/mod.rs",
            "fn mesh_authz_config_policies(config: &serde_json::Value)",
            "\n}",
            "json_object::JsonObject<MeshSlice>",
        ),
    ] {
        let text = admission_source_without_line_comments(&source(path));
        assert!(
            item_body(&text, signature, terminator).contains(guarded_type),
            "{path}: raw JSON must pass the object guard before typed plugin parsing"
        );
    }
}

#[test]
fn plugin_struct_lists_behind_raw_json_values_retain_element_admission() {
    for (path, signature, terminator, guarded_type) in [
        (
            "src/plugins/mesh/authz.rs",
            "fn parse_node_waypoint_route_upstreams(",
            "\n}",
            "json_object::from_json_object_vec_value",
        ),
        (
            "src/plugins/mesh/authz.rs",
            "fn parse_node_waypoint_route_branches(",
            "\n}",
            "json_object::from_json_object_vec_value",
        ),
        (
            "src/plugins/mesh/authz.rs",
            "pub fn new_with_http_client(",
            "\n    }",
            "Vec<crate::util::json_object::JsonObject<MeshPolicy>>",
        ),
        (
            "src/modes/mesh/mod.rs",
            "fn mesh_authz_config_policies(config: &serde_json::Value)",
            "\n}",
            "json_object::from_json_object_vec_value",
        ),
    ] {
        let text = admission_source_without_line_comments(&source(path));
        assert!(
            item_body(&text, signature, terminator).contains(guarded_type),
            "{path}: raw JSON lists must guard every typed struct element"
        );
    }
    let text = admission_source_without_line_comments(&source("src/modes/mesh/slice.rs"));
    let body = item_body(&text, "pub struct MeshSlice {", "\n}");
    for field in ["virtual_service_l4_proxies", "virtual_service_l4_upstreams"] {
        let declaration = format!("pub {field}:");
        let start = body
            .find(&declaration)
            .expect("MeshSlice L4 field must exist");
        // Inspect this field's full attribute group independently of ordering
        // or whether serde options share one attribute or use separate ones.
        let attributes = FIELD_ATTRIBUTES
            .find(&body[..start])
            .expect("MeshSlice L4 field must carry attributes");
        assert!(
            attributes
                .as_str()
                .contains("json_object::deserialize_object_vec"),
            "MeshSlice.{field}: require objects"
        );
    }
    // xDS can construct a slice without running its Deserialize, so the
    // subsequent Value-to-resource conversion must retain the same guard.
    let text = admission_source_without_line_comments(&source("src/modes/mesh/mod.rs"));
    for signature in [
        "fn decode_virtual_service_l4_proxies(",
        "fn decode_virtual_service_l4_upstreams(",
    ] {
        assert!(
            item_body(&text, signature, "\n}").contains("json_object::from_json_object_value("),
            "{signature}: typed L4 resource elements must require objects"
        );
    }
}

// ---------------------------------------------------------------------------
// One flushing relay byte pump for every tunnelled protocol (issue #5588)
//
// `poll_copy_direction` flushes a writer that is still holding accepted bytes
// whenever its reader returns `Pending`. Buffering writers reach that loop from
// every tunnelled path — userspace TCP/TLS, WebSocket tunnel mode, mesh TCP
// inbound and egress, and the HBONE HTTP/2 CONNECT byte tunnel — so the
// invariant holds only while those paths keep sharing ONE pump. A call site
// that grows its own copy loop, or drops back to
// `tokio::io::copy_bidirectional`, silently leaves the fix behind: tokio tracks
// its own flush debt but reports neither per-direction byte counts nor which
// half failed, and it cannot be raced against the authorization or
// admission-revocation bounds.
// ---------------------------------------------------------------------------

/// The two entry points into the shared relay.
const RELAY_ENTRY_POINT: &str = "tcp_proxy::bidirectional_copy_for_relay(";
const FENCED_RELAY_ENTRY_POINT: &str = "tcp_proxy::bidirectional_copy_for_fenced_relay(";

/// Every `src/**/*.rs` file that calls one of them, as `(path, entry point,
/// what it carries)`. This table is compared for **set equality** against the
/// files that actually call either entry point, not merely checked from the
/// table outwards: a fifth call site — a new tunnelled protocol, or a second
/// copy of an existing one — fails the build until it is listed here and
/// inherits the invariant.
const RELAY_CALL_SITES: &[(&str, &str, &str)] = &[
    (
        "src/proxy/hbone_proxy.rs",
        FENCED_RELAY_ENTRY_POINT,
        "HBONE HTTP/2 CONNECT byte tunnel, under the mesh admission fence",
    ),
    (
        "src/proxy/mesh_tcp_egress.rs",
        RELAY_ENTRY_POINT,
        "mesh captured raw-TCP egress, over an H2 CONNECT tunnel",
    ),
    (
        "src/proxy/mesh_tcp_inbound.rs",
        RELAY_ENTRY_POINT,
        "mesh captured raw-TCP inbound, to the loopback app",
    ),
    (
        "src/proxy/mod.rs",
        RELAY_ENTRY_POINT,
        "raw TCP/TLS passthrough and WebSocket tunnel mode",
    ),
    // Not a datapath: `_test_support` re-exports the fenced entry point so
    // `relay_flush_progress_tests.rs` can drive the production relay rather
    // than a re-typed copy of it. It belongs in the set-equality table because
    // it genuinely calls the entry point; leaving it out would need a
    // by-name exclusion, which is the hole this table exists to close.
    (
        "src/lib.rs",
        FENCED_RELAY_ENTRY_POINT,
        "`_test_support` re-export, not a datapath",
    ),
];

/// Where both entry points are defined, and the one file excluded from the scan
/// below: `tcp_proxy.rs`'s own crate-internal `bidirectional_copy_for_test*`
/// wrappers call the plain relay by its bare name.
const RELAY_DEFINITION_FILE: &str = "src/proxy/tcp_proxy.rs";

/// The bare name inside a path-qualified entry point.
///
/// The scan matches this as well as the module-qualified spelling, so a call
/// site that wrote `use crate::proxy::tcp_proxy::bidirectional_copy_for_relay;`
/// and then called it bare lands in `calling` and has to be listed. It cannot
/// match a declaration instead of a call: both definitions carry a generic
/// parameter list (`…_for_relay<C, B>(`) and the `_test_support` wrapper is
/// `…_for_fenced_relay_for_test(`, so in neither case does a `(` follow the
/// name. Prose mentions are stripped by
/// `admission_source_without_line_comments` before the scan.
fn bare_entry_point(entry_point: &str) -> &str {
    match entry_point.rsplit_once("::") {
        Some((_, name)) => name,
        None => entry_point,
    }
}

#[test]
fn every_tunnelled_relay_path_shares_one_flushing_byte_pump() {
    let calling: BTreeSet<String> = production_sources()
        .into_iter()
        .filter(|(path, text)| {
            if path.as_str() == RELAY_DEFINITION_FILE {
                return false;
            }
            let code = admission_source_without_line_comments(text);
            code.contains(bare_entry_point(RELAY_ENTRY_POINT))
                || code.contains(bare_entry_point(FENCED_RELAY_ENTRY_POINT))
        })
        .map(|(path, _)| path)
        .collect();
    let expected: BTreeSet<String> = RELAY_CALL_SITES
        .iter()
        .map(|(path, _, _)| (*path).to_string())
        .collect();
    assert_eq!(
        calling, expected,
        "a call site reaching the shared relay changed; every tunnelled path must keep \
         using the one flushing copy loop, and each one belongs in RELAY_CALL_SITES"
    );

    for &(path, entry_point, carries) in RELAY_CALL_SITES {
        assert!(
            admission_source_without_line_comments(&source(path)).contains(entry_point),
            "{path} ({carries}): must reach the shared `tcp_proxy` copy loop through \
             `{entry_point}`"
        );
    }

    let tcp_proxy = source("src/proxy/tcp_proxy.rs");
    assert_eq!(
        tcp_proxy.matches("fn poll_copy_direction<").count(),
        1,
        "the flushing copy loop must have exactly one definition"
    );
    let pump = item_body(&tcp_proxy, "fn poll_copy_direction<", "\n}");
    assert!(
        pump.contains("state.needs_flush = true"),
        "an accepted write must record the flush this direction now owes"
    );
    assert!(
        pump.contains("writer.as_mut().poll_flush(cx)"),
        "the reader-pending branch must flush the writer before parking"
    );
    assert!(
        pump.contains("finish_half_close(outcome, state, write_watermark)"),
        "the half-close must resolve through `finish_half_close`, so a `poll_shutdown` \
         that fails is not reported as a clean completion"
    );

    // Only `tcp_proxy.rs` may reach for tokio's bidirectional copy, and there
    // only on the documented all-bounds-disabled fast path.
    for (path, text) in production_sources() {
        if path == "src/proxy/tcp_proxy.rs" {
            continue;
        }
        assert!(
            !admission_source_without_line_comments(&text).contains("copy_bidirectional"),
            "{path}: relays must go through the shared `tcp_proxy` copy loop"
        );
    }
}

/// The shared relay flushes only what it handed to a writer itself, so a write
/// that runs just before a relay starts has to flush on its own (issue #5588).
/// `relay_flush_progress_tests.rs` proves each helper's behaviour; this pins
/// that the production paths still reach the relay through those helpers
/// rather than through a re-inlined write loop that skips the flush.
#[test]
fn every_pre_relay_write_flushes_before_the_relay_starts() {
    let proxy = admission_source_without_line_comments(&source("src/proxy/mod.rs"));
    let residual = item_body(&proxy, "async fn forward_ws_tunnel_residual<", "\n}");
    assert!(
        residual.contains("writer.flush().await"),
        "the WebSocket tunnel residual forward must flush what the client writer accepted"
    );
    let websocket = item_body(&proxy, "async fn run_websocket_proxy<", "\n}");
    assert!(
        websocket.contains("forward_ws_tunnel_residual(&mut client_io"),
        "WebSocket tunnel mode must forward recovered backend bytes through the flushing helper"
    );
    assert!(
        !websocket.contains("client_io.write("),
        "WebSocket tunnel mode must not write recovered backend bytes around the helper"
    );

    let tcp_proxy = admission_source_without_line_comments(&source("src/proxy/tcp_proxy.rs"));
    let prefix = item_body(
        &tcp_proxy,
        "async fn forward_inspected_prefix_under_trust_fence<",
        "\n}",
    );
    assert!(
        prefix.contains("fenced.flush().await"),
        "the inspected TCP+TLS prefix must be flushed to the backend before the relay starts"
    );
    let outbound_proxy_header = item_body(
        &tcp_proxy,
        "async fn write_outbound_proxy_v2_header(",
        "\n}",
    );
    assert!(
        outbound_proxy_header.contains("stream.flush().await"),
        "the outbound PROXY v2 header must be flushed before the relay starts"
    );
}

/// Every direct hyper HTTP/1.1 dispatch that holds its connection's only
/// `SendRequest` across the response wait (issue #5720): the HBONE inner pool,
/// the Unix-socket pool, and the direct HTTP/1.1 pool (#5588), all in
/// `src/proxy/mod.rs`. A request tokio
/// publishes just after the connection task was dropped stays stranded
/// until that sender drops, so each site must await its response through the
/// release helper. The reqwest HTTP/1.1 path relies on hyper's own drain
/// (issue #5714). HTTP/2 senders are clones shared with
/// their pool, so dropping one cannot release the channel, and they are not
/// sites of this invariant.
const DIRECT_H1_DISPATCH_SITES: &[(&str, usize)] = &[("src/proxy/mod.rs", 3)];

#[test]
fn every_direct_h1_dispatch_awaits_through_the_sender_release() {
    let mut found = Vec::new();
    for (path, text) in production_sources() {
        let lines: Vec<&str> = text.lines().collect();
        let mut sites = 0;
        for (index, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !line.contains(".try_send_request(") {
                continue;
            }
            sites += 1;
            let site = format!("{path}:{}", index + 1);
            // rustfmt may break `let <name> =` onto the line before the call.
            let start = if line.trim_start().starts_with("let ") {
                index
            } else {
                index.saturating_sub(1)
            };
            let binding: String = lines[start]
                .trim_start()
                .strip_prefix("let ")
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            assert!(
                !binding.is_empty(),
                "{site}: a direct HTTP/1.1 dispatch must bind its response future to a local \
                 for `h1_send_release::await_h1_response_or_release` (issue #5720)"
            );
            // Whitespace-free, so the check does not depend on how rustfmt
            // wraps either statement.
            let code: String = lines[start..]
                .iter()
                .take(12)
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(|line| line.split_whitespace())
                .collect();
            let (dispatch, rest) = code.split_once(';').unwrap_or((code.as_str(), ""));
            assert!(
                dispatch.ends_with(')') && !dispatch.contains(".await"),
                "{site}: a direct HTTP/1.1 dispatch must not await `try_send_request` directly \
                 (issue #5720)"
            );
            let release =
                format!("let{binding}=h1_send_release::await_h1_response_or_release({binding},");
            assert!(
                rest.starts_with(&release),
                "{site}: a direct HTTP/1.1 dispatch must await its response through \
                 `h1_send_release::await_h1_response_or_release` (issue #5720)"
            );
        }
        if sites > 0 {
            found.push((path, sites));
        }
    }
    let expected: Vec<(String, usize)> = DIRECT_H1_DISPATCH_SITES
        .iter()
        .map(|(path, sites)| ((*path).to_string(), *sites))
        .collect();
    assert_eq!(
        found, expected,
        "the direct HTTP/1.1 dispatch sites changed; list the new site above"
    );
}

/// Every direct hyper HTTP/1.1 dispatch (the sites above) refuses a request
/// whose composed checkout/handoff bound has already elapsed BEFORE it calls
/// `try_send_request` (GHSA-xcg4-wj3x-gjj2). hyper enqueues the request on the
/// connection task synchronously, before any deadline around the response
/// future is polled, so a bound checked only around the response wait lets an
/// expired request reach the connection driver.
///
/// Structural, not a line window: the gate must be a `*_handoff_gate(`
/// call over `handoff_bound` and the leased `checkout`, inside the SAME
/// dispatch `loop` body as the enqueue (so the idle-race replay passes it
/// too), before the enqueue, with no `.await` between the end of the gate
/// statement and the enqueue.
#[test]
fn every_direct_h1_dispatch_gates_its_handoff_on_the_composed_bound() {
    let mut found = Vec::new();
    for (path, text) in production_sources() {
        let lines: Vec<&str> = text.lines().collect();
        let mut sites = 0;
        for (index, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !line.contains(".try_send_request(") {
                continue;
            }
            sites += 1;
            let site = format!("{path}:{}", index + 1);
            let loop_start = lines[..index]
                .iter()
                .rposition(|line| line.trim_end().ends_with("= loop {"))
                .unwrap_or_else(|| panic!("{site}: the enqueue must sit in a dispatch loop"));
            // Whitespace- and comment-free, so rustfmt wrapping is irrelevant.
            let body: String = lines[loop_start..index]
                .iter()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(|line| line.chars())
                .filter(|c| !c.is_whitespace())
                .collect();
            let Some(gate_at) = body.find("_handoff_gate(") else {
                panic!("{site}: a direct HTTP/1.1 dispatch must gate its handoff (GHSA-xcg4)")
            };
            let Some((statement, after)) = body[gate_at..].split_once("};") else {
                panic!("{site}: the handoff gate must be a match statement")
            };
            assert!(
                statement.contains("handoff_bound,checkout)"),
                "{site}: the gate must check the composed `handoff_bound` for this lease"
            );
            assert!(
                statement.contains("Err(source)=>{") && statement.contains("return"),
                "{site}: a refused handoff must return"
            );
            assert!(
                !body[..gate_at].contains("try_send_request"),
                "{site}: the gate must come before the enqueue"
            );
            assert!(
                !after.contains(".await"),
                "{site}: nothing may await between the handoff gate and the synchronous enqueue"
            );
        }
        if sites > 0 {
            found.push((path, sites));
        }
    }
    let expected: Vec<(String, usize)> = DIRECT_H1_DISPATCH_SITES
        .iter()
        .map(|(path, sites)| ((*path).to_string(), *sites))
        .collect();
    assert_eq!(
        found, expected,
        "the direct HTTP/1.1 dispatch sites changed; list the new site above"
    );
}

// ---------------------------------------------------------------------------
// Gateway-owned `x-consumer-*` consumer assertion namespace
// ---------------------------------------------------------------------------
//
// Every boundary that decides whether a request header is a consumer
// assertion must route through the ONE shared namespace predicate
// (`proxy::headers::is_consumer_assertion_header`, or its
// `is_gateway_assertion_header` superset that adds `x-geo-country`). Before
// ferrum-alloy#25 item 4 the WebSocket and trailer boundaries stripped the
// whole namespace while ordinary request headers only stripped the two
// identity names, so a client `X-Consumer-Role` reached HTTP/gRPC backends.

/// `(boundary, source file, delegation to the shared predicate)`.
const CONSUMER_ASSERTION_NAMESPACE_SITES: &[(&str, &str, &str)] = &[
    (
        "ingress materialization (every HTTP-family path) and mesh authz",
        "src/plugins/mod.rs",
        "crate::proxy::headers::is_gateway_assertion_header(name)",
    ),
    (
        "raw native-gRPC / direct-H2 / mesh replay merge base",
        "src/proxy/headers.rs",
        ".filter(|name| is_gateway_assertion_header(name.as_str()))",
    ),
    (
        // The folded gateway predicate, so underscore spellings of
        // `x-geo-country` / `x-consumer-*` cannot ride a trailer block either.
        "H1/H2/H3 request trailers",
        "src/proxy/headers.rs",
        "|| is_gateway_assertion_header(name)\n",
    ),
    (
        "post-plugin refresh (H1/H2, H3, egress overlay, deferred passes)",
        "src/proxy/mod.rs",
        "headers.retain(|name, _| !headers_mod::is_gateway_assertion_header(name));",
    ),
    (
        "H1/H2 dispatch refresh gate",
        "src/proxy/mod.rs",
        ".any(|name| headers_mod::is_gateway_assertion_header(name));",
    ),
    (
        "WebSocket backend handshake strip predicate",
        "src/proxy/headers.rs",
        "        || is_websocket_handshake_strip_header(name)\n        || is_consumer_assertion_header(name)\n}",
    ),
    (
        "H1/H2 WebSocket handshake",
        "src/proxy/mod.rs",
        "headers_mod::is_websocket_backend_request_strip_header(lower_name.as_str())",
    ),
    (
        // Delegates to the same initial-boundary helper whose gate is the
        // "H1/H2 dispatch refresh gate" above.
        "native H3 dispatch refresh gate",
        "src/http3/server.rs",
        "crate::proxy::refresh_initial_backend_gateway_assertion_headers(",
    ),
    (
        "H3 WebSocket handshake",
        "src/http3/websocket.rs",
        "crate::proxy::headers::is_websocket_backend_request_strip_header(&lower)",
    ),
    (
        "H3-to-gRPC bridge trusted overlay",
        "src/http3/cross_protocol.rs",
        "crate::proxy::headers::is_consumer_assertion_header(key)",
    ),
    (
        "H3-to-gRPC bridge prebuilt base",
        "src/http3/cross_protocol.rs",
        "crate::proxy::headers::is_gateway_assertion_header(name.as_str())",
    ),
    (
        "AI provider boundary (ai_stream_router, ai_federation)",
        "src/plugins/ai_stream_router.rs",
        "headers.retain(|name, _| !crate::proxy::headers::is_gateway_assertion_header(name));",
    ),
    (
        "request_transformer admission",
        "src/plugins/request_transformer.rs",
        "crate::proxy::headers::is_consumer_assertion_header(dest)",
    ),
    (
        "claim_headers / outputClaimToHeaders admission",
        "src/plugins/utils/claim_header_fanout.rs",
        "crate::proxy::headers::is_consumer_assertion_header(name)",
    ),
    (
        "correlation_id admission",
        "src/plugins/correlation_id.rs",
        "crate::proxy::headers::is_consumer_assertion_header(name)",
    ),
    (
        "mesh_route_dispatch request_transform admission",
        "src/plugins/mesh_route_dispatch.rs",
        "match gateway_owned_request_transform_header(&rule.key, removes) {",
    ),
    (
        "gateway-owned route transform header classifier",
        "src/plugins/mesh_route_dispatch.rs",
        "crate::proxy::headers::is_consumer_assertion_header(name)",
    ),
    (
        "Gateway API RequestHeaderModifier translation (per-route refusal)",
        "src/config_sources/k8s/gateway_api.rs",
        "match gateway_owned_request_transform_header(name, removes) {",
    ),
    (
        "Istio VirtualService header translation (per-route refusal)",
        "src/config_sources/k8s/istio.rs",
        "= gateway_owned_request_transform_header(name, removes) else {",
    ),
    (
        "request_deduplication header_name admission",
        "src/plugins/request_deduplication.rs",
        "crate::proxy::headers::is_consumer_assertion_header(&name)",
    ),
    (
        "mcp_gateway session header admission",
        "src/plugins/mcp_gateway.rs",
        "crate::proxy::headers::is_consumer_assertion_header(value)",
    ),
];

/// Production text of a source file: everything before its trailing inline
/// `mod tests`, so an inline test's literal cannot satisfy or trip a guard.
fn without_inline_test_module(text: &str) -> &str {
    text.split("\n#[cfg(test)]\nmod tests {")
        .next()
        .unwrap_or(text)
}

#[test]
fn request_header_case_variants_are_folded_at_shared_authz_and_egress_boundaries() {
    for (path, signature, delegation) in [
        (
            "src/plugins/mod.rs",
            "pub fn materialize_headers(&mut self)",
            "crate::proxy::headers::canonicalize_request_header_map(&mut self.headers)",
        ),
        (
            "src/plugins/mesh/authz.rs",
            "async fn authorize(&self, ctx: &mut RequestContext)",
            "crate::proxy::headers::canonicalize_request_header_map(&mut ctx.headers)",
        ),
        (
            "src/proxy/headers.rs",
            "pub fn merge_proxy_headers_preserving_repeated(",
            "canonical_request_header_map(proxy_headers)",
        ),
        (
            "src/proxy/headers.rs",
            "pub fn filter_secondary_request_headers(",
            "canonical_request_header_map(headers)",
        ),
        (
            "src/proxy/mod.rs",
            "pub(crate) fn refresh_initial_backend_gateway_assertion_headers(",
            "headers_mod::canonicalize_request_header_map(",
        ),
        (
            "src/proxy/mod.rs",
            "pub fn refresh_backend_gateway_assertion_headers(",
            "headers_mod::canonicalize_request_header_map(headers)",
        ),
        (
            "src/proxy/mod.rs",
            "pub(crate) fn run_final_backend_header_policy_hooks(",
            "headers_mod::canonicalize_request_header_map(headers)",
        ),
    ] {
        let text = source(path);
        let terminator = if path.starts_with("src/plugins/") {
            "\n    }"
        } else {
            "\n}"
        };
        let body = item_body(&text, signature, terminator);
        assert!(
            body.contains(delegation),
            "{path}: {signature} must fold through the shared request-map rule"
        );
    }
    // Both frontends share the initial map boundary for HTTP, gRPC, and
    // WebSocket dispatch; deferred passes and egress overlays use its refresh.
    for path in ["src/proxy/mod.rs", "src/http3/server.rs"] {
        let text = source(path);
        let minimum = if path == "src/proxy/mod.rs" { 2 } else { 1 };
        assert!(
            text.matches("refresh_initial_backend_gateway_assertion_headers(")
                .count()
                >= minimum
        );
    }
    let text = source("src/proxy/mod.rs");
    let initial = item_body(
        &text,
        "pub(crate) fn refresh_initial_backend_gateway_assertion_headers(",
        "\n}",
    );
    assert!(
        initial.find("canonicalize_request_header_map(").unwrap()
            < initial.find("return;").unwrap(),
        "anonymous requests must fold before the no-assertion early return"
    );
}

#[test]
fn every_consumer_assertion_boundary_routes_through_the_shared_namespace_predicate() {
    for &(boundary, file, delegation) in CONSUMER_ASSERTION_NAMESPACE_SITES {
        let text = source(file);
        assert!(
            without_inline_test_module(&text).contains(delegation),
            "{boundary} ({file}) must decide the x-consumer-* namespace with the shared \
             predicate: `{delegation}`"
        );
    }
}

#[test]
fn no_production_boundary_reserves_only_the_two_consumer_identity_names() {
    // The shapes every pre-fix site used. Each reserves `x-consumer-username`
    // / `x-consumer-custom-id` by exact name and therefore lets any other
    // `x-consumer-*` name through.
    let two_name_shapes = [
        "eq_ignore_ascii_case(\"x-consumer-username\")",
        "eq_ignore_ascii_case(\"x-consumer-custom-id\")",
        "\"x-consumer-username\" | \"x-consumer-custom-id\"",
        "remove(\"x-consumer-username\")",
        "starts_with(\"x-consumer-\")",
    ];
    for (path, text) in production_sources() {
        let production = without_inline_test_module(&text);
        for shape in two_name_shapes {
            assert!(
                !production.contains(shape),
                "{path} matches the consumer assertion namespace with `{shape}`; route it \
                 through `proxy::headers::is_consumer_assertion_header` instead"
            );
        }
    }
    let headers = source("src/proxy/headers.rs");
    assert_eq!(
        headers.matches("b\"x-consumer-\"").count(),
        1,
        "the x-consumer-* prefix must be spelled in exactly one predicate"
    );
}

/// The `StreamingH2` response arm takes its read bound, deadline and coalesce
/// window from `streaming_h2_body_regime` (unit-tested in
/// `response_body_mode_tests`), and consumes the window in every coalescing
/// path (#5588).
#[test]
fn streaming_h2_arm_uses_the_tested_body_regime() {
    let source = include_str!("../../../src/proxy/mod.rs");
    let arm = source
        .split("ResponseBody::StreamingH2(mut resp) => {")
        .nth(1)
        .expect("StreamingH2 response arm")
        .split("ResponseBody::StreamingH3(")
        .next()
        .expect("bounded StreamingH2 arm");
    assert!(arm.contains("streaming_h2_body_regime("));
    assert!(arm.contains("streaming_response_takes_direct_fast_path("));
    assert!(arm.contains("use_passthrough && coalesce_flush.is_none()"));
    assert!(arm.contains("track_streaming_response_latency("));
    // Both coalescing constructors receive the window...
    for constructor in [
        "crate::proxy::body::coalescing_h2_body_strip_hop_by_hop_trailers_with_flush(",
        "crate::proxy::body::size_limited_coalescing_h2_body_strip_hop_by_hop_trailers_with_flush(",
    ] {
        let calls: Vec<&str> = arm
            .split(constructor)
            .skip(1)
            .map(|args| {
                args.split_once("\n                )")
                    .map(|(call, _)| call)
                    .expect("constructor call must be terminated by its closing parenthesis")
            })
            .collect();
        assert!(!calls.is_empty(), "the arm must call {constructor}");
        for call in calls {
            assert!(
                call.contains("\n                    coalesce_flush,"),
                "every {constructor} call must receive the regime's coalesce window"
            );
        }
    }
    // ...and the tested helper is the only source of the regime.
    assert!(!arm.contains("grpc_streaming_response_deadline("));
    assert!(!arm.contains("state.response_coalesce_flush("));
}

// ---------------------------------------------------------------------------
// Client `Connection` nominations are resolved at ingress
// ---------------------------------------------------------------------------
//
// Every backend builder strips the names the request's `Connection` field
// lists from the FINAL outbound map, after the gateway and its plugins have
// asserted identity, claim, GeoIP, and path-param headers. A frontend that
// captured the client header block without resolving the nominations first
// would let a client name one of those assertions and have the gateway strip
// it. Each raw-header capture therefore confines the nominations first
// (`proxy::headers::confine_connection_nominated_request_headers`).
//
// The same step normalizes the fields the gateway reads by one exact name:
// alternate spellings of `Content-Type` and `Content-Encoding` are dropped, and
// `Early-Data` is owned by the frontend. Both run on the block that is stored,
// after the confinement, so every later reader of the request sees the result.

/// `(frontend, source file, function-body raw-header capture)`.
const RAW_HEADER_INGRESS_SITES: &[(&str, &str, &str)] = &[
    (
        "H1/H2 (and HBONE inner requests)",
        "src/proxy/mod.rs",
        "ctx.set_raw_headers(req.headers().clone());",
    ),
    (
        "native H3",
        "src/http3/server.rs",
        "ctx.set_raw_headers(raw_headers);",
    ),
];

/// How many lines above the capture the confinement call may sit.
const CONNECTION_CONFINEMENT_WINDOW_LINES: usize = 20;

/// The calls every raw-header capture makes on the client block, in order.
const RAW_HEADER_INGRESS_NORMALIZATION: &[&str] = &[
    "confine_connection_nominated_request_headers(",
    "drop_request_representation_header_aliases(",
    "_early_data_request_header(",
];

#[test]
fn every_raw_header_ingress_normalizes_the_client_block_first() {
    for (frontend, file, capture) in RAW_HEADER_INGRESS_SITES {
        let text = source(file);
        let needle = format!("    {capture}");
        let lines: Vec<&str> = text.lines().collect();
        let sites: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| **line == needle)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            sites.len(),
            1,
            "{frontend}: `{file}` must capture the client header block exactly once"
        );
        let start = sites[0].saturating_sub(CONNECTION_CONFINEMENT_WINDOW_LINES);
        let window: Vec<&str> = lines[start..sites[0]]
            .iter()
            .copied()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        let mut next = 0;
        for call in RAW_HEADER_INGRESS_NORMALIZATION {
            let found = window[next..]
                .iter()
                .position(|line| line.contains(call))
                .unwrap_or_else(|| {
                    panic!("{frontend}: `{file}` must call `{call}..)` in order before the capture")
                });
            next += found + 1;
        }
    }

    // Every function-body capture in production sources is listed above.
    let expected: BTreeSet<(String, String)> = RAW_HEADER_INGRESS_SITES
        .iter()
        .map(|(_, file, capture)| (file.to_string(), capture.to_string()))
        .collect();
    let mut found = BTreeSet::new();
    for (path, text) in production_sources() {
        for line in text.lines() {
            if line.starts_with("    ctx.set_raw_headers(") {
                found.insert((path.clone(), line.trim_start().to_string()));
            }
        }
    }
    assert_eq!(
        found, expected,
        "a raw client-header capture changed; list the new site above"
    );
}

// ---------------------------------------------------------------------------
// Client-selected flavor views that omit route admission policy are refused
// ---------------------------------------------------------------------------
//
// The client picks the native-gRPC or WebSocket plugin view with its own
// headers. The plugin cache marks a view that omits an admission-gating
// instance the route's HTTP view runs
// (`PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY`), and every request
// dispatcher must refuse such a request after resolving the view and before
// the first plugin hook runs. A dispatcher that resolved the view and went
// straight to the hooks would serve the route without that policy.

/// `(dispatcher, source file, function signature)`.
const ROUTE_PROTOCOL_ADMISSION_DISPATCHERS: &[(&str, &str, &str)] = &[
    (
        "H1/H2",
        "src/proxy/mod.rs",
        "async fn handle_proxy_request_inner(",
    ),
    (
        "native H3",
        "src/http3/server.rs",
        "async fn handle_h3_request(",
    ),
];

#[test]
fn every_dispatcher_refuses_a_flavor_view_that_omits_route_admission_policy() {
    for (dispatcher, file, signature) in ROUTE_PROTOCOL_ADMISSION_DISPATCHERS {
        let text = source(file);
        let body = item_body(&text, signature, "\n}\n");
        let position = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("{dispatcher}: `{file}` must contain `{needle}`"))
        };
        let view = position("let plugin_cache_view = ");
        let refusal = position("PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)");
        let first_hook = position("plugin.on_request_received(&mut ctx)");
        assert!(
            view < refusal && refusal < first_hook,
            "{dispatcher}: `{file}` must refuse the omitted-policy view after resolving it \
             and before the first plugin hook"
        );
        assert_eq!(
            body.matches("OMITS_ROUTE_ADMISSION_POLICY").count(),
            1,
            "{dispatcher}: `{file}` must check the omitted-policy bit exactly once"
        );
    }
}

/// The one exemption from that refusal (issue #6110): a bodiless CORS
/// preflight on the plain HTTP view of a gRPC-intended route whose `cors`
/// plugin answers preflights. Each dispatcher evaluates it in the refusal's
/// own condition, after the capability bit, so it can never relax any other
/// check and never runs unless a view is marked. An exempted preflight that no
/// plugin answered is refused right after the `on_request_received` phase, so
/// it never reaches the backend without the route's gRPC-only policy.
#[test]
fn every_dispatcher_exempts_a_cors_preflight_only_inside_the_route_admission_refusal() {
    const EXEMPTION: &str = "grpc_intended_refusal_exempts(";
    const UNANSWERED_PREFLIGHT_REFUSAL: &str = "if cors_preflight_exempted {";
    for (dispatcher, file, signature) in ROUTE_PROTOCOL_ADMISSION_DISPATCHERS {
        let text = source(file);
        let body = item_body(&text, signature, "\n}\n");
        let position = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("{dispatcher}: `{file}` must contain `{needle}`"))
        };
        let refusal = position("PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)");
        let exemption = position(EXEMPTION);
        assert!(
            refusal < exemption && body[refusal..exemption].len() < 96,
            "{dispatcher}: `{file}` must evaluate the preflight exemption in the refusal's \
             own condition, after the capability bit"
        );
        assert_eq!(
            body.matches(EXEMPTION).count(),
            1,
            "{dispatcher}: `{file}` must exempt a CORS preflight exactly once"
        );
        assert!(
            text.contains("is_cors_preflight_request("),
            "{dispatcher}: `{file}` must share the one preflight predicate"
        );
        assert!(
            text.contains("PluginCapabilities::ANSWERS_CORS_PREFLIGHTS)"),
            "{dispatcher}: `{file}` must exempt a preflight only on a view whose `cors` \
             plugin answers it"
        );
        let first_hook = position("plugin.on_request_received(&mut ctx)");
        let unanswered = position(UNANSWERED_PREFLIGHT_REFUSAL);
        // Pre-auth body buffering starts here, so the refusal must come first:
        // it never reads a body, authenticates, or dispatches.
        let authentication_inputs = position("let authenticate_body_requirements");
        assert!(
            first_hook < unanswered && unanswered < authentication_inputs,
            "{dispatcher}: `{file}` must refuse an exempted preflight no plugin answered \
             right after `on_request_received`, before body buffering, authentication or \
             dispatch"
        );
        assert_eq!(
            body.matches(UNANSWERED_PREFLIGHT_REFUSAL).count(),
            1,
            "{dispatcher}: `{file}` must refuse an unanswered preflight exactly once"
        );
    }
}

// ---------------------------------------------------------------------------
// WebSocket Extended CONNECT: 0-RTT gate and session logs use the wire method
// ---------------------------------------------------------------------------
//
// Route `allowed_methods` and plugin method policy evaluate an RFC 8441 /
// RFC 9220 WebSocket as `GET`, the method of the backend handshake. The
// replayable request is still a `CONNECT` stream, so the
// `FERRUM_TLS_EARLY_DATA_METHODS` gate must match `CONNECT` on both
// dispatchers (issue #6107), and the WebSocket session log records keep the
// wire method too.

#[test]
fn h3_early_data_method_gate_runs_before_the_websocket_get_rewrite() {
    let text = source("src/http3/server.rs");
    let body = item_body(&text, "async fn handle_h3_request(", "\n}\n");
    let gate_needle = "if is_early_data && !state.early_data_methods.contains(&method) {";
    let rewrite_needle = "method = \"GET\".to_string();";
    assert_eq!(
        body.matches(gate_needle).count(),
        1,
        "native H3 must check the 0-RTT method allowlist exactly once"
    );
    assert_eq!(
        body.matches(rewrite_needle).count(),
        1,
        "native H3 must rewrite the WebSocket policy method exactly once"
    );
    let gate = body.find(gate_needle).unwrap_or(usize::MAX);
    let rewrite = body.find(rewrite_needle).unwrap_or(0);
    assert!(
        gate < rewrite,
        "native H3 must gate 0-RTT on the wire method before rewriting a WebSocket to `GET`"
    );
}

#[test]
fn h1_h2_early_data_method_gate_matches_the_wire_method() {
    let text = source("src/proxy/mod.rs");
    let body = item_body(&text, "async fn handle_proxy_request_inner(", "\n}\n");
    let rewrite_needle = "method = \"GET\".to_string();";
    let wire_needle = "let wire_method = req.method().as_str();";
    let gate_needle = "!state.early_data_methods.contains(wire_method)";
    for needle in [rewrite_needle, wire_needle, gate_needle] {
        assert_eq!(
            body.matches(needle).count(),
            1,
            "H1/H2: `src/proxy/mod.rs` must contain `{needle}` exactly once"
        );
    }
    assert!(
        !body.contains("early_data_methods.contains(&method)"),
        "H1/H2 must not gate 0-RTT on the policy method, which is `GET` for an RFC 8441 WebSocket"
    );
    // The relayed field is classified once, at ingress. Reading it again at the
    // gate would bring back a second rule about its value or its spelling.
    let classify_needle = "own_upstream_early_data_request_header(req.headers_mut())";
    assert_eq!(
        body.matches(classify_needle).count(),
        1,
        "H1/H2 must classify a relayed `Early-Data` field exactly once"
    );
    assert!(
        !body.contains(".get(\"early-data\")"),
        "H1/H2 must not read `Early-Data` by name after the ingress classification"
    );
    assert!(
        body.find(classify_needle) < body.find(gate_needle),
        "H1/H2 must classify early data before the method gate"
    );
    let rewrite = body.find(rewrite_needle).unwrap_or(usize::MAX);
    let wire = body.find(wire_needle).unwrap_or(0);
    let gate = body.find(gate_needle).unwrap_or(0);
    assert!(
        rewrite < wire && wire < gate,
        "H1/H2 must read the wire method from the request, not the normalized binding"
    );
}

#[test]
fn extended_connect_websocket_session_logs_record_the_wire_method() {
    let proxy = source("src/proxy/mod.rs");
    for needle in [
        "let ws_method = if is_h2_websocket { \"CONNECT\" } else { \"GET\" };",
        "let ws_err_method = if is_h2_websocket { \"CONNECT\" } else { \"GET\" };",
    ] {
        assert_eq!(
            proxy.matches(needle).count(),
            1,
            "H1/H2 WebSocket session records must log `{needle}`"
        );
    }
    let h3 = source("src/http3/websocket.rs");
    assert_eq!(
        h3.matches("http_method: \"CONNECT\".to_string(),").count(),
        3,
        "H3 WebSocket session meta, upgrade summary, and backend-error summary must log CONNECT"
    );
    assert!(
        !h3.contains("http_method: \"GET\""),
        "H3 WebSocket session records must not log the policy method"
    );
}

// ---------------------------------------------------------------------------
// Functional gateway spawners launch the harness-selected binary
// ---------------------------------------------------------------------------
//
// Issue #6379: local `scripts/coverage.sh --functional` builds an instrumented
// gateway under `target/llvm-cov-target/` and selects it only through
// `FERRUM_EDGE_TEST_BIN`. `TestGateway` honored that selection, but bespoke
// spawners resolved a fixed `target/debug` / `target/release` path, so they ran
// a stale ordinary build or failed when only the instrumented build existed.
// `tests/common/gateway_harness.rs` owns resolution; every other functional
// source calls `gateway_binary_path()` or `locate_binary()`.

const GATEWAY_BINARY_HARNESS: &str = "tests/common/gateway_harness.rs";
const FIXED_GATEWAY_BINARY_TOKENS: [&str; 3] = [
    "target/debug/ferrum-edge",
    "target/release/ferrum-edge",
    "CARGO_BIN_EXE_ferrum-edge",
];

#[test]
fn every_functional_gateway_spawner_launches_the_harness_selected_binary() {
    let mut offenders = Vec::new();
    for (path, text) in rust_sources_under(&["tests/functional", "tests/common"]) {
        if path == GATEWAY_BINARY_HARNESS {
            continue;
        }
        for token in FIXED_GATEWAY_BINARY_TOKENS {
            if text.contains(token) {
                offenders.push(format!("{path}: {token}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "resolve the gateway through crate::common::gateway_binary_path() or \
         locate_binary(), not a fixed path: {offenders:#?}"
    );

    let harness = source(GATEWAY_BINARY_HARNESS);
    let candidates = item_body(&harness, "fn explicit_binary_candidates()", "\n}\n");
    assert!(candidates.contains("\"FERRUM_EDGE_TEST_BIN\""));
    let select = item_body(&harness, "pub fn select_gateway_binary(", "\n}\n");
    let explicit_at = select.find("explicit.iter()").expect("explicit lookup");
    let fixed_at = select.find("root.join(").expect("fixed-path fallback");
    assert!(
        explicit_at < fixed_at,
        "an explicit binary must win over a fixed-path build"
    );
    // rustfmt may wrap the call's arguments, so compare without whitespace.
    let locate: String = item_body(&harness, "pub fn locate_binary(", "\n}\n")
        .split_whitespace()
        .collect();
    let delegation: String = "select_gateway_binary(&explicit_binary_candidates(),"
        .split_whitespace()
        .collect();
    assert!(
        locate.contains(&delegation),
        "locate_binary must delegate to select_gateway_binary with the explicit candidates"
    );
    let path = item_body(&harness, "pub fn gateway_binary_path()", "\n}\n");
    assert!(path.contains("locate_binary(false)"));
}

// The feature-gated suites (`secrets_functional`, `service_integration`) are
// outside that harness rule on purpose: they spawn the gateway Cargo built
// with THEIR features, through the compile-time `CARGO_BIN_EXE_ferrum-edge`.
// The secrets startup smoke used a third spelling, walking up from its own
// executable to a sibling `ferrum-edge`. That depends on Cargo's target
// directory layout: Cargo 1.100 moved test executables out of
// `target/<profile>/deps/`, the walk found nothing, and all four smokes failed
// on `main` as "binary not found".
//
// The scan covers the files inside the two suite directories only. Both suites
// also compile the shared `tests/scaffolding` helpers through `#[path]`, and
// those legitimately re-execute the test executable for their child fixtures;
// they stay out of the scan. Inside the suite directories only the files named
// in `FEATURE_SUITE_SELF_REEXEC` have that reason, so any other file that reads
// the test executable's path is that spelling again. The match is textual and
// deliberately broad (a comment trips it too): if another suite-local test needs
// to re-execute itself, exempt that file by name rather than loosening the rule
// for the gateway locator.

const FEATURE_SUITE_SOURCES: [&str; 2] = ["tests/secrets_functional", "tests/service_integration"];
/// Suite-local tests that run themselves in a child process: the AWS SDK reads
/// its trust store once per process, so each client needs a process of its own.
const FEATURE_SUITE_SELF_REEXEC: [&str; 1] = ["tests/secrets_functional/aws_backend.rs"];
const SECRETS_STARTUP_SMOKE: &str = "tests/secrets_functional/startup_smoke.rs";

#[test]
fn feature_suite_gateway_spawners_use_the_binary_cargo_built_for_them() {
    let offenders: Vec<String> = rust_sources_under(&FEATURE_SUITE_SOURCES)
        .into_iter()
        .filter(|(path, text)| {
            text.contains("current_exe(") && !FEATURE_SUITE_SELF_REEXEC.contains(&path.as_str())
        })
        .map(|(path, _)| path)
        .collect();
    assert!(
        offenders.is_empty(),
        "resolve the gateway with env!(\"CARGO_BIN_EXE_ferrum-edge\"), not from the test \
         executable's own location, which follows Cargo's target layout (a suite-local \
         self re-exec needs a named exemption in this test): {offenders:#?}"
    );

    let smoke = source(SECRETS_STARTUP_SMOKE);
    let locate = item_body(&smoke, "fn locate_binary()", "\n}\n");
    assert!(
        locate.contains("env!(\"CARGO_BIN_EXE_ferrum-edge\")"),
        "the secrets startup smoke must spawn the binary Cargo built with its features"
    );
}

// ---------------------------------------------------------------------------
// Thread-local tracing captures register the process-wide interest floor
// ---------------------------------------------------------------------------
//
// tracing-core caches each callsite's interest the first time it is hit. While
// at most one dispatcher is registered it computes that interest from the
// HITTING thread's default dispatcher alone, so a sibling test with no
// subscriber that reaches a callsite first caches `never` for it, and the
// capturing test's own event at that callsite is then skipped before its
// thread-local subscriber is consulted. That emptied two captures in CI
// (`test_proxy_allowed_ws_origins_load_warns_once_per_proxy` got zero warnings
// because the sibling star-proxy load test hits the same `warn!`, and
// `ceiling_refusal_warning_is_rate_limited_but_metric_is_exact` saw no
// refusal warning). The remedy is the shared floor
// (`tests/support/diagnostic_interest.rs` via `ensure_interest_floor()`, or
// `plugin_utils::install_interest_floor()` in the plugin targets) registered
// before the capture dispatch is built. Every capture install in the unit and
// integration suites must be preceded by one inside the same function.

const TRACING_CAPTURE_INSTALL_TOKENS: [&str; 5] = [
    "subscriber::set_default(",
    "subscriber::with_default(",
    "dispatcher::with_default(",
    // Registering the dispatch is what rebuilds the interest cache, so the
    // floor must come before it, in any spelling (`tracing::Dispatch::new(`
    // or a bare `Dispatch::new(` after `use tracing::Dispatch`).
    "Dispatch::new(",
    // `WithSubscriber::with_subscriber` sets the dispatch as the polling
    // thread's default on every poll of the wrapped future.
    ".with_subscriber(",
];

/// The suites' sources, including the shared capture helpers they compile in.
const TRACING_CAPTURE_SCAN_DIRS: [&str; 4] = [
    "tests/unit",
    "tests/integration",
    "tests/common",
    "tests/support",
];

/// Files exempt from the scan: this guard, and the floor itself (its own
/// `Dispatch::new(InterestFloorSubscriber)`, its silent-sibling canary, and
/// the regression macro that runs a caller's capture helper).
const TRACING_CAPTURE_SCAN_EXEMPT_FILES: [&str; 2] = [
    "tests/unit/gateway_core/shared_invariant_parity_tests.rs",
    "tests/support/diagnostic_interest.rs",
];

/// Installs that are not captures: a `NoSubscriber` silences a callsite and
/// never reads output back, and a capture-local floor dispatch (bound as
/// `_interest_floor`, as `plugin_cache_tests` does) IS the floor.
const TRACING_NON_CAPTURE_INSTALLS: [&str; 2] =
    ["tracing::subscriber::NoSubscriber", "let _interest_floor ="];

/// Evidence, on a non-comment line inside the installing function, that a
/// floor is registered: a call statement or a bound floor dispatch.
const TRACING_INTEREST_FLOOR_MARKERS: [&str; 2] = ["interest_floor();", "let _interest_floor ="];

/// Whether a source line declares a function item (`fn`, optionally after
/// visibility and `async`/`const`/`unsafe`), as opposed to mentioning `fn `.
fn declares_fn(line: &str) -> bool {
    let mut rest = line.trim_start();
    loop {
        let before = rest;
        for prefix in [
            "pub(crate) ",
            "pub(super) ",
            "pub ",
            "async ",
            "const ",
            "unsafe ",
        ] {
            if let Some(stripped) = rest.strip_prefix(prefix) {
                rest = stripped;
            }
        }
        if rest == before {
            return rest.starts_with("fn ");
        }
    }
}

#[test]
fn every_tracing_capture_registers_the_interest_floor_first() {
    let mut offenders = Vec::new();
    let mut installs = 0usize;
    for (path, text) in rust_sources_under(&TRACING_CAPTURE_SCAN_DIRS) {
        if TRACING_CAPTURE_SCAN_EXEMPT_FILES.contains(&path.as_str()) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for token in TRACING_CAPTURE_INSTALL_TOKENS {
            for (at, _) in text.match_indices(token) {
                // `MeshRouteDispatch::new(` and the like are not tracing.
                if text[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
                {
                    continue;
                }
                let line_idx = text[..at].matches('\n').count();
                let line = lines[line_idx];
                if line.trim_start().starts_with("//")
                    || TRACING_NON_CAPTURE_INSTALLS
                        .iter()
                        .any(|exempt| line.contains(exempt))
                {
                    continue;
                }
                installs += 1;
                let fn_line = (0..=line_idx)
                    .rev()
                    .find(|&i| declares_fn(lines[i]))
                    .unwrap_or(0);
                let floored = lines[fn_line..=line_idx]
                    .iter()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .any(|l| {
                        TRACING_INTEREST_FLOOR_MARKERS
                            .iter()
                            .any(|marker| l.contains(marker))
                    });
                if !floored {
                    offenders.push(format!("{path}:{}: {}", line_idx + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        installs > 0,
        "the scan must find the suites' tracing capture installs"
    );
    assert!(
        offenders.is_empty(),
        "call crate::diagnostic_test_interest::ensure_interest_floor(); (or \
         plugin_utils::install_interest_floor();) as a statement in the \
         installing function, before installing a thread-local tracing \
         capture: {offenders:#?}"
    );
}

// ---------------------------------------------------------------------------
// Stream per-port LB lane admission: TCP, UDP/DTLS, mesh raw-TCP egress, mesh
// UDP egress. The four paths once carried their own copies of this decision
// and drifted (per-port `LEAST_CONN`, the subset refinement). The behaviour of
// the shared `backend_dispatch::stream_port_lane` is pinned in
// `stream_port_lane_tests.rs`; this table pins that every stream path calls
// it, with the selection subset it actually selects from, and keeps no copy.
// ---------------------------------------------------------------------------

/// `(path, selection_subset argument)` for every stream path that selects a
/// load-balanced target. Only TCP selects inside a route subset:
/// `upstream_subset` is a validation error on udp/dtls, and mesh relay proxies
/// select from the entry upstream.
const STREAM_PORT_LANE_SITES: &[(&str, &str)] = &[
    ("src/proxy/tcp_proxy.rs", "proxy.upstream_subset.as_deref()"),
    ("src/proxy/udp_proxy.rs", "None"),
    ("src/proxy/mesh_tcp_egress.rs", "None"),
    ("src/proxy/mesh_udp_capture.rs", "None"),
];

/// The top-level arguments of every `stream_port_lane(` call in `text`.
fn stream_port_lane_call_args(text: &str) -> Vec<Vec<String>> {
    const CALL: &str = "backend_dispatch::stream_port_lane(";
    let mut calls = Vec::new();
    for (at, _) in text.match_indices(CALL) {
        let bytes = text.as_bytes();
        let open = at + CALL.len() - 1;
        let close = after_matching_close(bytes, open) - 1;
        let compact: String = text[open + 1..close].split_whitespace().collect();
        let mut depth = 0i32;
        let mut start = 0;
        let mut args = Vec::new();
        for (i, c) in compact.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    args.push(compact[start..i].to_string());
                    start = i + 1;
                }
                _ => {}
            }
        }
        if start < compact.len() {
            args.push(compact[start..].to_string());
        }
        calls.push(args);
    }
    calls
}

#[test]
fn every_stream_path_admits_its_port_lane_through_the_shared_policy() {
    for &(path, subset) in STREAM_PORT_LANE_SITES {
        let production = without_cfg_test_items(&source(path));
        let calls = stream_port_lane_call_args(&production);
        assert_eq!(
            calls.len(),
            1,
            "{path} must make exactly one production per-port lane decision \
             through backend_dispatch::stream_port_lane"
        );
        assert_eq!(
            calls[0].last().map(String::as_str),
            Some(subset),
            "{path} must pass its own selection subset explicitly"
        );
        for copy in [
            "override_config.locality_lb_setting.is_some()",
            "HashOnStrategy::Ip",
            "LoadBalancerAlgorithm::LeastLatency",
        ] {
            assert!(
                !production.contains(copy),
                "{path} re-implements part of the stream lane policy (`{copy}`); \
                 call backend_dispatch::stream_port_lane instead"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// hyper HTTP/2 client builders configured from `PoolConfig`
// ---------------------------------------------------------------------------
//
// Issue #5464: every hyper-based backend H2 client must pass
// `pool_config.http2_adaptive_window`. The direct-H2, gRPC, mesh-mTLS and
// nested-HBONE gRPC builders used to be four hand-written copies; they now
// call `pool::hyper_h2_client_builder`, whose behaviour is pinned in
// `h2_client_builder_tests.rs`. Issue #7071 removed the per-site keepalive and
// initial-send-stream options, so every site gets identical wire settings and a
// pool key built from the same `PoolConfig` describes what was dialed. This
// table pins that each site calls the shared builder with the `PoolConfig`
// alone and that no site builds its own `PoolConfig`-driven hyper H2 client.

/// `(path, number of shared-builder calls)`.
const H2_CLIENT_BUILDER_SITES: &[(&str, usize)] = &[
    ("src/proxy/http2_pool.rs", 1),
    ("src/proxy/mesh_mtls_pool.rs", 1),
    ("src/proxy/grpc_proxy.rs", 2),
];

#[test]
fn every_pool_config_h2_client_uses_the_shared_builder_with_no_site_options() {
    const CALL: &str = "crate::pool::hyper_h2_client_builder(";
    let args_at = |text: &str, at: usize| -> String {
        let open = at + CALL.len() - 1;
        let close = after_matching_close(text.as_bytes(), open);
        text[open..close].split_whitespace().collect()
    };

    for &(path, calls) in H2_CLIENT_BUILDER_SITES {
        let production = without_cfg_test_items(&source(path));
        let found: Vec<_> = production.match_indices(CALL).collect();
        assert_eq!(found.len(), calls, "{path}: shared H2 builder calls");
        for (at, _) in found {
            let args = args_at(&production, at);
            assert!(
                !args.contains(','),
                "{path}: the shared H2 builder takes the `PoolConfig` alone, got \
                 {args}; a per-site wire difference would let a pool key and the \
                 connection it names disagree (issue #7071)"
            );
        }
    }

    // gRPC: both the pooled direct dial (`build_h2_builder`) and the
    // nested-HBONE dial build through the shared helper.
    let grpc = without_cfg_test_items(&source("src/proxy/grpc_proxy.rs"));
    for (site, body) in [
        (
            "gRPC pool",
            item_body(&grpc, "fn build_h2_builder(", "\n    }\n"),
        ),
        (
            "nested-HBONE gRPC dial",
            item_body(&grpc, "async fn open_hbone_grpc_sender(", "\n}\n"),
        ),
    ] {
        assert!(body.contains(CALL), "{site} must use the shared H2 builder");
    }

    // No PoolConfig-driven hyper H2 client is hand-built anywhere else. The
    // Unix-socket h2c client uses fixed constants, not `PoolConfig`, and the
    // frontend H2 *server* builders in `proxy/mod.rs` use their own env
    // settings; neither reads `pool_config.http2_adaptive_window`.
    for (path, text) in production_sources() {
        if path == "src/pool/mod.rs" {
            continue;
        }
        let production = without_cfg_test_items(&text);
        assert!(
            !production.contains(".adaptive_window(pool_config.http2_adaptive_window)"),
            "{path} hand-builds a PoolConfig-driven hyper H2 client; call \
             crate::pool::hyper_h2_client_builder instead"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #7075: control-plane and platform copies of one rule
// ---------------------------------------------------------------------------

/// `FERRUM_MESH_CA_BOOTSTRAP_DEV` is read in exactly one place,
/// `identity::ca::bootstrap::dev_bootstrap_opted_in`, which `bootstrap_allowed`,
/// `bootstrap_dev_root`, and the `EnvConfig` validation gate all call. A second
/// inline read could drift to a different spelling.
#[test]
fn mesh_ca_bootstrap_dev_opt_in_has_one_reader() {
    let mut readers = Vec::new();
    for (path, text) in production_sources() {
        let production = without_cfg_test_items(&text);
        let reads = production
            .matches("var(\"FERRUM_MESH_CA_BOOTSTRAP_DEV\")")
            .count();
        if reads > 0 {
            readers.push((path, reads));
        }
    }
    assert_eq!(
        readers,
        vec![("src/identity/ca/bootstrap.rs".to_string(), 1)],
        "read FERRUM_MESH_CA_BOOTSTRAP_DEV only through \
         identity::ca::bootstrap::dev_bootstrap_opted_in"
    );
    let bootstrap = source("src/identity/ca/bootstrap.rs");
    let helper = item_body(&bootstrap, "pub fn dev_bootstrap_opted_in(", "\n}");
    assert!(helper.contains("var(\"FERRUM_MESH_CA_BOOTSTRAP_DEV\")"));
    for caller in ["pub fn bootstrap_allowed(", "pub fn bootstrap_dev_root("] {
        let body = item_body(&bootstrap, caller, "\n}");
        assert!(body.contains("dev_bootstrap_opted_in()"), "{caller}");
    }
    assert!(
        source("src/config/env_config.rs")
            .contains("crate::identity::ca::bootstrap::dev_bootstrap_opted_in()"),
        "EnvConfig validation must share the bootstrap opt-in read"
    );
}

/// `SpireAgentCa` consumes the shared Workload API fetch loop rather than a
/// private copy, so it inherits the loop's telemetry fixes (`0afac83f7`): the
/// `spire_agent` CA-health series exists before the first connect, and a clean
/// stream end counts as a rotation failure.
#[test]
fn spire_agent_ca_x509_stream_is_the_shared_workload_api_fetch_loop() {
    let spire = without_cfg_test_items(&source("src/identity/ca/spire.rs"));
    assert!(spire.contains("spawn_fetch_loop_with_handle("));
    assert!(spire.contains("metrics_source: FetchLoopMetricsSource::SpireAgent"));
    assert!(
        !spire.contains("fetch_x509_svid_stream("),
        "SpireAgentCa must not open its own FetchX509SVID stream"
    );
    let fetch_loop = source("src/identity/workload_api/fetch_loop.rs");
    let main = item_body(&fetch_loop, "async fn fetch_loop_main(", "\n}");
    assert!(main.contains("config.metrics_source.set_ca_health(false);"));
    assert!(main.contains("if !failure_recorded {"));
}

/// All three mesh configuration clients dial through the one helper that bounds
/// the connection as a whole. A bare `endpoint.connect()` is bounded for TCP
/// only: a peer that accepts and then stalls the TLS handshake would hold the
/// client forever. The bound equals the DP ConfigSync client's.
#[test]
fn mesh_config_clients_dial_through_the_bounded_connect_helper() {
    for client in ["native_client", "xds_client", "stock_xds_client"] {
        let path = format!("src/modes/mesh/config_consumer/{client}.rs");
        let production = without_cfg_test_items(&source(&path));
        assert!(
            production.contains("connect_mesh_config_stream(&endpoint,"),
            "{path} must dial through connect_mesh_config_stream"
        );
        let compact: String = production.split_whitespace().collect();
        assert!(
            !compact.contains("endpoint.connect()"),
            "{path} must not dial without the whole-connection bound"
        );
    }
    let policy = source("src/modes/mesh/config_consumer/stream_lifecycle.rs");
    assert!(policy.contains("tokio::time::timeout(timings.connect, endpoint.connect())"));
    assert!(policy.contains("pub const MESH_CONFIG_STREAM_CONNECT_TIMEOUT_SECS: u64 = 20;"));
    assert!(
        source("src/grpc/dp_client.rs").contains(
            "const CONFIGSYNC_CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);"
        )
    );
}

/// Remote control-plane URLs are logged in the same structural
/// `scheme://host[:port]/redacted` form as notification and observability
/// endpoints: no userinfo, path, query, or fragment survives.
#[test]
fn remote_control_plane_url_logs_use_structural_endpoint_redaction() {
    use ferrum_edge::plugins::utils::redacted_endpoint_url_str;

    for (url, expected) in [
        (
            "https://user:pw@cp.example:8443/tenant-secret?token=x#frag",
            "https://cp.example:8443/redacted",
        ),
        (
            "http://user@cp.example/tenant-secret?token=x",
            "http://cp.example/redacted",
        ),
        ("https://cp.example", "https://cp.example/redacted"),
        ("not a url", "redacted-host/redacted"),
    ] {
        let rendered = redacted_endpoint_url_str(url);
        assert_eq!(rendered, expected, "{url}");
        for leaked in ["user", "pw", "tenant-secret", "token", "frag"] {
            assert!(!rendered.contains(leaked), "{url} leaked {leaked}");
        }
    }
    let multicluster = without_cfg_test_items(&source("src/modes/mesh/multicluster.rs"));
    let sanitizer = item_body(&multicluster, "fn sanitize_url_for_logging(", "\n}");
    assert!(
        sanitizer.contains("log_helpers::redacted_endpoint_url_str(url)"),
        "remote CP URL logging must delegate to the shared structural redaction"
    );
}

/// Accept-any verifiers live in `crate::tls::NoVerifier` (base provider) or
/// derive their schemes from the provider their client is built from. No
/// production `ServerCertVerifier` hard-codes a scheme list, and the CLI keeps
/// no private copy of `NoVerifier`.
#[test]
fn no_production_certificate_verifier_hard_codes_its_signature_schemes() {
    const SIGNATURE: &str = "fn supported_verify_schemes(";
    let mut checked = 0;
    for (path, text) in production_sources() {
        let production = without_cfg_test_items(&text);
        for (at, _) in production.match_indices(SIGNATURE) {
            let rest = &production[at + SIGNATURE.len()..];
            let body = rest.split("fn ").next().unwrap_or(rest);
            assert!(
                !body.contains("SignatureScheme::"),
                "{path}: supported_verify_schemes must come from a crypto provider or \
                 an inner verifier, not a fixed list"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 5,
        "expected the production verifiers, found {checked}"
    );
    let cli = without_cfg_test_items(&source("src/cli.rs"));
    assert!(
        !cli.contains("ServerCertVerifier for"),
        "src/cli.rs must use crate::tls::NoVerifier instead of a private verifier"
    );
    assert!(cli.contains(".without_server_verification()"));
    let sessions = source("src/tls/client_sessions.rs");
    assert!(sessions.contains("Arc::new(crate::tls::NoVerifier)"));
}

/// The final-request-body hook-context hand-back lives in one
/// `RequestContext` method (issue #7223). No production path or test seam
/// re-implements the swap field by field, so a field added to the hand-back
/// cannot be forgotten on one dispatch path.
#[test]
fn final_request_body_hook_context_hand_back_has_one_implementation() {
    let mut adopters = 0;
    for (path, text) in production_sources() {
        if path == "src/plugins/mod.rs" {
            continue;
        }
        let production = without_cfg_test_items(&text);
        for piecemeal in [
            "adopt_final_request_body_hook_terminals(",
            "adopt_final_request_body_hook_plugin_state(",
            ".waf_metadata_initialized = ",
        ] {
            assert!(
                !production.contains(piecemeal),
                "{path}: hand a final-request-body hook context back through \
                 `RequestContext::adopt_final_request_body_hook_context`, not `{piecemeal}`"
            );
        }
        adopters += production
            .matches("adopt_final_request_body_hook_context(")
            .count();
    }
    assert!(
        adopters >= 6,
        "expected the five proxy dispatch sites and the `_test_support` seam, found {adopters}"
    );
}

/// NodeWaypoint per-destination authorization (issue #7383): every place that
/// decides which destination a carried VirtualService route reaches must
/// consult the request's per-destination verdicts before the blanket
/// single-destination guard. The siblings are route dispatch's matched-rule
/// admission, its early route-total preview, the dispatch finalizer's
/// weighted-split leg selection (issue #7387), and proxy core's final check in
/// the one `before_proxy` runner every transport (H1/H2, native gRPC,
/// WebSocket, H3, deferred passes) converges on. A new call site of the
/// blanket guard, or a runner without the final check, fails here.
/// Issue #7387: a `mesh_route_dispatch` instance can reach destinations
/// through `weighted_splits` legs as well as through rule destinations. Every
/// place that enumerates the destinations an instance names must read both,
/// or a leg is left unauthorized (candidate threading), un-probed (HBONE
/// capability enrollment), pruned (route upstream references), deletable
/// while referenced (store references, API-spec replacement), dangling
/// (runtime and admin-write reference validation), untracked (adaptive
/// concurrency route-override destinations), or uncounted against the
/// per-route candidate bound (slice binding), or missing from the route's
/// RequestAuthentication set (destination scoping). The split upstream itself
/// keeps only its Service legs' workloads, so no enumerator may stand it in
/// for an external leg.
#[test]
fn mesh_route_dispatch_destination_enumerators_cover_weighted_split_legs() {
    let mesh = source("src/modes/mesh/mod.rs");
    let slice = source("src/modes/mesh/slice.rs");
    let proxy = source("src/proxy/mod.rs");
    let dispatch = source("src/plugins/mesh_route_dispatch.rs");
    let store_policy = source("src/config/store_policy.rs");
    let crud = source("src/admin/crud.rs");
    let cache = source("src/plugin_cache.rs");
    for (file, text, signature, needle) in [
        (
            "src/proxy/mod.rs",
            &proxy,
            "pub(crate) fn validate_mesh_route_dispatch_upstream_references(",
            ".weighted_splits",
        ),
        (
            "src/admin/crud.rs",
            &crud,
            "pub(crate) async fn validate_mesh_route_dispatch_plugin_upstream_references(",
            ".weighted_splits",
        ),
        (
            "src/config/store_policy.rs",
            &store_policy,
            "pub fn mesh_route_dispatch_referenced_upstream(",
            ".referenced_upstream_ids()",
        ),
        (
            "src/plugin_cache.rs",
            &cache,
            "fn collect_route_override_destinations(",
            "\"weighted_splits\"",
        ),
        (
            "src/plugin_cache.rs",
            &cache,
            "fn route_override_destination_fingerprint(",
            "\"weighted_splits\"",
        ),
        (
            "src/modes/mesh/mod.rs",
            &mesh,
            "fn thread_node_waypoint_route_branches_to_authz(",
            "\"weighted_splits\"",
        ),
        (
            "src/modes/mesh/mod.rs",
            &mesh,
            "fn bind_carried_http_routes_to_node_waypoint_transport(",
            "leg_dispatched",
        ),
        (
            "src/modes/mesh/slice.rs",
            &slice,
            "pub(crate) fn mesh_route_dispatch_rule_upstream_ids(",
            "\"weighted_splits\"",
        ),
        (
            "src/proxy/mod.rs",
            &proxy,
            "fn collect_mesh_route_dispatch_capability_targets(",
            ".weighted_splits",
        ),
        (
            "src/plugins/mesh_route_dispatch.rs",
            &dispatch,
            "pub fn references_upstream_id(",
            "self.referenced_upstream_ids()",
        ),
        (
            "src/plugins/mesh_route_dispatch.rs",
            &dispatch,
            "pub fn referenced_upstream_ids(",
            "self.weighted_splits",
        ),
    ] {
        assert!(
            item_body(text, signature, "\n    }\n").contains(needle)
                || item_body(text, signature, "\n}\n").contains(needle),
            "{file}: `{signature}` must enumerate weighted-split legs too"
        );
    }
    assert!(
        item_body(
            &mesh,
            "fn scope_request_auth_to_node_waypoint_destinations(",
            "\n}\n",
        )
        .contains("\"weighted_splits\""),
        "RequestAuthentication scoping must expand a weighted split into its legs"
    );
}

#[test]
fn node_waypoint_route_branch_verdicts_gate_every_destination_decision() {
    let proxy = admission_source_without_line_comments(&source("src/proxy/mod.rs"));
    let runner = item_body(
        &proxy,
        "pub(crate) async fn run_before_proxy_hooks_for_backend_path_policy(",
        "\n}",
    );
    assert!(
        runner.contains("enforce_node_waypoint_route_branch_for_effective_destination("),
        "the shared before_proxy runner must admit the reached destination on its own verdict"
    );

    let dispatch = source("src/plugins/mesh_route_dispatch.rs");
    let production = dispatch
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .expect("dispatch source");
    let production = admission_source_without_line_comments(production);
    let guard_calls = production
        .matches("reject_node_waypoint_authz_destination_override(")
        .count();
    assert_eq!(
        guard_calls, 2,
        "the blanket guard is defined once and reached only through the verdict-aware wrapper"
    );
    let finalize = item_body(
        &production,
        "pub(crate) async fn finalize_node_waypoint_route_branch(",
        "\n}",
    );
    assert!(
        finalize.contains("admit_node_waypoint_route_branch_for_effective_destination(ctx"),
        "the group-level admission must judge the destination every instance selected"
    );
    let cache = admission_source_without_line_comments(&source("src/plugin_cache.rs"));
    let finalizer = item_body(
        &cache,
        "impl Plugin for MeshRouteDispatchFinalizer {",
        "\n}",
    );
    assert!(
        finalizer.contains("finalize_node_waypoint_route_branch(ctx, headers)"),
        "the dispatch finalizer must admit the selected destination after the last instance"
    );
    // Issue #7387: a weighted split dispatched leg by leg resolves to its leg
    // in the finalizer, once routing is final and BEFORE the destination is
    // admitted, so the leg (never the split, never an unselected leg) is what
    // the finalizer and proxy core judge.
    let leg_selection = finalizer
        .find("select_weighted_split_leg(")
        .expect("the dispatch finalizer must resolve weighted splits to a leg");
    let admission = finalizer
        .find("finalize_node_waypoint_route_branch(ctx, headers)")
        .expect("admission call");
    assert!(
        leg_selection < admission,
        "the leg is selected before the group's destination is admitted"
    );
    assert_eq!(
        production.matches("fn select_weighted_split_leg(").count(),
        1,
        "weighted-split legs are selected in one place"
    );
    assert!(
        item_body(
            &production,
            "pub(crate) fn select_weighted_split_leg(",
            "\n}"
        )
        .contains("reject_unauthorized_node_waypoint_rule_destination(ctx, &leg.destination)"),
        "a selected leg passes the same verdict-aware guard as a matched rule"
    );
    let preview = item_body(
        &production,
        "fn node_waypoint_rule_destination_vetoed(",
        "\n}",
    );
    assert!(
        preview.contains("reject_unauthorized_node_waypoint_rule_destination(ctx, destination)"),
        "the preview must follow the same per-rule decision as execution"
    );
    assert!(
        item_body(&production, "fn rule_answers_before_dispatch(", "\n}")
            .contains("node_waypoint_rule_destination_vetoed(ctx, &rule.destination)"),
        "early route-total planning must use the verdict-aware preview"
    );
    assert_eq!(
        production
            .matches("reject_unauthorized_node_waypoint_rule_destination(")
            .count(),
        4,
        "matched-rule admission, the preview and weighted-split leg selection share the \
         verdict-aware check (definition + three calls)"
    );
    assert_eq!(
        production
            .matches("admit_node_waypoint_route_branch_for_effective_destination(")
            .count(),
        1,
        "no single dispatch instance may admit an intermediate destination"
    );
}

// ---- `allowed_ws_origins` grandfathering warning vs admission refusal ----

/// Every production caller of whole-config field validation, split by whether
/// it may emit the #5454 `allowed_ws_origins` grandfathering warning
/// ("stored database/control-plane config is still loaded").
///
/// Load paths (database, CP, DP, the pre-swap guard) keep the warning. A path
/// that refuses `*` / non-origin entries must not emit it: file mode refuses
/// before its pipeline runs (issue #7218), and Admin API restore validates
/// through the admission variant. A new caller fails here until it is placed
/// in one column, so a refusing path cannot silently pick up a false warning.
#[test]
fn allowed_ws_origins_grandfathering_warning_never_precedes_an_admission_refusal() {
    // The `_for_generated` form is the same warning variant with the
    // trusted mesh-generated plaintext verify finding skipped (issue #7770).
    const WARNING_CALLS: [&str; 2] = [
        ".validate_all_fields_with_ip_policy(",
        ".validate_all_fields_with_ip_policy_for_generated(",
    ];
    const ADMISSION_CALL: &str = ".validate_all_fields_for_admission_with_ip_policy(";
    // (file, warning-variant call sites, admission-variant call sites)
    let expected: BTreeMap<&str, (usize, usize)> = BTreeMap::from([
        // Restore: refuses through `allowed_ws_origins_admission_errors`.
        ("src/admin/mod.rs", (0, 1)),
        // `validate_all_fields` delegating to the warning variant.
        ("src/config/types.rs", (1, 0)),
        // The pipeline step dispatching to either variant.
        ("src/config/validation_pipeline.rs", (1, 1)),
        // File mode: reached only after the admission refusal (pinned below).
        ("src/config/file_loader.rs", (1, 0)),
        // Database and CP loads and the pre-swap guard keep #5454. The DP
        // snapshot gate uses the node-independent variant (pinned below) and
        // reaches the warning through the pre-swap guard (issue #7858).
        ("src/config/db_loader.rs", (1, 0)),
        ("src/config/mongo_store.rs", (1, 0)),
        ("src/modes/control_plane.rs", (1, 0)),
        ("src/proxy/mod.rs", (1, 0)),
    ]);
    // `validate_all_fields` delegates to the warning variant. No production
    // caller may use it, so every caller names a variant and lands in the
    // table below.
    const PLAIN_CALL: &str = ".validate_all_fields(";
    let sources = production_sources();
    let plain_callers: Vec<&str> = sources
        .iter()
        .filter(|(_, text)| text.contains(PLAIN_CALL))
        .map(|(path, _)| path.as_str())
        .collect();
    assert!(
        plain_callers.is_empty(),
        "production code must call a named field-validation variant, not \
         `validate_all_fields`: {plain_callers:?}"
    );
    let actual: BTreeMap<String, (usize, usize)> = sources
        .into_iter()
        .filter_map(|(path, text)| {
            let counts = (
                WARNING_CALLS
                    .iter()
                    .map(|call| text.matches(call).count())
                    .sum::<usize>(),
                text.matches(ADMISSION_CALL).count(),
            );
            (counts != (0, 0)).then_some((path, counts))
        })
        .collect();
    let expected: BTreeMap<String, (usize, usize)> = expected
        .into_iter()
        .map(|(path, counts)| (path.to_string(), counts))
        .collect();
    assert_eq!(
        actual, expected,
        "classify every whole-config field-validation caller: a path that refuses \
         `allowed_ws_origins` `*` must use the admission variant or refuse first"
    );

    let restore = source("src/admin/mod.rs");
    let restore = item_body(&restore, "fn restore_candidate_validation_errors(", "\n}");
    let admission = restore
        .find(ADMISSION_CALL)
        .expect("restore validates through the admission variant");
    let refusal = restore
        .find("candidate.allowed_ws_origins_admission_errors()")
        .expect("restore refuses `*` / non-origin entries");
    assert!(
        admission < refusal,
        "restore keeps its error order: pipeline first, admission refusal last"
    );

    let file_loader = source("src/config/file_loader.rs");
    let core = item_body(&file_loader, "fn decode_and_validate_document(", "\n}");
    let refusal = core
        .find("config.allowed_ws_origins_admission_errors()")
        .expect("file mode refuses `*` / non-origin entries");
    let pipeline = core
        .find(WARNING_CALLS[0])
        .expect("file mode runs the field validators");
    assert!(
        refusal < pipeline,
        "file mode must refuse before the warning-emitting field validators run"
    );
}

/// Issue #7858: the DP FULL_SNAPSHOT gate refuses only on field errors that are
/// the same on every node. Backend TLS file reads, certificate dates and this
/// node's egress policy are warn-only in the pre-swap guard for snapshots and
/// deltas alike; a snapshot gate that refused on them would let a DP apply a
/// proxy by DELTA and then refuse every later snapshot that carries it.
#[test]
fn dp_snapshot_gate_refuses_only_on_node_independent_field_errors() {
    let dp_client = source("src/grpc/dp_client.rs");
    assert_eq!(
        dp_client
            .matches(".validate_all_fields_without_node_local_checks()")
            .count(),
        1,
        "the DP snapshot gate screens fields with the node-independent variant"
    );
    for node_local in [
        ".validate_all_fields_with_ip_policy(",
        ".validate_all_fields_for_admission_with_ip_policy(",
        ".validate_all_fields(",
    ] {
        assert!(
            !dp_client.contains(node_local),
            "dp_client must not gate a snapshot on node-local field checks: {node_local}"
        );
    }

    // The pre-swap guard still runs the full check, warn-only, before any
    // refusing validator, for snapshots and deltas alike. It uses the
    // `_for_generated` form of the load variant, which only skips the trusted
    // mesh-generated plaintext verify finding (issue #7770).
    let proxy = source("src/proxy/mod.rs");
    let guard = item_body(
        &proxy,
        "fn validate_full_config_with_mesh_ids(",
        "\n    }\n",
    );
    let full = guard
        .find(".validate_all_fields_with_ip_policy_for_generated(")
        .expect("the pre-swap guard runs the node-local field checks");
    let warn = guard[full..]
        .find("warn!(")
        .expect("the pre-swap guard reports node-local field errors");
    let first_reject = guard
        .find("errors.extend(")
        .expect("the pre-swap guard has refusing validators");
    assert!(
        full + warn < first_reject,
        "node-local field errors are warned about before the refusing validators run"
    );
    let warn_block = &guard[full..first_reject];
    assert!(
        !warn_block.contains("errors.push(") && !warn_block.contains("return Err"),
        "node-local field errors must never refuse the candidate"
    );
}

/// Issue #7395 (from the #7387 round-four design): DestinationRule host
/// matching has ONE implementation, with Istio wildcard semantics.
/// DestinationRule application (`apply_destination_rules`, through its
/// `(tier, specificity)` winner), the NodeWaypoint carried-route binding
/// (which decides that an external host's rule needs its own residual leg)
/// and the ServiceWaypoint slice narrowing all select rules through
/// `destination_rule_host_specificity`; a second, exact-only matcher dropped
/// every wildcard rule (ServiceWaypoint) or isolated a wildcard-governed leg
/// that never received its rule. No hand-rolled wildcard test and no
/// wildcard refusal may reappear beside them.
#[test]
fn destination_rule_host_matching_has_one_implementation() {
    let mesh = source("src/modes/mesh/mod.rs");
    let slice = source("src/modes/mesh/slice.rs");
    for (text, signature, needle) in [
        (
            &mesh,
            "fn destination_rules_naming_host<'a>(",
            "destination_rule_host_specificity(",
        ),
        (
            &mesh,
            "fn destination_rule_winner_candidate(",
            "host.specificity(dr)",
        ),
        (
            &mesh,
            "pub(crate) fn apply_destination_rules_with_tenant_file_roots(",
            "destination_rule_winner_candidate(",
        ),
        (
            &mesh,
            "pub(crate) fn apply_destination_rules_with_tenant_file_roots(",
            "host.specificity(dr)",
        ),
        (
            &mesh,
            "impl DestinationRuleMatchHost<'_> {",
            "destination_rule_host_specificity(",
        ),
        (
            &slice,
            "fn destination_rule_matches_admitted_service(",
            "super::destination_rule_host_specificity(",
        ),
        (
            &slice,
            "fn wildcard_destination_rule_admitted_destination<F>(",
            "super::destination_rule_host_specificity(",
        ),
    ] {
        let body = item_body(text, signature, "\n}\n");
        assert!(
            body.contains(needle),
            "`{signature}` must select DestinationRules through `{needle}`"
        );
        assert!(
            !body.contains("strip_prefix('*')")
                && !body.contains("destination_rule_host_matches(")
                && !body.contains("host_matches_admitted_service("),
            "`{signature}` must not carry its own DestinationRule host matcher"
        );
    }
    assert!(
        !mesh.contains("fn destination_rule_host_matches("),
        "the exact-only matcher is gone; every caller uses the specificity matcher"
    );
    assert_eq!(
        mesh.matches("rule_host.strip_prefix('*')").count(),
        1,
        "the one wildcard rule lives in `destination_rule_host_specificity`"
    );
    // An upstream id is never a wildcard candidate (review F4): a catch-all
    // must not latch onto a synthetic dotted identifier.
    let match_hosts = item_body(&mesh, "fn upstream_destination_rule_match_hosts(", "\n}\n");
    assert!(
        match_hosts.contains("host: upstream.id.as_str(),\n        wildcard_eligible: false,"),
        "the upstream id must stay an exact-only DestinationRule candidate"
    );
    let bind = item_body(
        &mesh,
        "fn bind_carried_http_routes_to_node_waypoint_transport(",
        "\n}\n",
    );
    assert!(
        !bind.contains("wildcard_covered") && !bind.contains("wildcard_destination_rule_refused"),
        "a wildcard rule is applied to a split leg like an exact one, so the binding \
         no longer refuses the splits it covers"
    );
    assert_eq!(
        bind.matches("wildcard_destination_rule_names_direct_backend(")
            .count(),
        2,
        "a wildcard naming a direct external backend (own or rule) refuses the route: no \
         rule can apply to a direct backend (review round 2, sol F3)"
    );
}

// ---------------------------------------------------------------------------
// A client that stalls its own streamed upload is never charged to the backend.
//
// Every dispatcher that streams a client upload to a backend and bounds the
// wait for response headers must, when that bound fires, first consult the
// "transport is waiting on the client" evidence: the gateway-owned upload
// pump's when one carries the upload, otherwise the unpumped body adapter's.
// A bound that fires while the client has not finished sending is the
// client's `408` (gRPC: client-deadline `DEADLINE_EXCEEDED`) with the
// health-neutral `ClientDisconnect` class, never a backend `504` that trains
// the circuit breaker and passive health. The fix first landed for the pumped
// paths only; the unpumped siblings (`backend_write_timeout_ms: 0` without an
// authorization lifetime, sidecar mesh-mTLS at default timeouts, and the
// direct-H2 passthrough arm) are pinned here so a new dispatcher or a new
// upload arm cannot ship without the evidence.
// ---------------------------------------------------------------------------

/// `(dispatcher signature in src/proxy/mod.rs, streaming upload installer
/// calls, response-header bound arms that consult the stall evidence)`.
const CLIENT_UPLOAD_STALL_DISPATCHERS: &[(&str, usize, usize)] = &[
    // reqwest: size-limited and counting arms; one header-bound arm.
    ("async fn proxy_to_backend(", 2, 1),
    // Direct HTTP/1.1 pool: the timer arm and the already-elapsed check.
    ("async fn proxy_to_backend_direct_h1(", 2, 2),
    ("async fn proxy_to_backend_hbone_after_ready(", 1, 1),
    ("#[cfg(unix)]\nasync fn proxy_to_backend_unix(", 1, 1),
    // Unpumped at default timeouts for every unauthenticated upload.
    ("async fn proxy_to_backend_mesh_mtls_after_ready(", 1, 1),
    // Direct HTTP/2: two limited arms through the installer, plus the
    // passthrough arm checked separately below.
    ("async fn proxy_to_backend_http2(", 2, 1),
];

/// The streaming upload installers. Each one decides pumped vs unpumped, so
/// each one must hand back the unpumped evidence on its no-pump branch.
const STREAMING_UPLOAD_INSTALLERS: &[&str] = &[
    "install_streaming_upload_authorization(",
    "install_streaming_upload_authorization_inline_for_direct_h1(",
    "install_counting_upload_authorization(",
    "install_counting_upload_authorization_inline_for_direct_h1(",
];

/// The one shared read of the evidence, whitespace-stripped with its
/// arguments: the pump's, falling back to the unpumped adapter's.
const STALL_EVIDENCE_READ: &str =
    "client_upload_stalled_at_header_bound(upload_pump.as_ref(),unpumped_upload_wait.as_deref()";

fn stripped(text: &str) -> String {
    text.split_whitespace().collect()
}

#[test]
fn every_streamed_upload_header_bound_consults_the_client_stall_evidence() {
    let proxy = source("src/proxy/mod.rs");

    // Set equality by count: every streaming upload installer call and every
    // stall read in mod.rs belongs to a listed dispatcher.
    let installer_calls: usize = STREAMING_UPLOAD_INSTALLERS
        .iter()
        .map(|name| proxy.matches(name).count() - proxy.matches(&format!("fn {name}")).count())
        .sum();
    let listed_installs: usize = CLIENT_UPLOAD_STALL_DISPATCHERS
        .iter()
        .map(|(_, installs, _)| installs)
        .sum();
    assert_eq!(
        installer_calls, listed_installs,
        "a dispatcher streams a client upload but is not listed in \
         CLIENT_UPLOAD_STALL_DISPATCHERS; give its response-header bound the \
         client-upload stall check and list it"
    );
    let listed_checks: usize = CLIENT_UPLOAD_STALL_DISPATCHERS
        .iter()
        .map(|(_, _, checks)| checks)
        .sum();
    assert_eq!(
        proxy
            .matches("client_upload_stalled_at_header_bound(")
            .count(),
        listed_checks,
        "every stall check in mod.rs must belong to a listed dispatcher"
    );

    for &(signature, installs, checks) in CLIENT_UPLOAD_STALL_DISPATCHERS {
        let body = item_body(&proxy, signature, "\n}\n");
        let flat = stripped(body);
        let calls: usize = STREAMING_UPLOAD_INSTALLERS
            .iter()
            .map(|name| body.matches(name).count())
            .sum();
        assert_eq!(calls, installs, "{signature}: unexpected installer calls");
        // Every installer call keeps the unpumped evidence it hands back...
        assert_eq!(
            flat.matches("wait)=install_").count(),
            installs,
            "{signature}: an installer call drops the unpumped stall evidence"
        );
        assert_eq!(
            flat.matches("unpumped_upload_wait=wait;").count(),
            installs,
            "{signature}: an installer's unpumped stall evidence is not kept for the header bound"
        );
        // ...and every header-bound arm reads it, with the pump's evidence
        // first, and answers with the neutral client terminal.
        assert_eq!(
            flat.matches(STALL_EVIDENCE_READ).count(),
            checks,
            "{signature}: a response-header bound arm does not consult the \
             pumped-or-unpumped client stall evidence"
        );
        assert_eq!(
            body.matches("client_upload_stall_backend_response(")
                .count(),
            checks,
            "{signature}: a stalled client upload must answer the neutral 408 terminal"
        );
    }

    // Direct-H2 passthrough: no pump and no installer; the evidence rides the
    // per-request bytes latch and is read by the same check.
    let h2 = stripped(item_body(
        &proxy,
        "async fn proxy_to_backend_http2(",
        "\n}\n",
    ));
    assert!(
        h2.contains("passthrough_upload_latch=Some(Arc::clone(&latch));")
            && h2.contains(".map(body::DirectH2BytesLatch::upload_wait)"),
        "the direct-H2 passthrough arm must feed its stall evidence to the header bound"
    );

    // The installers: the no-pump branch attaches and returns the evidence.
    for name in STREAMING_UPLOAD_INSTALLERS {
        let installer = stripped(item_body(&proxy, &format!("pub(crate) fn {name}"), "\n}\n"));
        assert!(
            installer.contains("ifauth.is_none()&&write_timeout_ms==0{")
                && installer.contains("attach_unpumped_upload_wait(body);")
                && installer.contains("return(body,None,wait);"),
            "{name}: the no-pump branch must attach the unpumped stall evidence"
        );
    }

    // The unpumped adapters record every transport poll of the client body.
    let body_rs = source("src/proxy/body.rs");
    for adapter in [
        "impl http_body::Body for SizeLimitedIncoming {",
        "impl http_body::Body for CountingIncoming {",
    ] {
        assert!(
            stripped(item_body(&body_rs, adapter, "\n}\n"))
                .contains("wait.record_poll(polled.is_pending());"),
            "{adapter}: the unpumped adapter must record whether the client had a frame"
        );
    }
    assert!(
        stripped(item_body(
            &body_rs,
            "impl http_body::Body for DirectH2RequestBody {",
            "\n}\n"
        ))
        .contains("latch.upload_wait().record_poll(polled.is_pending());"),
        "the direct-H2 passthrough arm must record whether the client had a frame"
    );

    // Native gRPC: its own body type carries the evidence; the dispatcher
    // reads the pump's when pumped and the body's otherwise.
    let grpc = source("src/proxy/grpc_proxy.rs");
    let grpc_dispatch = stripped(item_body(
        &grpc,
        "async fn proxy_grpc_streaming_dispatch(",
        "\n}\n",
    ));
    assert!(
        grpc_dispatch.contains("Some(pump)=>pump.client_upload_stalled(),None=>{client_wait")
            && grpc_dispatch.contains(
                "returnErr(GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::StreamingResponseHeaders,"
            ),
        "native gRPC streaming must settle a client-stalled upload as the client deadline"
    );
    let grpc_body = stripped(item_body(
        &grpc,
        "impl http_body::Body for GrpcBody {",
        "\n}\n",
    ));
    assert!(
        grpc_body.contains("letwaiting=polled.is_pending();ifflag.load(Ordering::Relaxed)!=waiting{flag.store(waiting,Ordering::Release);}")
            && grpc_body.contains("client_wait.store(true,Ordering::Release);")
            && grpc_body
                .contains("if!receiver.is_empty(){client_wait.store(false,Ordering::Release);}"),
        "both native gRPC streaming bodies must record whether the client had a frame"
    );
    // A channel body also needs its producer, the HTTP/3-to-gRPC bridge's
    // reader, to be waiting on the client: the dispatcher requires both, and
    // the reader marks every client read and the end of its upload.
    assert!(
        grpc_dispatch.contains(
            "&&channel_reader_waiting.as_ref().is_none_or(|reader|reader.load(Ordering::Acquire))}}=>"
        ),
        "native gRPC must require the channel producer's evidence as well"
    );
    let h3_grpc = stripped(&source("src/http3/cross_protocol.rs"));
    assert!(
        h3_grpc.contains(
            "pump_reader_waiting.store(true,Ordering::Release);tokio::select!{biased;_=pump_shutdown_signal.notified()=>{cancelled_before_eof=true;break;},recv=recv_half.recv_data()=>{pump_reader_waiting.store(false,Ordering::Release);"
        ) && h3_grpc.contains("grpc_auth.as_ref(),channel_reader_waiting,);"),
        "the HTTP/3-to-gRPC reader must mark its client reads and hand the flag to the dispatcher"
    );

    // HTTP/3 plain bridge: every header-bound expiry snapshots the evidence
    // before the reader is halted, and the 504 writer defers to it.
    let h3 = stripped(&source("src/http3/cross_protocol.rs"));
    assert_eq!(
        h3.matches(
            "client_upload_stalled_at_header_expiry=operator_owns_header_wait&&!reader_done&&client_upload_stalled_now();"
        )
        .count(),
        2,
        "both HTTP/3 bridge header-bound timer arms must snapshot the stall evidence"
    );
    assert!(
        h3.contains("client_upload_stalled_at_header_expiry=client_upload_stalled_at_send;")
            && h3.contains(
                "client_upload_stalled:client_upload_stalled_at_header_expiry&&!backend_write_watermark_expired,"
            )
            && h3.contains("ifargs.client_upload_stalled{returnwrite_plain_client_upload_stall_terminal("),
        "the HTTP/3 bridge must answer a client-stalled upload with the neutral 408"
    );
}

/// A client that breaks its own upload fails the gateway's request body, and
/// the transport then reports a failed send, or a failed read of a response the
/// backend had already started. Every dispatcher that streams a client upload
/// must ask the upload whose failure it was before it charges the backend.
#[test]
fn every_streamed_upload_dispatcher_attributes_a_client_upload_failure() {
    let proxy = source("src/proxy/mod.rs");
    for &(signature, _, _) in CLIENT_UPLOAD_STALL_DISPATCHERS {
        let body = item_body(&proxy, signature, "\n}\n");
        assert!(
            body.contains("send_error_ended_by_gateway_upload(")
                && (body.contains("gateway_ended_upload_response(")
                    || body.contains("attribute_gateway_ended_upload(")),
            "{signature}: a send its own upload ended must be attributed from the upload's evidence"
        );
        assert!(
            body.contains("client_upload_ended_response_read(")
                || body.contains("reattribute_failed_response_read("),
            "{signature}: a buffered response cut by the client's upload must not be charged to the backend"
        );
    }

    // The unpumped bodies record why the client failed them.
    let body_rs = source("src/proxy/body.rs");
    for adapter in [
        "impl http_body::Body for SizeLimitedIncoming {",
        "impl http_body::Body for CountingIncoming {",
        "impl http_body::Body for DirectH2RequestBody {",
    ] {
        let adapter_body = item_body(&body_rs, adapter, "\n}\n");
        assert!(
            adapter_body.contains(".record_client_failure(")
                && adapter_body.contains(".record_client_truncation()"),
            "{adapter}: the unpumped adapter must record why the client body failed"
        );
    }
    let grpc = source("src/proxy/grpc_proxy.rs");
    assert!(
        item_body(&grpc, "async fn proxy_grpc_streaming_dispatch(", "\n}\n")
            .contains("settle_client_ended_upload("),
        "native gRPC must attribute a streaming send its own upload ended"
    );
}

// ---------------------------------------------------------------------------
// An unpumped upload is released when its dispatcher leaves the backend
// attempt before the backend answered (issue #8062).
//
// Without a pump nothing the gateway schedules owns the client body: the
// transport's connection task does, and hyper's HTTP/1.1 client task can stay
// parked on the client body after the dispatcher dropped the response future.
// The client's HTTP/1.1 connection then stayed open after the gateway's
// 408/504. Every dispatcher that streams an unpumped upload over a transport
// it cannot reset directly arms ONE `UnpumpedUploadRelease` before the send and
// defuses it ONLY where the send resolved with the backend's response, so every
// other exit releases the body. Direct HTTP/2 resets its uploads through the
// `body_cancel_tx` channel its give-up exits already signal, and arms the
// guard too (`arm_direct_h2`, covering its passthrough arm) so an HTTP/1.1
// client's response there also says the connection closes.
// ---------------------------------------------------------------------------

/// Dispatchers in src/proxy/mod.rs that stream an unpumped upload through a
/// transport the gateway does not own.
const UNPUMPED_UPLOAD_RELEASE_DISPATCHERS: &[&str] = &[
    "async fn proxy_to_backend(",
    "async fn proxy_to_backend_direct_h1(",
    "async fn proxy_to_backend_hbone_after_ready(",
    "#[cfg(unix)]\nasync fn proxy_to_backend_unix(",
    "async fn proxy_to_backend_mesh_mtls_after_ready(",
];

#[test]
fn every_unpumped_upload_dispatcher_releases_the_body_when_it_gives_up() {
    let proxy = source("src/proxy/mod.rs");
    let flat_proxy = stripped(&proxy);
    assert_eq!(
        flat_proxy
            .matches("upload_pump::UnpumpedUploadRelease::arm(")
            .count(),
        UNPUMPED_UPLOAD_RELEASE_DISPATCHERS.len(),
        "every unpumped upload release guard must belong to a listed dispatcher"
    );
    for signature in UNPUMPED_UPLOAD_RELEASE_DISPATCHERS {
        let body = stripped(item_body(&proxy, signature, "\n}\n"));
        // Every dispatcher here also keeps the unpumped stall evidence.
        assert!(
            body.contains("unpumped_upload_wait=wait;"),
            "{signature}: listed but streams no unpumped upload"
        );
        assert_eq!(
            body.matches("UnpumpedUploadRelease::arm(unpumped_upload_wait.as_ref(),")
                .count(),
            1,
            "{signature}: must arm exactly one release guard over its unpumped upload"
        );
        assert_eq!(
            body.matches("unpumped_upload_release.defuse();").count(),
            1,
            "{signature}: the guard is defused only where the backend answered"
        );
        assert!(
            body.contains("Ok(response)=>{unpumped_upload_release.defuse();"),
            "{signature}: the defuse must sit on the send's response arm"
        );
    }
    // Direct HTTP/2 resets its uploads itself and records the release for
    // both its limited and passthrough arms.
    let h2 = stripped(item_body(
        &proxy,
        "async fn proxy_to_backend_http2(",
        "\n}\n",
    ));
    assert!(
        h2.contains(".with_cancel(cancel_rx)")
            && h2.contains("ifletSome(cancel_tx)=body_cancel_tx.take(){let_=cancel_tx.send(());}"),
        "direct HTTP/2 must keep resetting its uploads through the cancel channel"
    );
    assert_eq!(
        flat_proxy
            .matches("upload_pump::UnpumpedUploadRelease::arm_direct_h2(")
            .count(),
        1,
        "only direct HTTP/2 arms the passthrough-aware guard"
    );
    assert!(
        h2.contains(
            "UnpumpedUploadRelease::arm_direct_h2(unpumped_upload_wait.as_ref(),passthrough_upload_latch.as_ref(),ctx,)"
        ) && h2.matches("unpumped_upload_release.defuse();").count() == 1
            && h2.contains("Some(response)=>{unpumped_upload_release.defuse();"),
        "direct HTTP/2 must arm the release guard and defuse it only on the backend's response"
    );
    assert!(
        h2.contains("ifhttp_body::Body::is_end_stream(&body){")
            && h2.contains("latch.upload_wait().record_end();"),
        "a passthrough body that is already ended must never be released"
    );
    // A request queued for a backend stream is never polled, so its body has to
    // stay where the guard can drop it until the first poll (issue #8096).
    assert!(
        h2.contains("latch.upload_wait().hold_client_body(body);"),
        "a live passthrough body must wait in the release guard's custody"
    );

    // The adapters honour the release before touching the client body, wake
    // through the task that last polled them, and record a clean end so a
    // finished upload is never released.
    let body_rs = source("src/proxy/body.rs");
    assert_eq!(
        body_rs
            .matches("self.inner.hold_for_release(&wait);")
            .count(),
        2,
        "both unpumped adapters must keep the client body in the release guard's custody"
    );
    assert!(
        stripped(item_body(
            &body_rs,
            "impl http_body::Body for DirectH2RequestBody {",
            "\n}\n"
        ))
        .contains("ifinner.is_none(){*inner=latch.upload_wait().take_client_body();}"),
        "the passthrough arm must take the body out on its first poll, not lock per frame"
    );
    for adapter in [
        "impl http_body::Body for SizeLimitedIncoming {",
        "impl http_body::Body for CountingIncoming {",
    ] {
        let flat = stripped(item_body(&body_rs, adapter, "\n}\n"));
        let released = flat
            .find("ifunpumped_upload_released(this.unpumped_wait.as_deref(),cx){")
            .unwrap_or_else(|| panic!("{adapter}: must check the unpumped release"));
        let polled = flat
            .find("poll_frame_with_trailer_credentials(")
            .unwrap_or_else(|| panic!("{adapter}: polls its client body"));
        assert!(
            released < polled,
            "{adapter}: the release must be honoured before the client body is polled"
        );
        assert!(
            flat.contains("this.inner=UploadSource::Exhausted;"),
            "{adapter}: a released upload must drop the client body"
        );
        assert!(
            flat.contains("ifframe.is_trailers()||this.inner.is_end_stream(){wait.record_end();}"),
            "{adapter}: hyper may stop polling after the last DATA frame or trailers, \
             so the clean end must be recorded there"
        );
        assert_eq!(
            flat.matches("wait.record_end();").count(),
            2,
            "{adapter}: the clean end is recorded on the last frame and on Ready(None)"
        );
        // A release can also land between the check and the poll. The error the
        // poll then returns is the gateway's own, so the release is read again
        // before a client failure is recorded.
        let release_reread = flat
            .find("wait.client_body_released()")
            .unwrap_or_else(|| panic!("{adapter}: must tell its own release from a client fault"));
        let recorded = flat
            .find("wait.record_client_failure(")
            .unwrap_or_else(|| panic!("{adapter}: records a client failure"));
        assert!(
            polled < release_reread && release_reread < recorded,
            "{adapter}: a released upload must not be recorded as a client failure"
        );
    }
    // The transport task registers BEFORE the release is read, so a release
    // that lands in between still wakes it.
    let helper = stripped(item_body(&body_rs, "fn unpumped_upload_released(", "\n}\n"));
    let registered = helper
        .find("wait.register_transport(cx);")
        .expect("the release check registers the polling task");
    let read = helper
        .find("wait.client_body_released()")
        .expect("the release check reads the release");
    assert!(
        registered < read,
        "register the waker before reading the release (AtomicWaker contract)"
    );

    // The HTTP/1.1 frontend says the connection closes.
    let frontend = stripped(item_body(
        &proxy,
        "fn boxed_handle_proxy_request_inner(",
        "\n}\n",
    ));
    assert!(
        frontend.contains(".is_some_and(RequestContext::client_upload_released)")
            && frontend.contains("apply_released_upload_connection_close(&mutresponse);"),
        "an HTTP/1.1 response to a released upload must carry Connection: close"
    );
}

// ---------------------------------------------------------------------------
// Ephemeral-port exhaustion is counted on every WebSocket and gRPC dial
// ---------------------------------------------------------------------------
//
// `/overload` `port_exhaustion_events` is only as complete as the dispatchers
// that report to it. A failed dial that skips
// `record_port_exhaustion_if_class` leaves the counter at zero while requests
// fail, so each failure arm must report the class right after deriving it. A
// retry loop settles an attempt before it dials the next one, so it reports
// each attempt itself, and the code after the loop skips one that is reported.

/// `(path, source file, classification, report at each site in source order)`.
const PORT_EXHAUSTION_DIAL_SITES: &[(&str, &str, &str, &[&str])] = &[
    (
        "H1/H2 WebSocket",
        "src/proxy/mod.rs",
        "letws_transport_class=retry::classify_boxed_setup_error(e.as_ref());",
        &["record_port_exhaustion_if_class(&state.overload,ws_transport_class);"],
    ),
    (
        "H3 WebSocket",
        "src/http3/websocket.rs",
        "letws_transport_class=retry::classify_boxed_setup_error(e.as_ref());",
        &["crate::proxy::record_port_exhaustion_if_class(&state.overload,ws_transport_class);"],
    ),
    (
        "H1/H2 gRPC, retried attempt",
        "src/proxy/mod.rs",
        "letgrpc_retry_error_class=match&grpc_result{\
         Err(error)=>Some(retry::classify_grpc_proxy_error(error)),Ok(_)=>None,};",
        &["ifletSome(error_class)=grpc_retry_error_class{\
           record_port_exhaustion_if_class(&state.overload,error_class);}"],
    ),
    (
        "H1/H2 gRPC, last attempt",
        "src/proxy/mod.rs",
        "letbackend_total_ms=backend_start.elapsed().as_secs_f64()*1000.0;\
         letdispatch_error=grpc_result.as_ref().err().map(retry::classify_grpc_proxy_error);",
        &[
            "ifletSome(error_class)=dispatch_error&&!grpc_last_attempt_recorded{\
           record_port_exhaustion_if_class(&state.overload,error_class);}",
        ],
    ),
    (
        "H3 to gRPC bridge, retried attempt",
        "src/http3/cross_protocol.rs",
        "letretry_error_class=result.as_ref().err().map(crate::retry::classify_grpc_proxy_error);",
        &["ifletSome(error_class)=retry_error_class{\
           crate::proxy::record_port_exhaustion_if_class(&state.overload,error_class);}"],
    ),
    (
        "H3 to gRPC bridge, last attempt",
        "src/http3/cross_protocol.rs",
        "letdispatch_error=result.as_ref().err().map(crate::retry::classify_grpc_proxy_error);",
        &[
            "ifletSome(error_class)=dispatch_error&&!last_attempt_recorded{\
             crate::proxy::record_port_exhaustion_if_class(&state.overload,error_class);}",
            "ifletSome(error_class)=dispatch_error{\
             crate::proxy::record_port_exhaustion_if_class(&state.overload,error_class);}",
        ],
    ),
];

#[test]
fn every_websocket_and_grpc_dial_failure_counts_port_exhaustion() {
    for (path, file, classification, reports) in PORT_EXHAUSTION_DIAL_SITES {
        let text = without_whitespace(&source(file));
        let arms: Vec<&str> = text.split(classification).skip(1).collect();
        assert_eq!(
            arms.len(),
            reports.len(),
            "{path}: `{file}` must classify a failed dial at the enumerated sites"
        );
        for (arm, report) in arms.iter().zip(*reports) {
            assert!(
                arm.starts_with(report),
                "{path}: `{file}` must report the class to `port_exhaustion_events` \
                 right after deriving it"
            );
        }
    }
}
